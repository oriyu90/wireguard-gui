//! Self-healing watchdog: notices the ways a tunnel can look "up" while
//! being useless, and restarts it (with backoff) when a restart can help.
//!
//! Three silent failure modes are handled:
//!
//! * **Endpoint drift** — the config names the peer by hostname (often a
//!   DDNS name). The kernel resolves it once, when the interface comes up,
//!   and never again. If the name later points elsewhere, the tunnel talks
//!   to a dead address forever. The watchdog re-resolves the saved hostname;
//!   when the live endpoint IP no longer matches *and* the handshake is
//!   failing, it restarts the tunnel to adopt the new address. (Drift on a
//!   healthy tunnel is not acted on: the peer is demonstrably answering,
//!   and resolver views can flip between address forms without the address
//!   being wrong.)
//! * **Handshake failure** — health says `HandshakeStale` /
//!   `ConnectionFailed` (packets leave, nothing comes back). A restart
//!   re-resolves the endpoint and re-keys, which fixes transient NAT /
//!   roaming / endpoint changes. Bounded attempts with backoff, so a dead
//!   server does not cause a restart loop.
//! * **Reachability probes** — optionally configured `host:port` targets
//!   (e.g. a service inside the tunnel) are TCP-probed. Three consecutive
//!   probe failures while the handshake is healthy are *reported* (the
//!   probed host may simply be down) but never trigger a restart.
//!
//! Config: `~/.config/wireguard-gui/watchdog.conf` with lines such as
//! `probe = 192.168.1.10:3000`, or the `WG_GUI_PROBE` environment variable
//! (comma-separated). Set `WG_GUI_WATCHDOG=off` to disable the watchdog.

use std::collections::HashMap;
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use super::health::Health;

/// Maximum consecutive automatic restarts before giving up (until the
/// tunnel next becomes healthy or is manually toggled).
pub const MAX_RESTARTS: usize = 5;
/// Delay before restart attempt n+1, indexed by completed attempts.
pub const BACKOFF_SECS: [u64; MAX_RESTARTS] = [15, 30, 60, 120, 300];
/// Consecutive failed probe rounds before the failure is reported.
pub const PROBE_FAILURES_TO_REPORT: u32 = 3;

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartReason {
    /// The saved endpoint hostname now resolves elsewhere (DDNS drift).
    EndpointChanged,
    /// Handshake stale / failed: the peer is not answering.
    HandshakeProblem,
}

impl RestartReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::EndpointChanged => "endpoint address changed (DNS)",
            Self::HandshakeProblem => "peer not answering (handshake)",
        }
    }
}

/// Split an endpoint into (host, optional port). Handles bracketed IPv6.
pub fn parse_endpoint(ep: &str) -> (String, Option<u16>) {
    let ep = ep.trim();
    if let Some((host, tail)) = ep.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        return (
            host.to_string(),
            tail.strip_prefix(':').and_then(|p| p.parse().ok()),
        );
    }
    match ep.rsplit_once(':') {
        Some((host, port)) => match port.parse::<u16>() {
            // A bare IPv6 literal has several colons; only treat the last
            // segment as a port when what precedes it is not colon-ful
            // unless the host part still parses as a hostname/IP.
            Ok(p) if !host.contains(':') => (host.to_string(), Some(p)),
            _ => (ep.to_string(), None),
        },
        None => (ep.to_string(), None),
    }
}

/// Resolve a hostname to the IPs it currently points at. `None` when the
/// lookup fails or yields nothing (callers must not flap on DNS errors).
pub fn resolve_host_ips(host: &str, port: u16) -> Option<Vec<IpAddr>> {
    let mut addrs = (host, port).to_socket_addrs().ok()?;
    let ips: Vec<IpAddr> = addrs.by_ref().map(|a| a.ip()).collect();
    (!ips.is_empty()).then_some(ips)
}

/// Canonicalize an IP for endpoint comparison: a NAT64 well-known-prefix
/// address (`64:ff9b::/96`) presenting an embedded IPv4 is the same host as
/// that IPv4. On NAT64 networks the resolver and the kernel can legitimately
/// disagree about which form to use; without this, the watchdog would see
/// "drift" on every alternation between the two forms.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip
        && v6.segments()[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
    {
        let s = v6.segments();
        return IpAddr::V4(std::net::Ipv4Addr::new(
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        ));
    }
    ip
}

/// Whether the live endpoint IP no longer matches a fresh resolution of the
/// saved endpoint hostname. `None` when not applicable (saved endpoint is
/// an IP literal, empty, or DNS currently fails).
pub fn endpoint_mismatch(saved_ep: &str, live_ep: &str) -> Option<bool> {
    if saved_ep.trim().is_empty() || live_ep.trim().is_empty() {
        return None;
    }
    let (host, port) = parse_endpoint(saved_ep);
    if host.parse::<IpAddr>().is_ok() {
        return None; // IP literal: nothing can drift.
    }
    let (live_host, _) = parse_endpoint(live_ep);
    let live_ip: IpAddr = canonical_ip(live_host.parse().ok()?);
    let resolved = resolve_host_ips(&host, port.unwrap_or(51820))?;
    Some(
        !resolved
            .iter()
            .map(|&ip| canonical_ip(ip))
            .any(|ip| ip == live_ip),
    )
}

#[derive(Clone, Debug, Default)]
struct TunnelState {
    attempts: usize,
    next_at: Option<Duration>,
    probe_failures: u32,
}

/// Decides when the poller should restart a tunnel. Pure and clock-driven
/// (monotonic `Duration`s) so it can be unit-tested without a network.
#[derive(Default)]
pub struct WatchdogPlanner {
    states: HashMap<String, TunnelState>,
}

impl WatchdogPlanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one watchdog observation of `tunnel` and return `Some(reason)`
    /// when the tunnel should be restarted now.
    ///
    /// * Inactive tunnels forget their history.
    /// * A healthy/idle tunnel (with a still-matching endpoint) resets the
    ///   attempt counter, so recovery re-arms the watchdog.
    /// * Restarts are rate-limited by [`BACKOFF_SECS`] and capped at
    ///   [`MAX_RESTARTS`] consecutive attempts.
    pub fn decide(
        &mut self,
        tunnel: &str,
        active: bool,
        overall: Health,
        endpoint_changed: bool,
        probe_ok: Option<bool>,
        now: Duration,
    ) -> Option<RestartReason> {
        if !active {
            self.states.remove(tunnel);
            return None;
        }
        let state = self.states.entry(tunnel.to_string()).or_default();
        match probe_ok {
            Some(true) => state.probe_failures = 0,
            Some(false) => state.probe_failures = state.probe_failures.saturating_add(1),
            None => {}
        }
        let healthy_or_idle = matches!(overall, Health::Healthy | Health::Idle);
        if healthy_or_idle && !endpoint_changed {
            state.attempts = 0;
            state.next_at = None;
            return None;
        }
        // Endpoint drift alone is not a reason to restart: a healthy tunnel
        // is talking to a working peer by definition, and resolvers can
        // legitimately flip between address forms (e.g. IPv4 vs NAT64) or
        // views (split DNS), which would otherwise restart-loop a working
        // tunnel. Drift matters when the handshake is actually failing:
        // then the restart re-resolves and adopts the new address.
        let reason = if overall.is_problem() {
            if endpoint_changed {
                RestartReason::EndpointChanged
            } else {
                RestartReason::HandshakeProblem
            }
        } else {
            return None;
        };
        if state.attempts >= MAX_RESTARTS {
            return None;
        }
        if let Some(next) = state.next_at
            && now < next
        {
            return None;
        }
        let backoff = BACKOFF_SECS[state.attempts.min(MAX_RESTARTS - 1)];
        state.attempts += 1;
        state.next_at = Some(now + Duration::from_secs(backoff));
        Some(reason)
    }

    /// Consecutive restart attempts so far (0 when healthy/unknown). Used by
    /// the tests and kept for the UI to surface give-up state.
    #[allow(dead_code)]
    pub fn attempts(&self, tunnel: &str) -> usize {
        self.states.get(tunnel).map_or(0, |s| s.attempts)
    }

    pub fn probe_failures(&self, tunnel: &str) -> u32 {
        self.states.get(tunnel).map_or(0, |s| s.probe_failures)
    }
}

#[derive(Clone, Debug, Default)]
pub struct WatchdogConfig {
    /// `host:port` probe targets (TCP). Empty: probing disabled.
    pub probes: Vec<String>,
}

fn watchdog_conf_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
        })?;
    Some(base.join("wireguard-gui").join("watchdog.conf"))
}

/// Parse `probe = host:port` lines; `#` comments and blanks are ignored,
/// malformed lines are skipped.
pub fn parse_watchdog_conf(text: &str) -> Vec<String> {
    let mut probes = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(value) = line.strip_prefix("probe") else {
            continue;
        };
        let Some(value) = value.trim().strip_prefix('=') else {
            continue;
        };
        let value = value.trim();
        let (host, port) = parse_endpoint(value);
        if !host.is_empty() && port.is_some() {
            probes.push(value.to_string());
        }
    }
    probes
}

pub fn load_config() -> WatchdogConfig {
    let mut probes = match watchdog_conf_path().and_then(|p| std::fs::read_to_string(p).ok()) {
        Some(text) => parse_watchdog_conf(&text),
        None => Vec::new(),
    };
    if let Some(env) = std::env::var_os("WG_GUI_PROBE") {
        let env = env.to_string_lossy();
        for target in env.split(',') {
            let target = target.trim();
            let (host, port) = parse_endpoint(target);
            if !host.is_empty() && port.is_some() && !probes.iter().any(|p| p == target) {
                probes.push(target.to_string());
            }
        }
    }
    WatchdogConfig { probes }
}

/// `WG_GUI_WATCHDOG=off|0|no` (case-insensitive) disables the watchdog.
pub fn enabled() -> bool {
    match std::env::var("WG_GUI_WATCHDOG") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "off" | "0" | "no" | "false"
        ),
        Err(_) => true,
    }
}

/// TCP-connect probe: `Some(true)` when any target accepts a connection,
/// `Some(false)` when targets are configured but none answered, `None`
/// when no targets are configured.
pub fn probes_reachable(targets: &[String]) -> Option<bool> {
    if targets.is_empty() {
        return None;
    }
    let reachable = targets.iter().any(|target| {
        let (host, port) = parse_endpoint(target);
        let Some(port) = port else { return false };
        let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else {
            return false;
        };
        addrs
            .into_iter()
            .any(|addr| TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok())
    });
    Some(reachable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn endpoint_parsing_handles_hosts_ips_and_brackets() {
        assert_eq!(
            parse_endpoint("vpn.example.com:51820"),
            ("vpn.example.com".into(), Some(51820))
        );
        assert_eq!(
            parse_endpoint("[2001:db8::1]:51820"),
            ("2001:db8::1".into(), Some(51820))
        );
        assert_eq!(
            parse_endpoint("192.168.0.1:51820"),
            ("192.168.0.1".into(), Some(51820))
        );
        assert_eq!(
            parse_endpoint("vpn.example.com"),
            ("vpn.example.com".into(), None)
        );
        assert_eq!(parse_endpoint("2001:db8::1"), ("2001:db8::1".into(), None));
    }

    #[test]
    fn ip_literal_endpoints_never_mismatch() {
        assert_eq!(
            endpoint_mismatch("192.168.0.1:51820", "192.168.0.1:51820"),
            None
        );
        assert_eq!(endpoint_mismatch("", "192.168.0.1:51820"), None);
        assert_eq!(endpoint_mismatch("vpn.example.com:51820", ""), None);
    }

    #[test]
    fn idle_tunnel_is_never_restarted() {
        let mut p = WatchdogPlanner::new();
        for t in [0, 30, 90, 900] {
            assert_eq!(
                p.decide("wg0", true, Health::Idle, false, None, secs(t)),
                None
            );
        }
        assert_eq!(p.attempts("wg0"), 0);
    }

    #[test]
    fn failing_handshake_restarts_with_backoff_then_gives_up() {
        let mut p = WatchdogPlanner::new();
        // t=0: first restart.
        assert_eq!(
            p.decide("wg0", true, Health::ConnectionFailed, false, None, secs(0)),
            Some(RestartReason::HandshakeProblem)
        );
        // Backoff (15s) not yet elapsed.
        assert_eq!(
            p.decide("wg0", true, Health::ConnectionFailed, false, None, secs(5)),
            None
        );
        // t=15: second restart.
        assert!(
            p.decide("wg0", true, Health::ConnectionFailed, false, None, secs(15))
                .is_some()
        );
        // t=45 (+30): third. t=105 (+60): fourth. t=225 (+120): fifth.
        assert!(
            p.decide("wg0", true, Health::ConnectionFailed, false, None, secs(45))
                .is_some()
        );
        assert!(
            p.decide(
                "wg0",
                true,
                Health::ConnectionFailed,
                false,
                None,
                secs(105)
            )
            .is_some()
        );
        assert!(
            p.decide(
                "wg0",
                true,
                Health::ConnectionFailed,
                false,
                None,
                secs(225)
            )
            .is_some()
        );
        assert_eq!(p.attempts("wg0"), MAX_RESTARTS);
        // Capped: no more automatic restarts.
        assert_eq!(
            p.decide(
                "wg0",
                true,
                Health::ConnectionFailed,
                false,
                None,
                secs(10_000)
            ),
            None
        );
    }

    #[test]
    fn recovery_and_inactive_reset_the_attempt_counter() {
        let mut p = WatchdogPlanner::new();
        assert!(
            p.decide("wg0", true, Health::HandshakeStale, false, None, secs(0))
                .is_some()
        );
        // Healthy again: re-armed.
        assert_eq!(
            p.decide("wg0", true, Health::Healthy, false, None, secs(20)),
            None
        );
        assert_eq!(p.attempts("wg0"), 0);
        assert!(
            p.decide("wg0", true, Health::ConnectionFailed, false, None, secs(21))
                .is_some()
        );
        // Inactive: forgotten entirely.
        assert_eq!(
            p.decide("wg0", false, Health::Inactive, false, None, secs(22)),
            None
        );
        assert_eq!(p.attempts("wg0"), 0);
    }

    #[test]
    fn endpoint_drift_alone_on_a_healthy_tunnel_does_not_restart() {
        // A working handshake proves the current endpoint answers; resolver
        // views can flip (split DNS, IPv4/NAT64 alternation) without the
        // address actually being wrong. Restarting would loop pointlessly.
        let mut p = WatchdogPlanner::new();
        for t in [0, 60, 600] {
            assert_eq!(
                p.decide("wg0", true, Health::Healthy, true, None, secs(t)),
                None
            );
            assert_eq!(
                p.decide("wg0", true, Health::Idle, true, None, secs(t)),
                None
            );
        }
        assert_eq!(p.attempts("wg0"), 0);
    }

    #[test]
    fn endpoint_drift_with_a_failing_handshake_restarts_as_endpoint_changed() {
        let mut p = WatchdogPlanner::new();
        assert_eq!(
            p.decide("wg0", true, Health::ConnectionFailed, true, None, secs(0)),
            Some(RestartReason::EndpointChanged)
        );
        assert_eq!(
            p.decide("wg1", true, Health::HandshakeStale, true, None, secs(0)),
            Some(RestartReason::EndpointChanged)
        );
    }

    #[test]
    fn nat64_form_of_an_ipv4_endpoint_canonicalizes_to_the_ipv4() {
        let v4: IpAddr = "58.183.178.127".parse().unwrap();
        let nat64: IpAddr = "64:ff9b::3ab7:b27f".parse().unwrap();
        assert_eq!(canonical_ip(nat64), v4);
        assert_eq!(canonical_ip(v4), v4);
        let plain_v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(canonical_ip(plain_v6), plain_v6);
    }

    #[test]
    fn probe_failures_accumulate_and_clear() {
        let mut p = WatchdogPlanner::new();
        for t in 0..3 {
            assert_eq!(
                p.decide("wg0", true, Health::Healthy, false, Some(false), secs(t)),
                None
            );
        }
        assert_eq!(p.probe_failures("wg0"), PROBE_FAILURES_TO_REPORT);
        // A later success clears the counter; a healthy handshake alone
        // must not clear it (the probe failing is the signal).
        assert_eq!(
            p.decide("wg0", true, Health::Healthy, false, None, secs(10)),
            None
        );
        assert_eq!(p.probe_failures("wg0"), PROBE_FAILURES_TO_REPORT);
        assert_eq!(
            p.decide("wg0", true, Health::Healthy, false, Some(true), secs(11)),
            None
        );
        assert_eq!(p.probe_failures("wg0"), 0);
    }

    #[test]
    fn conf_parsing_keeps_only_well_formed_probes() {
        let text = "# comment\nprobe = 192.168.1.10:3000\nprobe=10.5.5.1:53\nother = x\nprobe = no-port-here\n\n";
        assert_eq!(
            parse_watchdog_conf(text),
            vec!["192.168.1.10:3000".to_string(), "10.5.5.1:53".to_string()]
        );
    }
}
