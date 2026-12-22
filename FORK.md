# About this fork

This repository is a fork of
[`JamilleJung/wireguard-gui`](https://github.com/JamilleJung/wireguard-gui)
(upstream release 1.10.0), published under the same MIT license
(see [`LICENSE`](LICENSE)). All upstream documentation, packaging and
security model apply unchanged except where noted below.

## What this fork adds

1. **Watchdog self-healing** (`src/backend/watchdog.rs`, wired into the
   live poller in `src/live.rs`)
   - Every 15 s, each active tunnel is checked for endpoint DNS drift and
     dead handshakes. A restart (backoff 15–300 s, max 5 consecutive) only
     happens when a restart can help: the handshake is actually failing.
   - Optional TCP reachability probes (`~/.config/wireguard-gui/watchdog.conf`):
     reported after 3 consecutive failures, never a restart trigger alone.
   - `WG_GUI_WATCHDOG=off` disables it.
2. **Endpoint DNS diagnosis** — the Diagnose report flags when a saved
   endpoint hostname now resolves to a different IP than the live endpoint.
3. **Close-to-tray fix on KDE** — ksni does not call `watcher_online` when
   the SNI watcher already exists at startup, so the app used to quit
   instead of hiding to the tray. Startup now initializes the online flag
   when tray registration succeeded without an offline report.

See the `1.11.0` entry in [`CHANGELOG.md`](CHANGELOG.md) for details.

## Known differences / caveats for fork users

- **Version numbering**: this fork releases as `1.11.0` on top of upstream
  `1.10.0`. Upstream and fork releases are not interchangeable.
- **In-app updater**: `src/update.rs` points at this fork's repository
  (`oriyu90/wireguard-gui`) and verifies downloads against the public key
  committed in `minisign.pub` (compiled in via `include_str!`). Releases of
  this fork must therefore be signed with the matching private key, held as
  the `MINISIGN_KEY` secret in the repository's `release` environment.
  That keypair replaces the upstream one in `minisign.pub` and in the
  README verification snippet. Upstream-signed releases will (correctly)
  fail verification in fork builds.
- **Links**: release-facing links in `README.md` and `docs/RELEASES.md`
  point at this fork; other upstream references (the terminal sibling,
  historical changelog entries, support links) intentionally still name
  the upstream project.

## Building and installing this fork

```sh
git clone <this-fork-url> && cd wireguard-gui
./install.sh            # builds release binaries and installs to /usr/local
./scripts/check-version.sh   # version consistency (Cargo, changelog, packaging, docs)
cargo test --locked     # unit / integration tests
```

Uninstall with `./install.sh uninstall` (your `/etc/wireguard/*.conf`
tunnels are left in place).

## Credits

Everything not listed above — the GUI, the privileged helper, the kill
switch, packaging, tests and docs — is upstream work by Jamille Jung and
contributors, MIT licensed. Thank you.
