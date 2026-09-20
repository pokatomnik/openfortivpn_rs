# AGENTS.md

## Repository scope

`openfortivpn-rs` is a Rust 2021 command-line client for Fortinet PPP+TLS VPN services. It is a rewrite of the C `openfortivpn` client. The package produces the `openfortivpn` binary from `src/main.rs` and also exposes the implementation as the `openfortivpn_rs` library from `src/lib.rs`.

The project currently has no repository-specific agent or editor instruction files beyond this document. The package requires Rust 1.76 or newer. Dependencies are declared in `Cargo.toml`; there are no feature flags or workspace members.

## Commands

Run commands from the repository root:

```sh
cargo build --verbose
cargo test --verbose
cargo build --release
```

The GitHub build workflow runs `cargo build --verbose` and `cargo test --verbose`. The manual release workflow builds locked release binaries for the supported publishing targets:

```sh
cargo build --locked --release --target aarch64-apple-darwin
cargo build --locked --release --target x86_64-unknown-linux-gnu
```

The release workflow packages `target/<target>/release/openfortivpn` into archives and publishes them as GitHub release assets. There is no application deployment command in the repository.

For a local functional invocation, the README uses either a gateway and options or an explicit config file:

```sh
cargo run -- vpn-gateway:8443 --username=foo
cargo run -- --config /path/to/config.conf
```

A real VPN connection may need root privileges, an installed `/usr/sbin/pppd`, and platform networking tools. Proxy mode does not create a system-wide tunnel and is intended to run as a local SOCKS5H proxy.

## Source layout and architecture

`src/lib.rs` exports the implementation modules. `src/main.rs` owns the executable lifecycle:

1. Parse CLI arguments with `Cli`.
2. Load an optional config file, then apply CLI overrides into `Config`.
3. Initialize logging, read stdin cookies or prompt for missing secrets, and validate authentication settings.
4. Run SAML session acquisition when requested.
5. Install the Ctrl-C stop flag.
6. Select normal Unix tunnel mode or userspace proxy mode.
7. Optionally repeat the selected mode according to `max_reconnects` and `reconnect_delay`.

Core modules:

- `src/cli.rs`: Clap-derived command-line schema, boolean parsing, and CLI parser tests.
- `src/config.rs`: defaults, `key = value` config parsing, compatibility aliases, and precedence/merge behavior. Config-file values are merged first; CLI values override them. There is no implicit default config path.
- `src/auth/`: Fortinet login, OTP/FTM flows, SAML callback handling, portal allocation, logout, and VPN XML parsing.
- `src/http.rs`: minimal HTTP request/response handling over an already established stream, including cookie handling and sanitized diagnostic previews.
- `src/tls.rs`: TCP connection, optional HTTP proxy CONNECT, Rustls setup, client certificate loading, native/custom CA handling, certificate pinning, and verification reporting.
- `src/tunnel/session.rs`: the authenticated tunnel preparation sequence. It connects and authenticates, requests allocation, reconnects to fetch VPN XML, then switches the connection into tunnel mode.
- `src/tunnel/`: Fortinet packet transport, PPP packet framing, HDLC/pppd I/O, Unix forwarding, PPP negotiation, pppd command construction, and interface discovery.
- `src/net_plan.rs`: pure platform-specific route/DNS action planning based on VPN XML and config.
- `src/net_apply.rs`: privileged execution of the network plan and reverse-order rollback on failure or disconnect. Linux and macOS have different command/DNS paths.
- `src/proxy/`: isolated SOCKS5H mode. `runtime.rs` runs the event loop, `socks5.rs` handles CONNECT handshakes, `dns.rs` resolves A records over the VPN, `route_table.rs` selects VPN versus direct routing, and `netstack.rs` supplies the smoltcp IPv4/TCP stack.
- `src/hdlc.rs`, `src/tunnel/packet.rs`, and `src/tunnel/io.rs`: binary framing and packet conversion boundaries. These are independent of the high-level CLI flow and have focused unit tests.
- `src/logger.rs`, `src/user_input.rs`, and `src/pinentry.rs`: logging and secret input integrations.
- `src/error.rs`: the shared `OpenfortivpnError` enum and `Result<T>` alias used throughout the crate.

### Normal tunnel data flow

`TunnelSession::prepare` performs TLS connection and authentication, portal allocation, a second TLS connection, VPN XML retrieval, and the start-tunnel request. On Unix, `main.rs` then spawns `pppd`, starts `tunnel::forward`, and waits for IPCP address information. The forwarding loop converts pppd PTY frames to Fortinet TLS frames in one direction and decodes TLS frames back into HDLC/PPP data in the other. Once the expected PPP interface is up, a separate network setup thread applies the planned routes and DNS changes. Cleanup terminates pppd, rolls back applied network changes, and logs out.

### Proxy data flow

Proxy mode still uses `TunnelSession::prepare`, but it does not spawn pppd or change system routes/DNS. It negotiates PPP with `PppEngine` over `FortinetTransport`, builds an internal route table from the VPN XML, and runs a nonblocking SOCKS5H listener. TCP CONNECT traffic is carried through smoltcp and the PPP/Fortinet transport; DNS A lookups may be sent to VPN DNS servers over the userspace stack. The implementation is currently IPv4 and TCP CONNECT focused.

## Configuration and compatibility gotchas

- Only the path explicitly supplied with `--config`/`-c` is loaded. CLI options take precedence.
- Config lines are trimmed `key = value` pairs. Empty lines and `#` lines are ignored. Malformed non-key lines are ignored for compatibility; unknown keys return an error.
- Boolean configuration values accept `true`, `false`, `1`, and `0`. Several Clap options also support an optional value or `--no-*` compatibility form.
- `--persistent` is a hidden legacy alias for `--reconnect-delay`; reconnecting is disabled unless `--max-reconnects` is greater than zero. The config parser accepts both hyphen/underscore spellings and the historical `max_recoonects` typo.
- Cookies are normalized with the `SVPNCOOKIE=` prefix when needed. `--cookie-on-stdin` reads all stdin and rejects an empty trimmed cookie.
- Rustls supports TLS 1.2+ in this build. `cipher-list` and `seclevel-1` are accepted for compatibility but are unsupported by the Rustls backend. PKCS#11 user certificate URIs are not supported by the Rustls implementation.
- Certificate verification can be normal PKI verification, a configured SHA-256 certificate pin, or explicitly disabled with `--insecure-ssl`. Avoid exposing cookie/password values in logs; response diagnostics intentionally report cookie names and sanitized body previews rather than cookie values.
- Normal system tunnel mode is Unix-specific and requires root because it starts pppd and may modify routes and DNS. Non-Unix builds should use `--proxy`; normal tunnel mode returns an explicit unsupported-platform error.
- Network changes are deliberately represented as a plan before execution. Changes to `net_plan.rs` should preserve matching rollback behavior in `net_apply.rs` and its platform-specific tests.
- The system tunnel defaults to `ppp0` unless `pppd-ifname` or `ifname` supplies a preferred interface. Network application waits for the interface/address observed through IPCP and can ignore an unexpected IPCP address when VPN XML supplies an expected one.
- Proxy mode currently supports TCP `CONNECT`, IPv4, and DNS A records. It does not provide UDP ASSOCIATE, ICMP, IPv6, or system-wide routing. The README notes that proxy DNS can fall back to system DNS when VPN DNS resolution fails.

## Style and implementation patterns

- Use Rust 2021 idioms and the existing module structure. Keep public data types and functions in the module that owns their protocol/domain boundary.
- Prefer the crate-wide `Result<T>` and `OpenfortivpnError` variants over ad hoc error strings. Add or reuse a specific error variant when callers need to distinguish the failure category.
- Preserve platform gating. Unix-only imports and implementations use `#[cfg(unix)]`; the executable provides non-Unix fallbacks where the feature is unavailable.
- Follow the existing naming style: snake_case functions/fields, PascalCase types/enums, uppercase constants, and explicit descriptive names for protocol states and actions.
- Keep protocol parsing and planning testable without live VPN access. Existing tests use in-memory readers/writers, synthetic HTTP responses, packet bytes, temporary files, and pure route-plan assertions.
- Add focused unit tests in the module's existing `#[cfg(test)] mod tests` block when changing parsing, framing, protocol state transitions, route planning, rollback construction, or CLI/config compatibility.
- Avoid changing wire formats, Fortinet endpoint paths, PPP state transitions, or network rollback semantics without corresponding tests. The implementation intentionally mirrors behavior of the original C client in several compatibility paths.

## Testing notes

The repository has extensive inline unit tests and no separate `tests/` directory. `cargo test --verbose` currently runs the library and binary test targets plus doc tests. The suite exercises authentication, SAML, config/CLI parsing, HTTP, TLS helpers, packet framing, PPP negotiation, Unix forwarding helpers, route planning/application command construction, proxy DNS/SOCKS5/netstack behavior, pinentry, and user input. Live gateway, pppd, privileged route/DNS changes, and release publishing are not part of the automated test suite.

Before submitting changes, run the focused relevant tests during iteration and then the full `cargo test --verbose`. For release-equivalent changes, also use the locked release build and target triple from `.github/workflows/manual_build.yml`.

## CI and release context

The ordinary CI workflow is configured for pushes and pull requests targeting the `dungeon-master` branch. The manually dispatched release workflow currently publishes macOS arm64 and Linux x86_64 archives. It grants `contents: write` to publish release assets, so do not run or modify that workflow casually.
