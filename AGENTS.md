# Repository Guidelines

## Project layout

This Rust 2021 crate builds the `openfortivpn` executable and the
`openfortivpn_rs` library. `src/main.rs` owns the session lifecycle and prompts
for reconnect confirmation. `src/cli.rs` and `src/config.rs` define the CLI and
explicitly selected `key = value` profiles. CLI values take precedence.

`src/auth/` handles Fortinet authentication and gateway XML. `src/tls.rs`
handles TLS. `src/tunnel/` owns PPP and tunnel transport. `src/net_plan.rs`
builds the system route and DNS plan, and `src/net_apply.rs` executes and rolls
back its actions. `src/proxy/` handles SOCKS5H with an internal route table.

## Build and verification

Run commands from the repository root.

- `cargo build --locked` builds the debug binary.
- `cargo fmt --all -- --check` checks Rust formatting.
- `cargo test --locked` runs the unit and doc tests.
- `cargo run --locked -- --help` shows the CLI without connecting.

Use the inline `#[cfg(test)]` modules for focused tests. The suite uses synthetic
protocol data and checks generated route commands without a live gateway.
System tunnel testing needs a gateway, root privileges, and a PPP backend.
Linux and macOS have separate route and DNS implementations. CI builds and tests
on Linux. The manual release workflow packages Linux x86_64 and macOS arm64.

## Changes and review

Follow rustfmt, the existing Rust naming conventions, and the crate's
`Result<T>` and `OpenfortivpnError` types. Keep route planning independent of
system commands and pair new network actions with cleanup behavior. When changing
configuration, check profile parsing, CLI precedence, and README examples.
Keep credentials and session cookies out of fixtures and logs.
Use short, imperative commit subjects and describe verification in pull requests.

## Dependency documentation

<!-- context7 -->
For library, SDK, framework, API, CLI tool, and cloud service questions, resolve
the official name with `npx ctx7@latest library <name> "<query>"`, then use
`npx ctx7@latest docs <id> "<query>"` with the most relevant official result.
Use a supplied `/org/project` ID directly and select a versioned ID for
version-specific questions. Keep one topic per query and omit credentials.
Run at most three commands per question outside the default sandbox. If a
sandboxed lookup fails to resolve or fetch, rerun it outside. On quota errors,
report the limit and suggest
`npx ctx7@latest login` or `CONTEXT7_API_KEY`. Skip this lookup for reviews,
refactors, and debugging that depend only on repository code.
<!-- context7 -->
