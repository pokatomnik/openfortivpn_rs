# Repository Guidelines

## Project layout

This Rust 2021 crate builds the `openfortivpn` executable and the
`openfortivpn_rs` library. `src/main.rs` only starts the terminal UI.
`src/tui/` is the front end: `app.rs` (state and key handling, unit-testable
without a terminal), `form.rs` (paged wizard/editor forms), `ui.rs` (ratatui
rendering) and `mod.rs` (terminal setup and event loop). `src/app/` runs one
connection on a thread (`mod.rs`) and holds the system tunnel logic
(`tunnel.rs`). `src/events.rs` is the engine-to-UI event channel; when a sender
is installed `logger` and `user_input::read_secret` route through it instead of
stdout/stdin. `src/store.rs` reads and writes `~/.openfortivpn_rs/config.toml`
(application settings) and `connections/*.toml` (profiles). `src/config.rs`
defines the TOML connection profile; `src/cli.rs` only selects a profile.

`src/auth/` handles Fortinet authentication and gateway XML. `src/tls.rs`
handles TLS. `src/tunnel/` owns PPP and tunnel transport. `src/net_plan.rs`
builds the system route and DNS plan, and `src/net_apply.rs` executes and rolls
back its actions. `src/proxy/` handles SOCKS5H with an internal route table.

## Build and verification

Run commands from the repository root.

- `cargo build --locked` builds the debug binary.
- `cargo fmt --all -- --check` checks Rust formatting.
- `cargo test --locked` runs the unit and doc tests.
- `cargo run --locked -- --version` prints the version without opening the UI.

Use the inline `#[cfg(test)]` modules for focused tests. The suite uses synthetic
protocol data and checks generated route commands without a live gateway.
System tunnel testing needs a gateway, root privileges, and a PPP backend.
Linux and macOS have separate route and DNS implementations. CI builds and tests
on Linux. The manual release workflow packages Linux x86_64 and macOS arm64.

## Changes and review

Follow rustfmt, the existing Rust naming conventions, and the crate's
`Result<T>` and `OpenfortivpnError` types. Keep route planning independent of
system commands and pair new network actions with cleanup behavior. When changing
configuration, check profile parsing and serialization (`Config::to_toml_string`), the wizard fields in `src/tui/form.rs`, and README examples.
Do not change connection logic (`src/auth/`, `src/tls.rs`, `src/tunnel/`, `src/proxy/`, `src/app/tunnel.rs`) when working on the UI; report state through `events`.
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
