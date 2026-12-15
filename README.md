openfortivpn
============

openfortivpn is a Rust client for Fortinet PPP+TLS VPNs with a terminal UI.
System tunnel mode forwards traffic between the gateway and `pppd`. The client
can also expose a local SOCKS5H proxy. [Original C project](https://github.com/adrienverge/openfortivpn)

Usage
-----

```text
openfortivpn [PROFILE]
openfortivpn --version
```

Running `openfortivpn` opens the terminal UI. `PROFILE` is optional: a profile
name from the connections directory, or a path to a TOML profile stored
anywhere (it is remembered in the application settings).

System tunnel mode needs root (`sudo openfortivpn`). Proxy-mode profiles and
profile editing work as a regular user. Under `sudo` the application files are
looked up in the home directory of the invoking user (`SUDO_USER`).

The dashboard has three areas: the list of connections, the status of the
current session (state, address, DNS, routes, uptime, packet counters) and the
log.

| Key | Action |
| --- | --- |
| `Enter`, `c` | Connect with the selected profile |
| `d` | Disconnect |
| `r` | Reconnect |
| `t` | Connect with a session cookie (paste `SVPNCOOKIE`; password and OTP are skipped) |
| `n` | New connection (wizard) |
| `e` | Edit the selected connection |
| `x` | Delete the connection (an external file is only removed from the list) |
| `a` | Add a profile file stored elsewhere |
| `s` | Application settings |
| `l` | Cycle log verbosity |
| `Up`/`Down`, `j`/`k` | Select a connection |
| `PgUp`/`PgDn`, `Home`/`End` | Scroll the log, jump to the oldest line / follow |
| `?` | Help |
| `q`, `Ctrl-C` | Quit (disconnects first) |

The session cookie is used for one connection only and is never written to disk.
Passwords and one-time codes are requested in a masked dialog when the gateway
needs them. They are not stored by the wizard.

The wizard and the editor are the same form with five steps (Gateway,
Authentication, TLS, Network, pppd). Use `Tab`/arrows to move between fields,
`PgUp`/`PgDn` to change step, `Left`/`Right`/`Space` for toggles and choices,
and `F2` or `Ctrl-S` to save.

Files
-----

```text
~/.openfortivpn_rs/config.toml         application settings
~/.openfortivpn_rs/connections/*.toml  connection profiles
```

Set `OPENFORTIVPN_HOME` to use another directory instead of `~/.openfortivpn_rs`.
Files are written with mode `0600`.

Application settings (`config.toml`, editable with `s`):

| Key | Default | Description |
| --- | --- | --- |
| `log-verbosity` | `3` | `0` mute, `1` error, `2` warn, `3` info, `4` debug, `6` debug-all |
| `log-buffer-lines` | `2000` | Log lines kept on the dashboard (100-100000) |
| `confirm-quit` | `true` | Ask before quitting while connected |
| `last-profile` | unset | Profile selected at the next start (managed by the app) |
| `external-profiles` | `[]` | Profiles stored outside `connections/` (managed by the app) |

Connection profiles
-------------------

A profile is a TOML file with top-level `key = value` entries. Quote strings,
use `true` or `false` for booleans, and use integers for ports and delays.
`#` starts a comment outside quoted strings. Unknown or duplicate keys and
invalid values produce an error. The wizard writes only the keys that differ
from the defaults, and rewrites the file when you save (comments are not kept).

```toml
host = "vpn-gateway"
port = 8443
username = "foo"
realm = "employees"
set-dns = false
```

Defaults apply to keys that are absent. `password`, `otp` and `pem-passphrase`
are still honored when written by hand, but the wizard never asks for or stores
them; the client prompts instead.

### Profile keys

The Required column describes the value needed for a connection.

#### Gateway and authentication

| TOML example | Required | Default | Description |
| --- | --- | --- | --- |
| `host = "vpn.example.com"` | For a connection | Unset | VPN gateway hostname or address. |
| `port = 8443` | Optional | `443` | VPN gateway TCP port from 1 to 65535. |
| `username = "alice"` | For password login | Unset | VPN account username. SAML login or a client certificate can supply authentication instead. |
| `password = "example-password"` | Optional | Prompt for password login | VPN account password. |
| `realm = "employees"` | Optional | Unset | Authentication realm. |
| `saml-login = 8020` | Optional | Disabled | Start a SAML callback listener on a loopback port from 1 to 65535. |
| `otp = "123456"` | Optional | Unset | Supply a one-time password. The client prompts when a code is needed. |
| `otp-prompt = "Enter token"` | Optional | `Please` | Marker used to locate the prompt in the gateway's OTP challenge. |
| `otp-delay = 2` | Optional | `0` seconds | Wait before submitting an OTP. |
| `no-ftm-push = true` | Optional | `false` | Disable FortiToken Mobile push authentication. |
| `pinentry = "pinentry-mac"` | Optional | Terminal prompt | Use this program to request passwords and OTPs. |

#### Tunnel and network setup

| TOML example | Required | Default | Description |
| --- | --- | --- | --- |
| `ifname = "ppp0"` | Optional | Auto-detected | Preferred interface for system routes and DNS. `pppd-ifname` takes precedence. |
| `set-routes = false` | Optional | `true` | Apply VPN routes in system mode or populate the VPN route table in proxy mode. |
| `routesBlacklist = ['198.51.100.0/24']` | Optional | `[]` | Skip exact IPv4 route destinations in system tunnel mode. |
| `half-internet-routes = true` | Optional | `false` | Use two `/1` routes for full tunneling. Gateway split routes take precedence. |
| `set-dns = false` | Optional | `true` | Apply VPN DNS configuration in system mode. |
| `use-resolvconf = false` | Optional | `true` | Use `resolvconf` when available. macOS tries `scutil` first. The final fallback is `/etc/resolv.conf`. |
| `proxy = "127.0.0.1:1180"` | Optional | System tunnel mode | Run a local SOCKS5H proxy on the given IP address and port. |

#### PPP backend

| TOML example | Required | Default | Description |
| --- | --- | --- | --- |
| `pppd-use-peerdns = true` | Optional | `false` | Ask the PPP peer for DNS servers using `pppd`. |
| `pppd-log = "/var/log/pppd.log"` | Optional | Standard error | Enable `pppd` debug logging to the specified file. |
| `pppd-plugin = "/usr/lib/pppd/plugin.so"` | Optional | Unset | Load a `pppd` plugin. |
| `pppd-ipparam = "work"` | Optional | Unset | Pass an `ipparam` value to `pppd`. |
| `pppd-ifname = "ppp0"` | Optional | Assigned by `pppd` | Request a PPP interface name. |
| `pppd-call = "work"` | Optional | Built-in `pppd` arguments | Select a `pppd` peer profile with `call`. Additional configured `pppd` options are appended. |
| `pppd-accept-remote = false` | Optional | `true` | Allow the PPP peer to specify its address. |
| `ppp-system = "work"` | Optional | `/usr/sbin/pppd` | Select `/usr/sbin/ppp -direct` with the named system profile. |

#### TLS and certificates

| TOML example | Required | Default | Description |
| --- | --- | --- | --- |
| `sni = "vpn.example.com"` | Optional | Gateway host | TLS server name used for SNI and certificate verification. |
| `trusted-cert = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]` | Optional | `[]` | Trust a certificate matching a SHA-256 digest of 64 hex digits. The profile accepts one string or an array. Set `SHA256` to the digest for the CLI example. |
| `user-cert = "cert.pem"` | For client certificate authentication | Unset | Client certificate chain in PEM format. |
| `user-key = "key.pem"` | Optional | Read from `user-cert` | Unencrypted PEM private key for the client certificate. |
| `ca-file = "ca.pem"` | Optional | System trust store | Extra CA bundle path. |
| `pem-passphrase = "example-passphrase"` | Optional | Unset | Compatibility option. Rustls reads unencrypted keys. |
| `insecure-ssl = true` | Optional | `false` | Disable gateway certificate verification. |
| `min-tls = "1.2"` | Optional | Rustls protocol defaults | Values `"1.2"` and `"1.3"` use the protocol defaults. Rustls rejects `"1.0"` and `"1.1"`. |
| `cipher-list = "DEFAULT"` | Optional | Unset | OpenSSL cipher list. Rustls rejects this option when set. |
| `seclevel-1 = true` | Optional | `false` | OpenSSL security-level override. Rustls rejects this option when enabled. |

Rustls requires PEM files for `user-cert` and `user-key`. A `pkcs11:` URI
produces an error.

#### Logging and HTTP

| TOML example | Required | Default | Description |
| --- | --- | --- | --- |
| `use-syslog = true` | Optional | `false` | Accepted for compatibility and ignored; the TUI shows logs on the dashboard. |
| `user-agent = "VPN Client"` | Optional | `Mozilla/5.0 SV1` | HTTP User-Agent header. |
| `hostcheck = "example-response"` | Optional | Unset | Hostcheck response value submitted during login. |
| `check-virtual-desktop = "example-response"` | Optional | Unset | Virtual desktop check response value submitted during login. |


Rustls requires PEM files for `user-cert` and `user-key`. A `pkcs11:` URI
produces an error.

Migrating from the command-line version
---------------------------------------

The next major version replaces the command line with the terminal UI. All
connection options now live in profile files, and the old flags are gone.
Running `openfortivpn vpn-gateway:8443 --username=foo` no longer works.

1. **Existing TOML profiles keep working.** Copy the file (any name or
   extension) into `~/.openfortivpn_rs/connections/` and name it `*.toml`, or
   leave it in place and press `a` in the dashboard (or run
   `openfortivpn /path/to/profile`) to register it. Open it with `e` to review
   it in the wizard. Saving rewrites the file in canonical form.
2. **Turn command-line options into profile keys.** Every option that had a
   profile key keeps the same key name (`--username foo` is `username = "foo"`,
   `--no-routes` is `set-routes = false`, `--no-dns` is `set-dns = false`,
   `--pppd-no-peerdns` is `pppd-use-peerdns = false`, `--saml-login[=PORT]` is
   `saml-login = 8020`, `--proxy ADDR` is `proxy = "ADDR"`). The positional
   `HOST[:PORT]` becomes `host` and `port`. Each repeated `--trusted-cert`
   becomes an entry in one `trusted-cert` array.
3. **Profiles from the older `key = value` format** (before the TOML profile
   format) must first be converted: quote text values, translate booleans
   `1`/`0` to `true`/`false`, keep ports and OTP delays as integers, keep one
   value per scalar key and merge repeated `trusted-cert` lines into an array.
4. **Options that were removed:**

   | Old | Now |
   | --- | --- |
   | `-v`, `-q` | `log-verbosity` in the application settings, or `l` on the dashboard |
   | `--use-syslog` | Removed; logs are shown on the dashboard |
   | `--cookie` | `t` on the dashboard: paste the cookie into a masked dialog |
   | `--cookie-on-stdin` | Removed (stdin belongs to the UI); paste the cookie with `t` instead |
   | `--config`, `-c PATH` | `openfortivpn PATH`, or `a` on the dashboard |
   | Reconnect prompt after a disconnect | `r` on the dashboard |
   | Ctrl-C to stop | `d` to disconnect, `q` or `Ctrl-C` to quit |

5. **Secrets:** a `password` key in a profile is still used. For better
   hygiene remove it and type the password in the connect dialog instead.
6. **Scripts and service units** that started `openfortivpn` non-interactively
   need an interactive terminal now. Use proxy mode profiles when you only need
   a local SOCKS5H endpoint.

Installing
----------

Prebuilt release archives target macOS arm64 and Linux x86_64.

### Building and installing from source

Install Rust and Cargo to build from source. [rustup](https://rustup.rs/)

```shell
git clone https://github.com/pokatomnik/openfortivpn_rs.git
cd openfortivpn_rs
cargo build --locked --release

# The binary will be located at target/release/openfortivpn
sudo cp target/release/openfortivpn /usr/local/bin/
```

Experimental SOCKS5H proxy mode
-------------------------------

Set `proxy = "127.0.0.1:1180"` in a profile (the "SOCKS5 proxy" field on the
Network step) and connect. The client then runs a local SOCKS5H proxy instead of
creating a system tunnel, and does not need root.

Use `--socks5-hostname` with `curl` to send hostnames to the proxy. The proxy
tries the VPN DNS servers first, then falls back to the system resolver.

```shell
curl --socks5-hostname 127.0.0.1:1180 http://internal.example/
```

Proxy mode shares the authentication and VPN allocation flow. Its userspace PPP
and TCP stack keeps VPN routes and DNS scoped to the process. It sends traffic
to matching IPv4 destinations over PPP and opens direct connections for other
destinations. Setting `set-routes = false` gives the proxy an empty VPN route
table. Proxy DNS uses the servers from VPN XML independently of `set-dns`.
The proxy supports IPv4 TCP `CONNECT` and DNS A queries over TCP.

### Filtering system VPN routes

Add the route destinations to the connection profile (the "Routes blacklist" field on the Network step).

```toml
routesBlacklist = ['198.51.100.0/24', '203.0.113.128/25']
```

Copy each `address/prefix` exactly as logged. The address and prefix spelling
are preserved for literal comparison. Malformed route strings are skipped.
The filter covers both gateway split routes and locally generated `/0` or `/1`
VPN routes. An advertised split list keeps split-tunnel mode even when every
entry is filtered. SOCKS5H uses its own routing table and ignores this setting.

The client logs `applied VPN route` after each successful VPN route install and
writes one route destination per line to `/tmp/vpn_routes_applied.txt`. The file
is removed during disconnect cleanup. If multiple sessions run concurrently,
the first session to open the file owns it. To diagnose a service while the
tunnel is up, use the [VPN route diagnostic skill](skills/diagnose-vpn-routes/SKILL.md).

Running as root?
----------------

System tunnel mode requires root to start `/usr/sbin/pppd` and configure routes
and DNS. Use `sudo openfortivpn` for system tunnel mode. SOCKS5H proxy mode can
run as a regular user.

To delegate system tunnel access to a trusted group, edit a rule with `visudo`.

```shell
visudo -f /etc/sudoers.d/openfortivpn
```
```text
Cmnd_Alias  OPENFORTIVPN = /usr/bin/openfortivpn

%adm       ALL = (ALL) OPENFORTIVPN
```
Adapt the above example by changing the `openfortivpn` path or choosing
a group different from `adm` - such as a dedicated `openfortivpn` group.

Restrict delegated access to trusted users because `pppd-plugin` and
`pppd-log` affect a privileged process. [Upstream issue #54](https://github.com/adrienverge/openfortivpn/issues/54)

SSO/SAML/2FA
------------

If the gateway requires a JavaScript-capable browser, obtain a session cookie
with a browser-based login helper such as
[openfortivpn-webview](https://github.com/gm-vm/openfortivpn-webview) and use
`t` on the dashboard to connect with it.

Set the "SAML login port" on the Authentication step (or `saml-login = 8020`).
On connect, open the authentication URL shown in the log and follow the
gateway's login steps. The browser redirects to a loopback callback such as
`http://127.0.0.1:8020/?id=<session-id>`.

Contributing
------------

See [AGENTS.md](AGENTS.md) for the source layout and verification commands.
