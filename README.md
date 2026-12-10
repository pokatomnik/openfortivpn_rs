openfortivpn
============

openfortivpn is a Rust client for Fortinet PPP+TLS VPNs. System tunnel mode
forwards traffic between the gateway and `pppd`. The client can also expose a
local SOCKS5H proxy. [Original C project](https://github.com/adrienverge/openfortivpn)

Usage
-----

```text
openfortivpn [OPTIONS] [GATEWAY]
```

The CLI consists of a single command. `GATEWAY` is the optional positional
argument in `HOST[:PORT]` form. A connection requires a host from this argument
or from the selected profile.

```shell
sudo openfortivpn --config "$HOME/.config/openfortivpn_rs/work"
```

Examples
--------

* Connect to a VPN.

  ```shell
  sudo openfortivpn vpn-gateway:8443 --username=foo
  ```

* Connect using an authentication realm.

  ```shell
  sudo openfortivpn vpn-gateway:8443 --username=foo --realm=bar
  ```

* Prompt for a password with a pinentry program.

  ```shell
  sudo openfortivpn vpn-gateway:8443 --username=foo --pinentry=pinentry-mac
  ```

* Connect with a user certificate and private key.

  ```shell
  sudo openfortivpn vpn-gateway:8443 --user-cert=cert.pem --user-key=key.pem
  ```

* Connect using SAML login.

  ```shell
  sudo openfortivpn vpn-gateway:8443 --saml-login
  ```

* Disable route updates and VPN DNS configuration.

  ```shell
  sudo openfortivpn vpn-gateway:8443 -u foo --no-routes --no-dns --pppd-no-peerdns
  ```

Configuration
-------------

Use `--config` or `-c` to select a profile such as
`$HOME/.config/openfortivpn_rs/work`. The path and filename extension are
arbitrary. Runs without `--config` use the built-in defaults and CLI arguments.

The profile is a TOML file with top-level `key = value` entries. Quote strings,
use `true` or `false` for booleans, and use integers for ports and delays.
`#` starts a comment outside quoted strings. Unknown or duplicate keys and
invalid values produce an error.

```toml
host = "vpn-gateway"
port = 8443
username = "foo"
realm = "employees"
set-routes = true
set-dns = true
```

Command-line options override profile values. A positional gateway with a
port overrides both `host` and `port`. A positional gateway by itself
overrides `host` and uses the port from the profile or its default. Values of
`trusted-cert` from the profile and repeated `--trusted-cert` flags are combined.

### Migrating an older profile

1. Quote text values, including hostnames, usernames, passwords, paths, proxy
   addresses, and TLS versions. Keep any `#` or `=` that belongs to a string
   inside its quotes. Escape double quotes and backslashes in double-quoted
   strings.
2. Keep ports and OTP delays as integers. Translate boolean `1` to `true` and
   boolean `0` or an empty boolean value to `false`.
3. Keep the last effective value for a repeated scalar key. Combine repeated
   `trusted-cert` entries into one array of digest strings.

### Profile keys and corresponding command-line options

Defaults apply when neither the profile nor the command line supplies a value.
The Required column describes the value needed for a connection. Most values
can come from either source. Command-line options that take a boolean value
accept `true` and `false` case-insensitively and `1` and `0`. An empty command-line
boolean value means `false`.

#### Gateway and authentication

| TOML example | CLI example | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `host = "vpn.example.com"` | `vpn.example.com` | For a connection | Unset | VPN gateway hostname or address. |
| `port = 8443` | `vpn.example.com:8443` | Optional | `443` | VPN gateway TCP port from 1 to 65535. |
| `username = "alice"` | `--username alice`, `-u alice` | For password login | Unset | VPN account username. A session cookie, SAML login, or a client certificate can supply authentication. |
| `password = "example-password"` | `--password example-password`, `-p example-password` | Optional | Prompt for password login | VPN account password. |
| `cookie = "example-cookie"` | `--cookie example-cookie` | Optional | Unset | Supply an SVPNCOOKIE value with the CLI flag. The profile key is accepted for compatibility and ignored. |
| `cookie-on-stdin = true` | `--cookie-on-stdin` | Optional | `false` | Read SVPNCOOKIE from stdin. `--cookie` takes precedence. The profile key is accepted for compatibility and ignored. |
| `realm = "employees"` | `--realm employees` | Optional | Unset | Authentication realm. |
| `saml-login = 8020` | `--saml-login=8020` | Optional | Disabled | Start a SAML callback listener on a loopback port from 1 to 65535. Bare `--saml-login` selects `8020`. |
| `otp = "123456"` | `--otp 123456`, `-o 123456` | Optional | Unset | Supply a one-time password. The client prompts when a code is needed. |
| `otp-prompt = "Enter token"` | `--otp-prompt "Enter token"` | Optional | `Please` | Marker used to locate the prompt in the gateway's OTP challenge. |
| `otp-delay = 2` | `--otp-delay 2` | Optional | `0` seconds | Wait before submitting an OTP. |
| `no-ftm-push = true` | `--no-ftm-push` | Optional | `false` | Disable FortiToken Mobile push authentication. |
| `pinentry = "pinentry-mac"` | `--pinentry pinentry-mac` | Optional | Terminal prompt | Use this program to request passwords and OTPs. |

#### Tunnel and network setup

| TOML example | CLI example | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `ifname = "ppp0"` | `--ifname ppp0` | Optional | Auto-detected | Preferred interface for system routes and DNS. `pppd-ifname` takes precedence. |
| `set-routes = false` | `--set-routes=false` | Optional | `true` | Apply VPN routes in system mode or populate the VPN route table in proxy mode. |
| `routesBlacklist = ['198.51.100.0/24']` |  | Optional | `[]` | Skip exact IPv4 route destinations in system tunnel mode. |
| `half-internet-routes = true` | `--half-internet-routes=true` | Optional | `false` | Use two `/1` routes for full tunneling. Gateway split routes take precedence. |
| `set-dns = false` | `--set-dns=false` | Optional | `true` | Apply VPN DNS configuration in system mode. |
| `use-resolvconf = false` | `--use-resolvconf=false` | Optional | `true` | Use `resolvconf` when available. macOS tries `scutil` first. The final fallback is `/etc/resolv.conf`. |
| `proxy = "127.0.0.1:1180"` | `--proxy 127.0.0.1:1180` | Optional | System tunnel mode | Run a local SOCKS5H proxy on the given IP address and port. |

#### PPP backend

| TOML example | CLI example | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `pppd-use-peerdns = true` | `--pppd-use-peerdns=true` | Optional | `false` | Ask the PPP peer for DNS servers using `pppd`. |
| `pppd-log = "/var/log/pppd.log"` | `--pppd-log /var/log/pppd.log` | Optional | Standard error | Enable `pppd` debug logging to the specified file. |
| `pppd-plugin = "/usr/lib/pppd/plugin.so"` | `--pppd-plugin /usr/lib/pppd/plugin.so` | Optional | Unset | Load a `pppd` plugin. |
| `pppd-ipparam = "work"` | `--pppd-ipparam work` | Optional | Unset | Pass an `ipparam` value to `pppd`. |
| `pppd-ifname = "ppp0"` | `--pppd-ifname ppp0` | Optional | Assigned by `pppd` | Request a PPP interface name. |
| `pppd-call = "work"` | `--pppd-call work` | Optional | Built-in `pppd` arguments | Select a `pppd` peer profile with `call`. Additional configured `pppd` options are appended. |
| `pppd-accept-remote = false` | `--pppd-accept-remote=false` | Optional | `true` | Allow the PPP peer to specify its address. Bare `--pppd-accept-remote` sets `true`. |
| `ppp-system = "work"` | `--ppp-system work` | Optional | `/usr/sbin/pppd` | Select `/usr/sbin/ppp -direct` with the named system profile. |

#### TLS and certificates

| TOML example | CLI example | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `sni = "vpn.example.com"` | `--sni vpn.example.com` | Optional | Gateway host | TLS server name used for SNI and certificate verification. |
| `trusted-cert = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]` | `--trusted-cert "$SHA256"` | Optional | `[]` | Trust a certificate matching a SHA-256 digest of 64 hex digits. The profile accepts one string or an array. Set `SHA256` to the digest for the CLI example. |
| `user-cert = "cert.pem"` | `--user-cert cert.pem` | For client certificate authentication | Unset | Client certificate chain in PEM format. |
| `user-key = "key.pem"` | `--user-key key.pem` | Optional | Read from `user-cert` | Unencrypted PEM private key for the client certificate. |
| `ca-file = "ca.pem"` | `--ca-file ca.pem` | Optional | System trust store | Compatibility option. Rustls uses the system trust store. |
| `pem-passphrase = "example-passphrase"` | `--pem-passphrase example-passphrase` | Optional | Unset | Compatibility option. Rustls reads unencrypted keys. |
| `insecure-ssl = true` | `--insecure-ssl` | Optional | `false` | Disable gateway certificate verification. |
| `min-tls = "1.2"` | `--min-tls 1.2` | Optional | Rustls protocol defaults | Values `"1.2"` and `"1.3"` use the protocol defaults. Rustls rejects `"1.0"` and `"1.1"`. |
| `cipher-list = "DEFAULT"` | `--cipher-list DEFAULT` | Optional | Unset | OpenSSL cipher list. Rustls rejects this option when set. |
| `seclevel-1 = true` | `--seclevel-1` | Optional | `false` | OpenSSL security-level override. Rustls rejects this option when enabled. |

Rustls requires PEM files for `user-cert` and `user-key`. A `pkcs11:` URI
produces an error.

#### Logging and HTTP

| TOML example | CLI example | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `use-syslog = true` | `--use-syslog` | Optional | `false` | Send logs to syslog on Unix. |
| `user-agent = "VPN Client"` | `--user-agent "VPN Client"` | Optional | `Mozilla/5.0 SV1` | HTTP User-Agent header. |
| `hostcheck = "example-response"` | `--hostcheck example-response` | Optional | Unset | Hostcheck response value submitted during login. |
| `check-virtual-desktop = "example-response"` | `--check-virtual-desktop example-response` | Optional | Unset | Virtual desktop check response value submitted during login. |

### Additional command-line flags

| Flag | Required | Default | CLI example | Description |
| --- | --- | --- | --- | --- |
| `--config <PATH>`, `-c <PATH>` | Optional | Use built-in settings | `--config "$HOME/.config/openfortivpn_rs/work"`, `-c work.conf` | Read the specified TOML profile. |
| `--help`, `-h` | Optional | `false` | `--help`, `-h` | Print usage and exit. |
| `--version` | Optional | `false` | `--version` | Print the program version and exit. |
| `--no-routes` | Optional | `false` | `--no-routes` | Disable `set-routes`, including an explicit `--set-routes` value. |
| `--no-dns` | Optional | `false` | `--no-dns` | Disable `set-dns`, including an explicit `--set-dns` value. |
| `--pppd-no-peerdns` | Optional | `false` | `--pppd-no-peerdns` | Disable `pppd-use-peerdns`, including an explicit `--pppd-use-peerdns` value. |
| `-v` | Optional | Zero increases | `-vv` | Increase log verbosity by one per occurrence. |
| `-q` | Optional | Zero decreases | `-qq` | Decrease log verbosity by one per occurrence. |

Verbosity starts at `3` and is clamped to the range `0` to `6` after applying
`-v` and `-q`.

## Reconnecting

When a system tunnel or proxy session ends, the interactive CLI asks
`Do you want to reconnect?`. Confirming starts another session with the same
settings. Declining exits. Pressing Ctrl-C during a session stops it and exits.

## Installing

Prebuilt release archives target macOS arm64 and Linux x86_64.

### Building and installing from source

Install Rust and Cargo to build from source. [rustup](https://rustup.rs/)

```shell
# Clone the repository
git clone https://github.com/pokatomnik/openfortivpn_rs.git
cd openfortivpn_rs

# Build the project
cargo build --locked --release

# The binary will be located at target/release/openfortivpn
# You can install it to your system (e.g., /usr/local/bin)
sudo cp target/release/openfortivpn /usr/local/bin/
```

Experimental SOCKS5H proxy mode
--------------------------------

Run a local SOCKS5H proxy with `--proxy`.

```shell
openfortivpn vpn-gateway:8443 --username=foo --proxy 127.0.0.1:1180
```

You can also put `proxy = "127.0.0.1:1180"` in the profile.

```shell
openfortivpn --config "$HOME/.config/openfortivpn_rs/work"
```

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

Add the route destinations to the TOML profile selected with `--config`.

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

Restrict delegated access to trusted users because `--pppd-plugin` and
`--pppd-log` affect a privileged process. [Upstream issue #54](https://github.com/adrienverge/openfortivpn/issues/54)

SSO/SAML/2FA
------------

If the gateway requires a JavaScript-capable browser, use a browser-based login
helper to obtain a session cookie and pass it to `openfortivpn` using
`--cookie-on-stdin`. [openfortivpn-webview](https://github.com/gm-vm/openfortivpn-webview)

With `--saml-login`, open the authentication URL printed by the CLI and follow
the gateway's login steps. The browser redirects to a loopback callback such as
`http://127.0.0.1:8020/?id=<session-id>`.

Contributing
------------

See [AGENTS.md](AGENTS.md) for the source layout and verification commands.
