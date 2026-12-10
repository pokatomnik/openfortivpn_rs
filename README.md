openfortivpn
============

openfortivpn is a Rust client for Fortinet PPP+TLS VPNs. System tunnel mode
forwards traffic between the gateway and `pppd`. The client can also expose a
local SOCKS5H proxy. [Original C project](https://github.com/adrienverge/openfortivpn)

Usage
-----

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

The profile is UTF-8 text with one `key = value` pair per line. The first
`=` separates the key and value, and surrounding whitespace is trimmed. Empty
lines, lines starting with `#`, and lines without `=` are skipped. Quotes and
inline comments become part of the value. Unknown keys and invalid values for
typed options produce an error.

```ini
host = vpn-gateway
port = 8443
username = foo
realm = employees
set-routes = true
set-dns = true
```

Command-line options override profile values. The last occurrence of a key wins
within a profile. Repeated `trusted-cert` values from the profile and CLI are
combined. Boolean values accept `true`, `false`, `1`, or `0`, and an empty
value means `false`.

### Authentication and session

* `host` - VPN gateway hostname or address.
* `port` - VPN gateway port. Defaults to `443`.
* `username` - VPN username.
* `password` - VPN password.
* `otp` - one-time password / token code.
* `otp-prompt` - prefix used to find the OTP prompt in the gateway's challenge.
* `otp-delay` - delay in seconds before sending OTP.
* `no-ftm-push` - disable FortiToken Mobile push flow.
* `pinentry` - pinentry program used to request secrets.
* `realm` - authentication realm.
* `saml-login` - enable SAML login with a callback port from `1` to `65535`. The CLI flag `--saml-login` uses port `8020` when given without a value.

### Tunnel and network setup

* `ifname` - preferred interface for applying system routes and DNS.
* `set-routes` - install VPN routes. Enabled by default.
* `half-internet-routes` - use two `/1` routes for full tunneling. Split routes from the gateway take precedence.
* `set-dns` - install VPN DNS configuration. Enabled by default.
* `use-resolvconf` - use `resolvconf` when available. Enabled by default. On macOS, the client tries `scutil` first. The fallback is `/etc/resolv.conf`.
* `proxy` - start a local SOCKS5H proxy on the given IP address and port, for example `127.0.0.1:1180`.

### PPP / pppd

* `pppd-use-peerdns` - let `pppd` request peer DNS servers. Disabled by default.
* `pppd-log` - pppd log file path.
* `pppd-plugin` - pppd plugin path.
* `pppd-ipparam` - pppd `ipparam` value.
* `pppd-ifname` - pppd interface name.
* `pppd-call` - pppd call profile name.
* `pppd-accept-remote` - accept remote PPP address. Enabled by default.
* `ppp-system` - select `ppp -direct` with the given system profile.

### TLS and certificates

* `sni` - TLS server name override. The gateway host is used by default.
* `trusted-cert` - accept a gateway certificate matching a SHA-256 digest of 64 hex digits. Can be repeated.
* `user-cert` - client certificate in PEM format.
* `user-key` - unencrypted client private key in PEM format. Defaults to the `user-cert` file.
* `insecure-ssl` - disable certificate verification. Disabled by default.

The Rustls backend uses the system trust store. `ca-file` and `pem-passphrase`
are accepted and have no effect. The client uses its default TLS versions for both
`min-tls = 1.2` and `min-tls = 1.3`. Attempts to connect with `min-tls = 1.0`,
`min-tls = 1.1`, `cipher-list`, `seclevel-1 = true`, or a `pkcs11:` URI for
`user-cert` or `user-key` return an error.

### Logging and HTTP

* `use-syslog` - log to syslog on Unix.
* `user-agent` - HTTP User-Agent sent to the VPN gateway. Defaults to `Mozilla/5.0 SV1`.
* `hostcheck` - hostcheck response value.
* `check-virtual-desktop` - virtual desktop check response value.

Use `-v` or `-q` on the command line to adjust verbosity. Session cookies are
supplied with `--cookie` or `--cookie-on-stdin`. The corresponding profile keys
`cookie` and `cookie-on-stdin` are ignored.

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

You can also put `proxy = 127.0.0.1:1180` in the profile.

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
