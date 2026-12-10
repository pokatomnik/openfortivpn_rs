use std::fs;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::Path;

use serde::de::{self, IgnoredAny};
use serde::{Deserialize, Deserializer};

use crate::cli::Cli;
use crate::error::{OpenfortivpnError, Result};

pub const DEFAULT_GATEWAY_PORT: u16 = 443;
pub const SHA256_DIGEST_HEX_LEN: usize = 64;
pub const DEFAULT_LOG_VERBOSITY: u8 = 3;
pub const MAX_LOG_VERBOSITY: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum TlsVersion {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl TryFrom<String> for TlsVersion {
    type Error = OpenfortivpnError;

    fn try_from(value: String) -> Result<Self> {
        match value.as_str() {
            "1.0" => Ok(Self::Tls10),
            "1.1" => Ok(Self::Tls11),
            "1.2" => Ok(Self::Tls12),
            "1.3" => Ok(Self::Tls13),
            _ => Err(OpenfortivpnError::BadTlsVersion(value)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    #[serde(rename = "host")]
    pub gateway_host: String,
    #[serde(rename = "port", deserialize_with = "deserialize_port")]
    pub gateway_port: u16,
    pub username: String,
    pub password: Option<String>,
    #[serde(deserialize_with = "ignore_profile_value")]
    pub cookie: Option<String>,
    #[serde(deserialize_with = "ignore_profile_value")]
    pub cookie_on_stdin: bool,
    #[serde(rename = "saml-login", deserialize_with = "deserialize_optional_port")]
    pub saml_port: Option<u16>,
    #[serde(skip)]
    pub saml_session_id: Option<String>,
    pub otp: Option<String>,
    pub otp_prompt: Option<String>,
    pub otp_delay: u32,
    pub no_ftm_push: bool,
    pub pinentry: Option<String>,
    pub realm: Option<String>,
    #[serde(rename = "ifname")]
    pub iface_name: Option<String>,
    pub sni: Option<String>,
    pub set_routes: bool,
    #[serde(
        rename = "routesBlacklist",
        deserialize_with = "deserialize_routes_blacklist"
    )]
    pub routes_blacklist: Vec<String>,
    pub set_dns: bool,
    pub half_internet_routes: bool,
    pub use_syslog: bool,
    #[serde(skip)]
    pub log_verbosity: u8,
    pub use_resolvconf: bool,
    pub user_agent: String,
    pub hostcheck: Option<String>,
    pub check_virtual_desktop: Option<String>,
    pub pppd_use_peerdns: bool,
    pub pppd_log: Option<String>,
    pub pppd_plugin: Option<String>,
    pub pppd_ipparam: Option<String>,
    pub pppd_ifname: Option<String>,
    pub pppd_call: Option<String>,
    pub pppd_accept_remote: bool,
    pub ppp_system: Option<String>,
    pub ca_file: Option<String>,
    pub user_cert: Option<String>,
    pub user_key: Option<String>,
    pub pem_passphrase: Option<String>,
    pub insecure_ssl: bool,
    pub cipher_list: Option<String>,
    pub min_tls: Option<TlsVersion>,
    pub seclevel_1: bool,
    #[serde(
        rename = "trusted-cert",
        deserialize_with = "deserialize_trusted_certs"
    )]
    pub trusted_certs: Vec<String>,
    pub proxy: Option<SocketAddr>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            gateway_host: String::new(),
            gateway_port: DEFAULT_GATEWAY_PORT,
            username: String::new(),
            password: None,
            cookie: None,
            cookie_on_stdin: false,
            saml_port: None,
            saml_session_id: None,
            otp: None,
            otp_prompt: None,
            otp_delay: 0,
            no_ftm_push: false,
            pinentry: None,
            realm: None,
            iface_name: None,
            sni: None,
            set_routes: true,
            routes_blacklist: Vec::new(),
            set_dns: true,
            half_internet_routes: false,
            use_syslog: false,
            log_verbosity: DEFAULT_LOG_VERBOSITY,
            use_resolvconf: true,
            user_agent: "Mozilla/5.0 SV1".to_owned(),
            hostcheck: None,
            check_virtual_desktop: None,
            pppd_use_peerdns: false,
            pppd_log: None,
            pppd_plugin: None,
            pppd_ipparam: None,
            pppd_ifname: None,
            pppd_call: None,
            // Matches current non-legacy pppd default in main.c.
            pppd_accept_remote: true,
            ppp_system: None,
            ca_file: None,
            user_cert: None,
            user_key: None,
            pem_passphrase: None,
            insecure_ssl: false,
            cipher_list: None,
            min_tls: None,
            seclevel_1: false,
            trusted_certs: Vec::new(),
            proxy: None,
        }
    }
}

impl Config {
    pub fn from_sources(cli: &Cli) -> Result<Self> {
        let mut cfg = match &cli.config {
            Some(path) => Self::from_file(path)?,
            None => Self::default(),
        };

        cfg.apply_cli(cli)?;
        Ok(cfg)
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let contents = fs::read_to_string(path)?;
        Self::parse_config_file(&contents)
    }

    pub fn parse_config_file(contents: &str) -> Result<Self> {
        toml::from_str(contents).map_err(|error| {
            // TOML errors may include source text or values. Report only the location.
            let location = error
                .span()
                .and_then(|span| contents.get(..span.start))
                .map(|before| {
                    let line = before.bytes().filter(|&byte| byte == b'\n').count() + 1;
                    let column = before
                        .rsplit('\n')
                        .next()
                        .unwrap_or_default()
                        .chars()
                        .count()
                        + 1;
                    format!(" at line {line}, column {column}")
                })
                .unwrap_or_default();
            OpenfortivpnError::InvalidConfig(location)
        })
    }

    fn apply_cli(&mut self, cli: &Cli) -> Result<()> {
        if let Some(gateway) = &cli.gateway {
            let (host, port) = parse_gateway(gateway)?;
            self.gateway_host = host;
            if let Some(port) = port {
                self.gateway_port = port;
            }
        }

        if let Some(value) = &cli.username {
            self.username = value.clone();
        }
        if let Some(value) = &cli.password {
            self.password = Some(value.clone());
        }
        if let Some(value) = &cli.cookie {
            self.cookie = Some(svpn_cookie_with_prefix(value));
        }
        if cli.cookie_on_stdin {
            self.cookie_on_stdin = true;
        }
        if let Some(value) = cli.saml_login {
            self.saml_port = Some(value);
        }
        if let Some(value) = &cli.otp {
            self.otp = Some(value.clone());
        }
        if let Some(value) = &cli.otp_prompt {
            self.otp_prompt = Some(value.clone());
        }
        if let Some(value) = cli.otp_delay {
            self.otp_delay = value;
        }
        if cli.no_ftm_push {
            self.no_ftm_push = true;
        }
        if let Some(value) = &cli.pinentry {
            self.pinentry = Some(value.clone());
        }
        if let Some(value) = &cli.realm {
            self.realm = Some(value.clone());
        }
        if let Some(value) = &cli.ifname {
            self.iface_name = Some(value.clone());
        }
        if let Some(value) = &cli.sni {
            self.sni = Some(value.clone());
        }
        if let Some(value) = cli.set_routes {
            self.set_routes = value;
        }
        if cli.no_routes {
            self.set_routes = false;
        }
        if let Some(value) = cli.half_internet_routes {
            self.half_internet_routes = value;
        }
        if let Some(value) = cli.set_dns {
            self.set_dns = value;
        }
        if cli.no_dns {
            self.set_dns = false;
        }
        if let Some(value) = &cli.ca_file {
            self.ca_file = Some(value.clone());
        }
        if let Some(value) = &cli.user_cert {
            self.user_cert = Some(value.clone());
        }
        if let Some(value) = &cli.user_key {
            self.user_key = Some(value.clone());
        }
        if let Some(value) = &cli.pem_passphrase {
            self.pem_passphrase = Some(value.clone());
        }
        if cli.use_syslog {
            self.use_syslog = true;
        }
        self.log_verbosity = cli_log_verbosity(cli.verbose, cli.quiet);
        if let Some(value) = cli.use_resolvconf {
            self.use_resolvconf = value;
        }
        if let Some(value) = &cli.user_agent {
            self.user_agent = value.clone();
        }
        if let Some(value) = &cli.hostcheck {
            self.hostcheck = Some(value.clone());
        }
        if let Some(value) = &cli.check_virtual_desktop {
            self.check_virtual_desktop = Some(value.clone());
        }
        for digest in &cli.trusted_cert {
            self.trusted_certs
                .push(normalize_trusted_cert(digest.clone())?);
        }
        if cli.insecure_ssl {
            self.insecure_ssl = true;
        }
        if let Some(value) = &cli.cipher_list {
            self.cipher_list = Some(value.clone());
        }
        if let Some(value) = &cli.min_tls {
            self.min_tls = Some(TlsVersion::try_from(value.clone())?);
        }
        if cli.seclevel_1 {
            self.seclevel_1 = true;
        }
        if let Some(value) = cli.pppd_use_peerdns {
            self.pppd_use_peerdns = value;
        }
        if cli.pppd_no_peerdns {
            self.pppd_use_peerdns = false;
        }
        if let Some(value) = &cli.pppd_log {
            self.pppd_log = Some(value.clone());
        }
        if let Some(value) = &cli.pppd_plugin {
            self.pppd_plugin = Some(value.clone());
        }
        if let Some(value) = &cli.pppd_ifname {
            self.pppd_ifname = Some(value.clone());
        }
        if let Some(value) = &cli.pppd_ipparam {
            self.pppd_ipparam = Some(value.clone());
        }
        if let Some(value) = &cli.pppd_call {
            self.pppd_call = Some(value.clone());
        }
        if let Some(value) = cli.pppd_accept_remote {
            self.pppd_accept_remote = value;
        }
        if let Some(value) = &cli.ppp_system {
            self.ppp_system = Some(value.clone());
        }
        if let Some(value) = cli.proxy {
            self.proxy = Some(value);
        }

        Ok(())
    }
}

fn deserialize_port<'de, D>(deserializer: D) -> std::result::Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    NonZeroU16::deserialize(deserializer).map(NonZeroU16::get)
}

fn deserialize_optional_port<'de, D>(deserializer: D) -> std::result::Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_port(deserializer).map(Some)
}

fn ignore_profile_value<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default,
{
    IgnoredAny::deserialize(deserializer)?;
    Ok(T::default())
}

fn deserialize_routes_blacklist<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .filter(|route| is_ipv4_route(route))
        .collect())
}

fn is_ipv4_route(route: &str) -> bool {
    let Some((address, prefix)) = route.split_once('/') else {
        return false;
    };

    // macOS route also accepts IPv4 networks with omitted trailing octets.
    let mut octets = address.split('.');
    octets.clone().count() <= 4
        && octets.all(|octet| {
            (octet.len() == 1 || !octet.starts_with('0'))
                && octet.bytes().all(|byte| byte.is_ascii_digit())
                && octet.parse::<u8>().is_ok()
        })
        && prefix.bytes().all(|byte| byte.is_ascii_digit())
        && prefix.parse::<u8>().is_ok_and(|prefix| prefix <= 32)
}

fn deserialize_trusted_certs<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum TrustedCerts {
        Single(String),
        List(Vec<String>),
    }

    let digests = match TrustedCerts::deserialize(deserializer)? {
        TrustedCerts::Single(digest) => vec![digest],
        TrustedCerts::List(digests) => digests,
    };
    digests
        .into_iter()
        .map(|digest| normalize_trusted_cert(digest).map_err(de::Error::custom))
        .collect()
}

fn normalize_trusted_cert(mut digest: String) -> Result<String> {
    if digest.len() != SHA256_DIGEST_HEX_LEN || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(OpenfortivpnError::BadCertificateDigest(digest));
    }
    digest.make_ascii_lowercase();
    Ok(digest)
}

pub fn svpn_cookie_with_prefix(value: &str) -> String {
    if value.starts_with("SVPNCOOKIE=") {
        value.to_owned()
    } else {
        format!("SVPNCOOKIE={value}")
    }
}

fn cli_log_verbosity(verbose: u8, quiet: u8) -> u8 {
    let adjusted = i16::from(DEFAULT_LOG_VERBOSITY) + i16::from(verbose) - i16::from(quiet);
    adjusted.clamp(0, i16::from(MAX_LOG_VERBOSITY)) as u8
}

pub fn parse_bool(value: &str) -> Result<bool> {
    if value.is_empty() {
        return Ok(false);
    }
    if value.eq_ignore_ascii_case("true") {
        return Ok(true);
    }
    if value.eq_ignore_ascii_case("false") {
        return Ok(false);
    }
    match value.parse::<u8>() {
        Ok(0) => Ok(false),
        Ok(1) => Ok(true),
        _ => Err(OpenfortivpnError::BadBoolean(value.to_owned())),
    }
}

fn parse_port(key: &str, value: &str) -> Result<u16> {
    value
        .parse::<NonZeroU16>()
        .map(NonZeroU16::get)
        .map_err(|_| OpenfortivpnError::BadPort {
            key: key.to_owned(),
            value: value.to_owned(),
        })
}

fn parse_gateway(value: &str) -> Result<(String, Option<u16>)> {
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return Ok((host.to_owned(), Some(parse_port("gateway", port)?)));
        }
    }
    Ok((value.to_owned(), None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    const DIGEST_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const DIGEST_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const DIGEST_C: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

    #[test]
    fn maps_cli_verbosity_like_c() {
        assert_eq!(cli_log_verbosity(0, 0), 3);
        assert_eq!(cli_log_verbosity(1, 0), 4);
        assert_eq!(cli_log_verbosity(9, 0), 6);
        assert_eq!(cli_log_verbosity(0, 1), 2);
        assert_eq!(cli_log_verbosity(0, 9), 0);
    }

    #[test]
    fn parses_bool_like_c() {
        assert!(!parse_bool("").unwrap());
        assert!(parse_bool("true").unwrap());
        assert!(!parse_bool("false").unwrap());
        assert!(parse_bool("1").unwrap());
        assert!(!parse_bool("0").unwrap());
        assert!(parse_bool("2").is_err());
        assert!(parse_bool("yes").is_err());
    }

    #[test]
    fn parses_toml_profile() {
        let cfg = Config::parse_config_file(&format!(
            r#"
            # comment
            host = "vpn.example"
            port = 8443
            username = 'example-user'
            password = "example#value=with\\slash\"" # inline comment
            set-dns = false
            saml-login = 8020
            ifname = "ppp0"
            min-tls = "1.2"
            proxy = "[::1]:1180"
            otp-delay = 9
            trusted-cert = "{DIGEST_A}"
            "#,
        ))
        .unwrap();

        assert_eq!(cfg.gateway_host, "vpn.example");
        assert_eq!(cfg.gateway_port, 8443);
        assert_eq!(cfg.username, "example-user");
        assert_eq!(cfg.password.as_deref(), Some("example#value=with\\slash\""));
        assert!(!cfg.set_dns);
        assert_eq!(cfg.saml_port, Some(8020));
        assert_eq!(cfg.iface_name.as_deref(), Some("ppp0"));
        assert_eq!(cfg.min_tls, Some(TlsVersion::Tls12));
        assert_eq!(cfg.proxy, Some("[::1]:1180".parse().unwrap()));
        assert_eq!(cfg.otp_delay, 9);
        assert_eq!(cfg.trusted_certs, [DIGEST_A.to_ascii_lowercase()]);
    }

    #[test]
    fn empty_profile_uses_defaults() {
        assert_eq!(
            Config::parse_config_file("# empty profile\n").unwrap(),
            Config::default()
        );
    }

    #[test]
    fn skips_invalid_blacklist_entries_and_preserves_valid_route_text() {
        let cfg = Config::parse_config_file(
            "routesBlacklist = ['1.2.3/24', '4.5.6.7/16', '192.0.2.0/024',
            'broken', '256.0.0.1/32', '192.0.2.0/33', '192.0.2.0/+24', ' 192.0.2.0/24']",
        )
        .unwrap();

        assert_eq!(
            cfg.routes_blacklist,
            ["1.2.3/24", "4.5.6.7/16", "192.0.2.0/024"]
        );
    }

    #[test]
    fn ignores_cookie_settings_in_profile() {
        let cfg = Config::parse_config_file("cookie = 'example'\ncookie-on-stdin = true").unwrap();

        assert_eq!(cfg.cookie, None);
        assert!(!cfg.cookie_on_stdin);
    }

    #[test]
    fn rejects_invalid_profiles() {
        for contents in [
            "host = vpn.example",
            "host = 'one'\nhost = 'two'",
            "unknown-key = true",
            "log-verbosity = 4",
            "saml-session-id = 'example'",
            "set-dns = 0",
            "port = 0",
            "port = 65536",
            "saml-login = 0",
            "otp-delay = -1",
            "otp-delay = 4294967296",
            "min-tls = 1.2",
            "min-tls = '1.4'",
            "proxy = 'invalid-address'",
            "trusted-cert = ['invalid-digest']",
        ] {
            assert!(
                matches!(
                    Config::parse_config_file(contents),
                    Err(OpenfortivpnError::InvalidConfig(_))
                ),
                "accepted an invalid profile: {contents}"
            );
        }
    }

    #[test]
    fn profile_errors_report_location_without_values() {
        let error =
            Config::parse_config_file("host = 'vpn.example'\nport = 'example-value'").unwrap_err();

        assert_eq!(
            error.to_string(),
            "invalid TOML configuration at line 2, column 8"
        );
        assert!(!format!("{error:?}").contains("example-value"));
    }

    #[test]
    fn cli_overrides_profile_and_appends_trusted_certs() {
        let profile = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            profile.path(),
            format!(
                r#"
                host = 'profile.example'
                port = 8443
                username = 'profile-user'
                set-dns = false
                routesBlacklist = ['192.0.2.0/24']
                trusted-cert = ['{DIGEST_A}', '{DIGEST_B}']
                "#,
            ),
        )
        .unwrap();
        let mut cli = Cli::parse_from([
            "openfortivpn",
            "--config",
            profile.path().to_str().unwrap(),
            "cli.example",
            "--username",
            "cli-user",
            "--set-dns=1",
            "--trusted-cert",
            DIGEST_C,
        ]);

        let cfg = Config::from_sources(&cli).unwrap();
        assert_eq!(cfg.gateway_host, "cli.example");
        assert_eq!(cfg.gateway_port, 8443);
        assert_eq!(cfg.username, "cli-user");
        assert!(cfg.set_dns);
        assert_eq!(cfg.routes_blacklist, ["192.0.2.0/24"]);
        assert_eq!(
            cfg.trusted_certs,
            [DIGEST_A, DIGEST_B, DIGEST_C].map(str::to_ascii_lowercase)
        );

        cli.gateway = Some("cli.example:9443".to_owned());
        assert_eq!(Config::from_sources(&cli).unwrap().gateway_port, 9443);
    }

    #[test]
    fn parses_gateway_host_port() {
        assert_eq!(
            parse_gateway("host:8443").unwrap(),
            ("host".to_owned(), Some(8443))
        );
        assert_eq!(parse_gateway("host").unwrap(), ("host".to_owned(), None));
    }

    #[test]
    fn prefixes_svpn_cookie_when_missing() {
        assert_eq!(svpn_cookie_with_prefix("abc"), "SVPNCOOKIE=abc");
        assert_eq!(svpn_cookie_with_prefix("SVPNCOOKIE=abc"), "SVPNCOOKIE=abc");
    }

    #[test]
    fn from_sources_does_not_load_default_config_path() {
        let cli = Cli::parse_from(["openfortivpn", "vpn.example"]);
        let cfg = Config::from_sources(&cli).unwrap();
        assert_eq!(cfg.gateway_host, "vpn.example");
    }
}
