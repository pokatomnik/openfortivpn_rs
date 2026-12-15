use std::fs;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::Path;

use serde::de::{self, IgnoredAny};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{OpenfortivpnError, Result};

pub const DEFAULT_GATEWAY_PORT: u16 = 443;
pub const SHA256_DIGEST_HEX_LEN: usize = 64;
pub const DEFAULT_LOG_VERBOSITY: u8 = 3;
pub const MAX_LOG_VERBOSITY: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum TlsVersion {
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl From<TlsVersion> for String {
    fn from(value: TlsVersion) -> Self {
        match value {
            TlsVersion::Tls10 => "1.0",
            TlsVersion::Tls11 => "1.1",
            TlsVersion::Tls12 => "1.2",
            TlsVersion::Tls13 => "1.3",
        }
        .to_owned()
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    #[serde(rename = "host")]
    pub gateway_host: String,
    #[serde(rename = "port", deserialize_with = "deserialize_port")]
    pub gateway_port: u16,
    pub username: String,
    pub password: Option<String>,
    #[serde(deserialize_with = "ignore_profile_value", skip_serializing)]
    pub cookie: Option<String>,
    #[serde(deserialize_with = "ignore_profile_value", skip_serializing)]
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
    /// Serializes the profile as TOML. Only keys that differ from the defaults are
    /// written (plus `host`, `port` and `username`, which identify the connection).
    pub fn to_toml_string(&self) -> Result<String> {
        let to_table = |config: &Config| -> Result<toml::Table> {
            toml::Table::try_from(config)
                .map_err(|error| OpenfortivpnError::InvalidConfig(format!(": {error}")))
        };
        let mut table = to_table(self)?;
        let defaults = to_table(&Config::default())?;
        table.retain(|key, value| {
            matches!(key, "host" | "port" | "username") || defaults.get(key) != Some(value)
        });
        toml::to_string(&table)
            .map_err(|error| OpenfortivpnError::InvalidConfig(format!(": {error}")))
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

pub fn is_ipv4_route(route: &str) -> bool {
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

pub fn normalize_trusted_cert(mut digest: String) -> Result<String> {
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

pub fn parse_port(key: &str, value: &str) -> Result<u16> {
    value
        .parse::<NonZeroU16>()
        .map(NonZeroU16::get)
        .map_err(|_| OpenfortivpnError::BadPort {
            key: key.to_owned(),
            value: value.to_owned(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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
    fn toml_round_trip_writes_only_non_default_keys() {
        let mut cfg = Config::default();
        cfg.gateway_host = "vpn.example".to_owned();
        cfg.gateway_port = 8443;
        cfg.username = "alice".to_owned();
        cfg.set_dns = false;
        cfg.min_tls = Some(TlsVersion::Tls12);
        cfg.proxy = Some("127.0.0.1:1080".parse().unwrap());
        cfg.routes_blacklist = vec!["10.0.0.0/8".to_owned()];
        cfg.trusted_certs = vec![DIGEST_A.to_ascii_lowercase()];
        cfg.cookie = Some("SVPNCOOKIE=secret".to_owned());

        let text = cfg.to_toml_string().unwrap();
        assert!(!text.contains("secret"), "cookie must never be written");
        assert!(!text.contains("set-routes"), "default keys are omitted");
        assert!(text.contains("routesBlacklist"));

        let mut expected = cfg.clone();
        expected.cookie = None;
        assert_eq!(Config::parse_config_file(&text).unwrap(), expected);
    }

    #[test]
    fn empty_config_serializes_identifying_keys_only() {
        let text = Config::default().to_toml_string().unwrap();
        assert!(text.contains("host"));
        assert!(!text.contains("set-dns"));
        assert_eq!(Config::parse_config_file(&text).unwrap(), Config::default());
    }

    #[test]
    fn prefixes_svpn_cookie_when_missing() {
        assert_eq!(svpn_cookie_with_prefix("abc"), "SVPNCOOKIE=abc");
        assert_eq!(svpn_cookie_with_prefix("SVPNCOOKIE=abc"), "SVPNCOOKIE=abc");
    }
}
