use clap::{ArgAction, Parser};

/// Command-line arguments. All VPN settings live in connection profiles that are
/// created and edited from the TUI; the command line only selects what to open.
#[derive(Debug, Parser)]
#[command(name = "openfortivpn")]
#[command(about = "Terminal UI client for PPP+TLS (Fortinet) VPN services", long_about = None)]
#[command(disable_version_flag = true)]
pub struct Cli {
    /// Show version and exit
    #[arg(long, action = ArgAction::SetTrue)]
    pub version: bool,

    /// Profile to select on start: a profile name from the connections
    /// directory or a path to a TOML profile stored anywhere
    pub profile: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_profile() {
        assert_eq!(Cli::parse_from(["openfortivpn"]).profile, None);
        let cli = Cli::parse_from(["openfortivpn", "work"]);
        assert_eq!(cli.profile.as_deref(), Some("work"));
        assert!(Cli::parse_from(["openfortivpn", "--version"]).version);
    }
}
