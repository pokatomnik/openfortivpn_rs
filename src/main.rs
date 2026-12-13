use clap::Parser;
use openfortivpn_rs::cli::Cli;
use openfortivpn_rs::error::Result;
use openfortivpn_rs::store::Store;
use openfortivpn_rs::tui;

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.version {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let store = Store::default_location()?;
    tui::run(store, cli.profile)
}
