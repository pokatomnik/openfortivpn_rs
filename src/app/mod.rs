//! Connection orchestration shared by front ends. The connection logic itself
//! lives in [`crate::proxy`] and [`tunnel`]; this module only prepares the
//! configuration (password prompt, SAML, privilege check) and runs it in a thread.

pub mod tunnel;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::auth::saml;
use crate::config::Config;
use crate::error::{OpenfortivpnError, Result};
use crate::events::{self, ConnState, VpnEvent};
use crate::proxy;
use crate::user_input;

/// A running connection attempt on a background thread.
pub struct Connection {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl Connection {
    pub fn spawn(config: Config) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        events::reset_stats();
        let handle = thread::spawn(move || {
            let result = run_connection(config, thread_stop);
            events::emit(VpnEvent::Finished(result.map_err(|err| err.to_string())));
            events::state(ConnState::Idle);
        });
        Self { stop, handle }
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    pub fn join(self) {
        let _ = self.handle.join();
    }
}

/// Runs one full connection attempt (blocking) in the configured mode.
pub fn run_connection(mut config: Config, stop_requested: Arc<AtomicBool>) -> Result<()> {
    events::state(ConnState::Preparing);
    check_gateway(&config)?;
    complete_auth_config(&mut config)?;

    if config.proxy.is_none() {
        tunnel::require_root()?;
    }

    if config.saml_port.is_some() {
        events::state(ConnState::WaitingSaml);
        let stop = stop_requested.clone();
        let saml_session_id =
            saml::wait_for_session_id_until(&config, &move || stop.load(Ordering::SeqCst))?;
        if saml_session_id.is_empty() {
            return Err(OpenfortivpnError::Auth(
                "failed to receive SAML session id".to_owned(),
            ));
        }
        config.saml_session_id = Some(saml_session_id);
    }

    events::state(ConnState::Authenticating);
    if config.proxy.is_some() {
        proxy::run(config, stop_requested)
    } else {
        tunnel::run_tunnel(config, stop_requested)
    }
}

fn check_gateway(config: &Config) -> Result<()> {
    if config.gateway_host.is_empty() {
        return Err(OpenfortivpnError::Auth(
            "Specify a valid host:port couple.".to_owned(),
        ));
    }
    Ok(())
}

/// True when the profile authenticates with username/password and none is stored.
pub fn needs_password(config: &Config) -> bool {
    config.password.is_none()
        && !config.username.is_empty()
        && config.cookie.is_none()
        && config.saml_port.is_none()
}

fn complete_auth_config(config: &mut Config) -> Result<()> {
    if config.username.is_empty()
        && config.cookie.is_none()
        && config.saml_port.is_none()
        && config.user_cert.is_none()
    {
        return Err(OpenfortivpnError::Auth("Specify a username.".to_owned()));
    }

    if needs_password(config) {
        let hint = user_input::secret_hint(
            &config.username,
            config.realm.as_deref(),
            &config.gateway_host,
            "password",
        );
        config.password = Some(user_input::read_secret(
            config.pinentry.as_deref(),
            &hint,
            "VPN account password: ",
        )?);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            gateway_host: "vpn.example".to_owned(),
            username: "alice".to_owned(),
            ..Config::default()
        }
    }

    #[test]
    fn password_needed_only_for_plain_username_login() {
        assert!(needs_password(&config()));

        let mut with_password = config();
        with_password.password = Some("x".to_owned());
        assert!(!needs_password(&with_password));

        let mut saml = config();
        saml.saml_port = Some(8020);
        assert!(!needs_password(&saml));

        let mut cookie = config();
        cookie.cookie = Some("SVPNCOOKIE=x".to_owned());
        assert!(!needs_password(&cookie));

        assert!(!needs_password(&Config::default()));
    }

    #[test]
    fn rejects_missing_gateway_and_username() {
        assert!(check_gateway(&Config::default()).is_err());
        assert!(check_gateway(&config()).is_ok());

        let mut no_user = config();
        no_user.username.clear();
        assert!(matches!(
            complete_auth_config(&mut no_user),
            Err(OpenfortivpnError::Auth(_))
        ));
    }

    #[test]
    fn connection_reports_error_for_invalid_profile_without_network() {
        use std::sync::mpsc;
        // Keep this the only test that installs the global event sender.
        let (tx, rx) = mpsc::channel();
        events::set_sender(Some(tx));
        let connection = Connection::spawn(Config::default());
        connection.join();
        events::set_sender(None);

        let finished = rx
            .try_iter()
            .find_map(|event| match event {
                VpnEvent::Finished(result) => Some(result),
                _ => None,
            })
            .expect("finished event");
        assert!(finished.is_err());
    }
}
