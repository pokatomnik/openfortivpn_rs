//! Generic paged form used by the connection wizard/editor and the settings screen.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::config::{is_ipv4_route, normalize_trusted_cert, parse_port, Config, TlsVersion};
use crate::store::AppSettings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Number,
    Bool,
    Choice(&'static [&'static str]),
}

pub struct FieldDef<T> {
    pub label: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub page: usize,
    pub get: fn(&T) -> String,
    pub set: fn(&mut T, &str) -> Result<(), String>,
    /// Field cannot be edited once the object exists (profile name).
    pub create_only: bool,
}

pub struct Form<T> {
    pub title: String,
    pub pages: &'static [&'static str],
    pub defs: Vec<FieldDef<T>>,
    pub values: Vec<String>,
    pub page: usize,
    pub focus: usize,
    pub error: Option<String>,
    pub creating: bool,
    base: T,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FormOutcome {
    None,
    Cancel,
    Save,
}

impl<T: Clone> Form<T> {
    pub fn new(
        title: impl Into<String>,
        pages: &'static [&'static str],
        defs: Vec<FieldDef<T>>,
        base: T,
        creating: bool,
    ) -> Self {
        let values = defs.iter().map(|def| (def.get)(&base)).collect();
        let mut form = Self {
            title: title.into(),
            pages,
            defs,
            values,
            page: 0,
            focus: 0,
            error: None,
            creating,
            base,
        };
        form.focus = form.page_fields(0).first().copied().unwrap_or(0);
        form
    }

    pub fn page_fields(&self, page: usize) -> Vec<usize> {
        (0..self.defs.len())
            .filter(|&i| self.defs[i].page == page)
            .collect()
    }

    pub fn is_locked(&self, index: usize) -> bool {
        self.defs[index].create_only && !self.creating
    }

    /// Builds the edited object, or returns the index of the first invalid field.
    pub fn build(&self) -> Result<T, (usize, String)> {
        let mut value = self.base.clone();
        for (index, def) in self.defs.iter().enumerate() {
            if self.is_locked(index) {
                continue;
            }
            (def.set)(&mut value, self.values[index].trim()).map_err(|err| (index, err))?;
        }
        Ok(value)
    }

    fn goto_page(&mut self, page: usize) {
        self.page = page.min(self.pages.len() - 1);
        self.focus = self.page_fields(self.page).first().copied().unwrap_or(0);
    }

    fn move_focus(&mut self, forward: bool) {
        let all: Vec<usize> = (0..self.defs.len()).collect();
        let pos = all.iter().position(|&i| i == self.focus).unwrap_or(0);
        let next = if forward {
            (pos + 1) % all.len()
        } else {
            (pos + all.len() - 1) % all.len()
        };
        self.focus = all[next];
        self.page = self.defs[self.focus].page;
    }

    pub fn on_key(&mut self, key: KeyEvent) -> FormOutcome {
        self.error = None;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let index = self.focus;
        let locked = self.is_locked(index);
        match key.code {
            KeyCode::Esc => return FormOutcome::Cancel,
            KeyCode::Char('s') if ctrl => return self.try_save(),
            KeyCode::F(2) => return self.try_save(),
            KeyCode::Tab | KeyCode::Down => self.move_focus(true),
            KeyCode::BackTab | KeyCode::Up => self.move_focus(false),
            KeyCode::PageDown => self.goto_page(self.page + 1),
            KeyCode::PageUp => self.goto_page(self.page.saturating_sub(1)),
            KeyCode::Enter => {
                if index + 1 == self.defs.len() {
                    return self.try_save();
                }
                self.move_focus(true);
            }
            KeyCode::Left | KeyCode::Right if !locked => {
                self.cycle(index, key.code == KeyCode::Right)
            }
            KeyCode::Char(' ') if !locked && self.defs[index].kind == Kind::Bool => {
                self.cycle(index, true)
            }
            KeyCode::Backspace if !locked && self.is_text(index) => {
                self.values[index].pop();
            }
            KeyCode::Char('u') if ctrl && !locked && self.is_text(index) => {
                self.values[index].clear();
            }
            KeyCode::Char(ch) if !ctrl && !locked && self.accepts_char(index, ch) => {
                self.values[index].push(ch);
            }
            _ => {}
        }
        FormOutcome::None
    }

    fn is_text(&self, index: usize) -> bool {
        matches!(self.defs[index].kind, Kind::Text | Kind::Number)
    }

    fn accepts_char(&self, index: usize, ch: char) -> bool {
        match self.defs[index].kind {
            Kind::Text => !ch.is_control(),
            Kind::Number => ch.is_ascii_digit(),
            _ => false,
        }
    }

    fn cycle(&mut self, index: usize, forward: bool) {
        match self.defs[index].kind {
            Kind::Bool => {
                let on = self.values[index] == "yes";
                self.values[index] = if on { "no" } else { "yes" }.to_owned();
            }
            Kind::Choice(options) => {
                let pos = options
                    .iter()
                    .position(|option| *option == self.values[index])
                    .unwrap_or(0);
                let next = if forward {
                    (pos + 1) % options.len()
                } else {
                    (pos + options.len() - 1) % options.len()
                };
                self.values[index] = options[next].to_owned();
            }
            _ => {}
        }
    }

    fn try_save(&mut self) -> FormOutcome {
        match self.build() {
            Ok(_) => FormOutcome::Save,
            Err((index, message)) => {
                self.focus = index;
                self.page = self.defs[index].page;
                self.error = Some(format!("{}: {message}", self.defs[index].label));
                FormOutcome::None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Connection profile form
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProfileDraft {
    pub name: String,
    pub config: Config,
}

pub const PROFILE_PAGES: &[&str] = &["Gateway", "Authentication", "TLS", "Network", "pppd"];
const TLS_CHOICES: &[&str] = &["", "1.0", "1.1", "1.2", "1.3"];

fn yes_no(value: bool) -> String {
    if value { "yes" } else { "no" }.to_owned()
}

fn opt(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

fn set_opt(target: &mut Option<String>, value: &str) {
    *target = (!value.is_empty()).then(|| value.to_owned());
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split([',', ' '])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

macro_rules! text_opt {
    ($label:expr, $help:expr, $page:expr, $field:ident) => {
        FieldDef::<ProfileDraft> {
            label: $label,
            help: $help,
            kind: Kind::Text,
            page: $page,
            get: |d| opt(&d.config.$field),
            set: |d, v| {
                set_opt(&mut d.config.$field, v);
                Ok(())
            },
            create_only: false,
        }
    };
}

macro_rules! flag {
    ($label:expr, $help:expr, $page:expr, $field:ident) => {
        FieldDef::<ProfileDraft> {
            label: $label,
            help: $help,
            kind: Kind::Bool,
            page: $page,
            get: |d| yes_no(d.config.$field),
            set: |d, v| {
                d.config.$field = v == "yes";
                Ok(())
            },
            create_only: false,
        }
    };
}

pub fn profile_form(draft: ProfileDraft, creating: bool) -> Form<ProfileDraft> {
    let title = if creating {
        "New connection".to_owned()
    } else {
        format!("Edit connection: {}", draft.name)
    };
    let defs: Vec<FieldDef<ProfileDraft>> = vec![
        FieldDef {
            label: "Profile name",
            help: "File name in ~/.openfortivpn_rs/connections (cannot change later)",
            kind: Kind::Text,
            page: 0,
            get: |d| d.name.clone(),
            set: |d, v| {
                crate::store::validate_profile_name(v).map_err(|e| e.to_string())?;
                d.name = v.to_owned();
                Ok(())
            },
            create_only: true,
        },
        FieldDef {
            label: "Gateway host",
            help: "VPN gateway host name or IP",
            kind: Kind::Text,
            page: 0,
            get: |d| d.config.gateway_host.clone(),
            set: |d, v| {
                if v.is_empty() || v.contains(char::is_whitespace) || v.contains('/') {
                    return Err("enter a host name or IP address".to_owned());
                }
                d.config.gateway_host = v.to_owned();
                Ok(())
            },
            create_only: false,
        },
        FieldDef {
            label: "Gateway port",
            help: "TCP port, usually 443 or 8443",
            kind: Kind::Number,
            page: 0,
            get: |d| d.config.gateway_port.to_string(),
            set: |d, v| {
                d.config.gateway_port =
                    parse_port("port", v).map_err(|_| "port must be 1-65535")?;
                Ok(())
            },
            create_only: false,
        },
        text_opt!("Realm", "Authentication realm (optional)", 0, realm),
        text_opt!("SNI", "Override the TLS server name (optional)", 0, sni),
        FieldDef {
            label: "Username",
            help: "Account name; the password is asked on connect and never stored",
            kind: Kind::Text,
            page: 1,
            get: |d| d.config.username.clone(),
            set: |d, v| {
                d.config.username = v.to_owned();
                Ok(())
            },
            create_only: false,
        },
        FieldDef {
            label: "SAML login port",
            help: "Local callback port for SAML login; empty disables SAML",
            kind: Kind::Number,
            page: 1,
            get: |d| {
                d.config
                    .saml_port
                    .map(|p| p.to_string())
                    .unwrap_or_default()
            },
            set: |d, v| {
                d.config.saml_port = if v.is_empty() {
                    None
                } else {
                    Some(parse_port("saml-login", v).map_err(|_| "port must be 1-65535")?)
                };
                Ok(())
            },
            create_only: false,
        },
        text_opt!(
            "OTP prompt",
            "Search the OTP prompt starting with this text",
            1,
            otp_prompt
        ),
        FieldDef {
            label: "OTP delay (s)",
            help: "Seconds to wait before sending the OTP",
            kind: Kind::Number,
            page: 1,
            get: |d| d.config.otp_delay.to_string(),
            set: |d, v| {
                d.config.otp_delay = if v.is_empty() {
                    0
                } else {
                    v.parse().map_err(|_| "too large")?
                };
                Ok(())
            },
            create_only: false,
        },
        flag!(
            "No FTM push",
            "Do not use FortiToken Mobile push",
            1,
            no_ftm_push
        ),
        text_opt!(
            "Pinentry",
            "pinentry program for secret input (optional)",
            1,
            pinentry
        ),
        text_opt!(
            "User certificate",
            "PEM client certificate path",
            1,
            user_cert
        ),
        text_opt!("User key", "PEM client key path", 1, user_key),
        text_opt!("CA file", "Custom CA bundle path", 2, ca_file),
        FieldDef {
            label: "Trusted cert SHA-256",
            help: "Pinned gateway certificate digest(s), comma separated",
            kind: Kind::Text,
            page: 2,
            get: |d| d.config.trusted_certs.join(", "),
            set: |d, v| {
                d.config.trusted_certs = split_list(v)
                    .into_iter()
                    .map(|digest| normalize_trusted_cert(digest).map_err(|e| e.to_string()))
                    .collect::<Result<_, _>>()?;
                Ok(())
            },
            create_only: false,
        },
        flag!(
            "Insecure SSL",
            "Disable certificate verification (dangerous)",
            2,
            insecure_ssl
        ),
        FieldDef {
            label: "Minimum TLS",
            help: "Minimum TLS version (rustls supports 1.2+)",
            kind: Kind::Choice(TLS_CHOICES),
            page: 2,
            get: |d| {
                d.config
                    .min_tls
                    .clone()
                    .map(String::from)
                    .unwrap_or_default()
            },
            set: |d, v| {
                d.config.min_tls = if v.is_empty() {
                    None
                } else {
                    Some(TlsVersion::try_from(v.to_owned()).map_err(|e| e.to_string())?)
                };
                Ok(())
            },
            create_only: false,
        },
        FieldDef {
            label: "User agent",
            help: "HTTP User-Agent header",
            kind: Kind::Text,
            page: 2,
            get: |d| d.config.user_agent.clone(),
            set: |d, v| {
                if v.is_empty() {
                    return Err("must not be empty".to_owned());
                }
                d.config.user_agent = v.to_owned();
                Ok(())
            },
            create_only: false,
        },
        flag!(
            "Set routes",
            "Install routes received from the gateway",
            3,
            set_routes
        ),
        flag!(
            "Set DNS",
            "Configure DNS servers from the gateway",
            3,
            set_dns
        ),
        flag!(
            "Half-internet routes",
            "Use 0.0.0.0/1 + 128.0.0.0/1 instead of a default route",
            3,
            half_internet_routes
        ),
        flag!(
            "Use resolvconf",
            "Update DNS through resolvconf when available",
            3,
            use_resolvconf
        ),
        FieldDef {
            label: "Routes blacklist",
            help: "IPv4 CIDRs never routed through the VPN, comma separated",
            kind: Kind::Text,
            page: 3,
            get: |d| d.config.routes_blacklist.join(", "),
            set: |d, v| {
                let routes = split_list(v);
                if let Some(bad) = routes.iter().find(|route| !is_ipv4_route(route)) {
                    return Err(format!("{bad:?} is not an IPv4 CIDR"));
                }
                d.config.routes_blacklist = routes;
                Ok(())
            },
            create_only: false,
        },
        text_opt!(
            "Interface name",
            "Preferred PPP interface name",
            3,
            iface_name
        ),
        FieldDef {
            label: "SOCKS5 proxy",
            help: "host:port; set to run in userspace proxy mode (no root, no system tunnel)",
            kind: Kind::Text,
            page: 3,
            get: |d| d.config.proxy.map(|a| a.to_string()).unwrap_or_default(),
            set: |d, v| {
                d.config.proxy = if v.is_empty() {
                    None
                } else {
                    Some(
                        v.parse()
                            .map_err(|_| "expected host:port such as 127.0.0.1:1080")?,
                    )
                };
                Ok(())
            },
            create_only: false,
        },
        flag!(
            "pppd: use peer DNS",
            "Ask pppd for DNS server addresses",
            4,
            pppd_use_peerdns
        ),
        flag!(
            "pppd: accept remote",
            "Pass the accept-remote option",
            4,
            pppd_accept_remote
        ),
        text_opt!("pppd interface", "pppd ifname", 4, pppd_ifname),
        text_opt!("pppd log", "pppd log file", 4, pppd_log),
        text_opt!("pppd plugin", "pppd plugin", 4, pppd_plugin),
        text_opt!("pppd ipparam", "pppd ipparam", 4, pppd_ipparam),
        text_opt!("pppd call", "pppd call name", 4, pppd_call),
        text_opt!(
            "ppp system",
            "Use this ppp binary instead of pppd (macOS)",
            4,
            ppp_system
        ),
    ];
    Form::new(title, PROFILE_PAGES, defs, draft, creating)
}

// ---------------------------------------------------------------------------
// Application settings form
// ---------------------------------------------------------------------------

pub const SETTINGS_PAGES: &[&str] = &["Application"];

pub fn settings_form(settings: AppSettings) -> Form<AppSettings> {
    let defs: Vec<FieldDef<AppSettings>> = vec![
        FieldDef {
            label: "Log verbosity",
            help: "0 mute, 1 error, 2 warn, 3 info, 4 debug, 6 debug-all",
            kind: Kind::Number,
            page: 0,
            get: |s| s.log_verbosity.to_string(),
            set: |s, v| {
                let level: u8 = v.parse().map_err(|_| "enter a number 0-6")?;
                if level > crate::config::MAX_LOG_VERBOSITY {
                    return Err("enter a number 0-6".to_owned());
                }
                s.log_verbosity = level;
                Ok(())
            },
            create_only: false,
        },
        FieldDef {
            label: "Log buffer lines",
            help: "Log lines kept on the dashboard (100-100000)",
            kind: Kind::Number,
            page: 0,
            get: |s| s.log_buffer_lines.to_string(),
            set: |s, v| {
                let lines: usize = v.parse().map_err(|_| "enter a number")?;
                if !(100..=100_000).contains(&lines) {
                    return Err("must be between 100 and 100000".to_owned());
                }
                s.log_buffer_lines = lines;
                Ok(())
            },
            create_only: false,
        },
        FieldDef {
            label: "Confirm quit",
            help: "Ask before quitting while connected",
            kind: Kind::Bool,
            page: 0,
            get: |s| yes_no(s.confirm_quit),
            set: |s, v| {
                s.confirm_quit = v == "yes";
                Ok(())
            },
            create_only: false,
        },
    ];
    Form::new(
        "Application settings",
        SETTINGS_PAGES,
        defs,
        settings,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyEventKind;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Press)
    }

    fn type_text(form: &mut Form<ProfileDraft>, text: &str) {
        for ch in text.chars() {
            form.on_key(key(KeyCode::Char(ch)));
        }
    }

    fn new_form() -> Form<ProfileDraft> {
        profile_form(
            ProfileDraft {
                name: String::new(),
                config: Config::default(),
            },
            true,
        )
    }

    #[test]
    fn typing_fills_fields_and_save_builds_config() {
        let mut form = new_form();
        type_text(&mut form, "work");
        form.on_key(key(KeyCode::Tab));
        type_text(&mut form, "vpn.example");
        form.on_key(key(KeyCode::Tab));
        for _ in 0..3 {
            form.on_key(key(KeyCode::Backspace));
        }
        type_text(&mut form, "8443");

        assert_eq!(
            form.on_key(KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE)),
            FormOutcome::Save
        );
        let draft = form.build().unwrap();
        assert_eq!(draft.name, "work");
        assert_eq!(draft.config.gateway_host, "vpn.example");
        assert_eq!(draft.config.gateway_port, 8443);
    }

    #[test]
    fn invalid_field_blocks_save_and_focuses_it() {
        let mut form = new_form();
        type_text(&mut form, "work");
        // host left empty
        let outcome = form.on_key(KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE));
        assert_eq!(outcome, FormOutcome::None);
        assert_eq!(form.focus, 1);
        assert!(form.error.as_deref().unwrap().starts_with("Gateway host"));
    }

    #[test]
    fn page_navigation_and_toggles() {
        let mut form = new_form();
        form.on_key(key(KeyCode::PageDown));
        assert_eq!(form.page, 1);
        assert_eq!(form.defs[form.focus].label, "Username");

        form.on_key(key(KeyCode::PageDown));
        form.on_key(key(KeyCode::PageDown));
        assert_eq!(form.page, 3);
        let set_routes = form.focus;
        assert_eq!(form.values[set_routes], "yes");
        form.on_key(key(KeyCode::Char(' ')));
        assert_eq!(form.values[set_routes], "no");
        assert!(!form.build_after_name().config.set_routes);

        form.on_key(key(KeyCode::PageUp));
        assert_eq!(form.page, 2);
    }

    #[test]
    fn choice_cycles_and_number_rejects_letters() {
        let mut form = new_form();
        form.goto_page(2);
        let tls = form
            .defs
            .iter()
            .position(|d| d.label == "Minimum TLS")
            .unwrap();
        form.focus = tls;
        form.on_key(key(KeyCode::Right));
        form.on_key(key(KeyCode::Right));
        form.on_key(key(KeyCode::Right));
        assert_eq!(form.values[tls], "1.2");

        form.goto_page(0);
        form.focus = 2;
        let before = form.values[2].clone();
        form.on_key(key(KeyCode::Char('x')));
        assert_eq!(form.values[2], before);
    }

    #[test]
    fn existing_profile_name_is_locked() {
        let mut config = Config::default();
        config.gateway_host = "vpn.example".to_owned();
        let mut form = profile_form(
            ProfileDraft {
                name: "work".to_owned(),
                config,
            },
            false,
        );
        type_text(&mut form, "zzz");
        assert_eq!(form.values[0], "work");
        assert_eq!(form.build().unwrap().name, "work");
    }

    #[test]
    fn validates_lists_and_proxy() {
        let mut form = new_form();
        type_text(&mut form, "n");
        form.focus = 1;
        type_text(&mut form, "h");
        let routes = form
            .defs
            .iter()
            .position(|d| d.label == "Routes blacklist")
            .unwrap();
        form.values[routes] = "10.0.0.0/8, nope".to_owned();
        assert!(form.build().is_err());
        form.values[routes] = "10.0.0.0/8, 192.168.0.0/16".to_owned();
        assert_eq!(form.build().unwrap().config.routes_blacklist.len(), 2);

        let proxy = form
            .defs
            .iter()
            .position(|d| d.label == "SOCKS5 proxy")
            .unwrap();
        form.values[proxy] = "bad".to_owned();
        assert!(form.build().is_err());
        form.values[proxy] = "127.0.0.1:1080".to_owned();
        assert!(form.build().unwrap().config.proxy.is_some());
    }

    #[test]
    fn settings_form_validates_ranges() {
        let mut form = settings_form(AppSettings::default());
        form.values[0] = "9".to_owned();
        assert!(form.build().is_err());
        form.values[0] = "4".to_owned();
        form.values[1] = "50".to_owned();
        assert!(form.build().is_err());
        form.values[1] = "500".to_owned();
        form.values[2] = "no".to_owned();
        let settings = form.build().unwrap();
        assert_eq!(settings.log_verbosity, 4);
        assert_eq!(settings.log_buffer_lines, 500);
        assert!(!settings.confirm_quit);
    }

    impl Form<ProfileDraft> {
        fn build_after_name(&mut self) -> ProfileDraft {
            self.values[0] = "n".to_owned();
            self.values[1] = "h".to_owned();
            self.build().unwrap()
        }
    }
}
