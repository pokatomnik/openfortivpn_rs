//! TUI application state and input handling. Rendering lives in `ui.rs`.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::app::Connection;
use crate::config::{svpn_cookie_with_prefix, Config};
use crate::events::{self, ConnState, SessionInfo, VpnEvent};
use crate::logger;
use crate::store::{AppSettings, ProfileEntry, Store};
use crate::tui::form::{profile_form, settings_form, Form, FormOutcome, ProfileDraft};

const LOG_LEVELS: [u8; 4] = [2, 3, 4, 6];
const LOG_PAGE_LINES: usize = 10;

/// A request for a secret coming from the connection thread.
pub struct SecretRequest {
    pub hint: String,
    pub prompt: String,
    pub reply: Sender<Result<String, String>>,
}

pub enum ConfirmAction {
    Delete(usize),
    Quit,
}

pub enum InputAction {
    AddExternalProfile,
}

pub enum Modal {
    Secret {
        prompt: String,
        input: String,
        reply: Sender<Result<String, String>>,
    },
    Confirm {
        text: String,
        action: ConfirmAction,
    },
    Input {
        title: String,
        input: String,
        action: InputAction,
    },
    /// Session cookie (SVPNCOOKIE) entry; connecting with it skips password/OTP login.
    Cookie {
        input: String,
    },
    Message(String),
    Help,
}

pub enum Screen {
    Dashboard,
    /// Wizard/editor; the path is set when an existing profile is edited.
    Profile(Box<Form<ProfileDraft>>, Option<PathBuf>),
    Settings(Box<Form<AppSettings>>),
}

pub struct LogLine {
    pub level: u8,
    pub text: String,
}

pub struct App {
    pub store: Store,
    pub settings: AppSettings,
    pub profiles: Vec<ProfileEntry>,
    pub selected: usize,
    pub screen: Screen,
    pub modal: Option<Modal>,
    pub conn: Option<Connection>,
    pub state: ConnState,
    pub session: Option<SessionInfo>,
    pub active_profile: Option<String>,
    pub logs: VecDeque<LogLine>,
    /// Lines scrolled up from the bottom; 0 follows the newest line.
    pub log_offset: usize,
    /// Whether directional keys control the log instead of the profile list.
    pub log_focused: bool,
    pub connected_since: Option<Instant>,
    pub last_error: Option<String>,
    pub quitting: bool,
    pub should_quit: bool,
    pub reconnect_pending: bool,
    pub rate: (u64, u64),
    rate_sample: (Instant, u64, u64),
}

impl App {
    pub fn new(store: Store, initial_profile: Option<String>) -> Self {
        let mut notices = Vec::new();
        let mut settings = match store.load_settings() {
            Ok(settings) => settings,
            Err(err) => {
                notices.push(format!("settings ignored: {err}"));
                AppSettings::default()
            }
        };
        let mut external = settings.external_profiles.clone();
        let mut wanted = initial_profile.or_else(|| settings.last_profile.clone());

        if let Some(arg) = wanted.clone() {
            let path = expand_tilde(&arg);
            if path.is_file() && !is_in_dir(&path, &store.connections_dir()) {
                let text = path.display().to_string();
                if !external.contains(&text) {
                    external.push(text);
                }
                wanted = path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned());
            }
        }
        settings.external_profiles = external;

        let mut app = Self {
            store,
            settings,
            profiles: Vec::new(),
            selected: 0,
            screen: Screen::Dashboard,
            modal: None,
            conn: None,
            state: ConnState::Idle,
            session: None,
            active_profile: None,
            logs: VecDeque::new(),
            log_offset: 0,
            log_focused: false,
            connected_since: None,
            last_error: None,
            quitting: false,
            should_quit: false,
            reconnect_pending: false,
            rate: (0, 0),
            rate_sample: (Instant::now(), 0, 0),
        };
        app.reload_profiles(wanted.as_deref());
        for notice in notices {
            app.push_log(2, notice);
        }
        if app.profiles.is_empty() {
            app.push_log(
                3,
                "No connections yet - press 'n' to create one.".to_owned(),
            );
        }
        app
    }

    // ----- profiles -------------------------------------------------------

    pub fn reload_profiles(&mut self, select: Option<&str>) {
        let previous = select.map(str::to_owned).or_else(|| {
            self.profiles
                .get(self.selected)
                .map(|entry| entry.name.clone())
        });
        self.profiles = self.store.list_profiles(&self.settings.external_profiles);
        self.selected = previous
            .and_then(|name| self.profiles.iter().position(|entry| entry.name == name))
            .unwrap_or(0)
            .min(self.profiles.len().saturating_sub(1));
    }

    pub fn selected_entry(&self) -> Option<&ProfileEntry> {
        self.profiles.get(self.selected)
    }

    fn save_settings(&mut self) {
        if let Err(err) = self.store.save_settings(&self.settings) {
            self.modal = Some(Modal::Message(format!("Cannot save settings: {err}")));
        }
    }

    // ----- connection control --------------------------------------------

    pub fn connect(&mut self) {
        self.connect_with(None);
    }

    /// Builds the engine configuration for the selected profile.
    fn build_config(&self, cookie: Option<&str>) -> Result<(String, Config), String> {
        let entry = self
            .selected_entry()
            .ok_or_else(|| "No connection selected. Press 'n' to create one.".to_owned())?;
        let mut config = match &entry.config {
            Ok(config) => config.clone(),
            Err(err) => {
                return Err(format!(
                    "Profile '{}' is invalid: {err}\nDelete it (x) and create it again.",
                    entry.name
                ))
            }
        };
        if let Some(cookie) = cookie {
            config.cookie = Some(svpn_cookie_with_prefix(cookie));
        }
        config.log_verbosity = self.settings.log_verbosity;
        Ok((entry.name.clone(), config))
    }

    fn connect_with(&mut self, cookie: Option<&str>) {
        if self.conn.is_some() || self.quitting {
            return;
        }
        let (name, config) = match self.build_config(cookie) {
            Ok(built) => built,
            Err(message) => {
                self.modal = Some(Modal::Message(message));
                return;
            }
        };
        logger::init(false, self.settings.log_verbosity);

        self.settings.last_profile = Some(name.clone());
        self.save_settings();

        self.push_log(3, format!("--- connecting: {name} ---"));
        self.last_error = None;
        self.session = None;
        self.connected_since = None;
        self.state = ConnState::Preparing;
        self.active_profile = Some(name);
        self.rate = (0, 0);
        self.rate_sample = (Instant::now(), 0, 0);
        self.conn = Some(Connection::spawn(config));
    }

    pub fn disconnect(&mut self) {
        self.cancel_pending_secret();
        if let Some(conn) = &self.conn {
            conn.request_stop();
            self.state = ConnState::Disconnecting;
        }
    }

    fn reconnect(&mut self) {
        if self.conn.is_some() {
            self.reconnect_pending = true;
            self.disconnect();
        } else {
            self.connect();
        }
    }

    pub fn begin_quit(&mut self) {
        self.cancel_pending_secret();
        self.reconnect_pending = false;
        match &self.conn {
            Some(conn) => {
                conn.request_stop();
                self.state = ConnState::Disconnecting;
                self.quitting = true;
            }
            None => self.should_quit = true,
        }
    }

    fn request_quit(&mut self) {
        if self.quitting {
            return;
        }
        if self.conn.is_some() && self.settings.confirm_quit {
            self.modal = Some(Modal::Confirm {
                text: "Disconnect and quit?".to_owned(),
                action: ConfirmAction::Quit,
            });
        } else {
            self.begin_quit();
        }
    }

    fn cancel_pending_secret(&mut self) {
        if matches!(self.modal, Some(Modal::Secret { .. })) {
            if let Some(Modal::Secret { reply, .. }) = self.modal.take() {
                let _ = reply.send(Err("input cancelled".to_owned()));
            }
        }
    }

    // ----- events from the engine ----------------------------------------

    pub fn on_secret_request(&mut self, request: SecretRequest) {
        if self.quitting {
            let _ = request.reply.send(Err("input cancelled".to_owned()));
            return;
        }
        self.modal = Some(Modal::Secret {
            prompt: request.prompt,
            input: String::new(),
            reply: request.reply,
        });
        let _ = request.hint;
    }

    pub fn on_vpn_event(&mut self, event: VpnEvent) {
        match event {
            VpnEvent::Log { level, message } => self.push_log(level, message),
            VpnEvent::State(state) => {
                if state == ConnState::Connected && self.connected_since.is_none() {
                    self.connected_since = Some(Instant::now());
                }
                if state != ConnState::Idle || self.conn.is_none() {
                    self.state = state;
                }
            }
            VpnEvent::Session(info) => self.session = Some(*info),
            VpnEvent::Finished(result) => {
                if let Some(conn) = self.conn.take() {
                    conn.join();
                }
                self.state = ConnState::Idle;
                self.connected_since = None;
                match result {
                    Ok(()) => self.push_log(3, "--- disconnected ---".to_owned()),
                    Err(err) => {
                        self.push_log(1, format!("--- disconnected: {err} ---"));
                        self.last_error = Some(err);
                    }
                }
                if self.quitting {
                    self.should_quit = true;
                } else if std::mem::take(&mut self.reconnect_pending) {
                    self.connect();
                }
            }
        }
    }

    pub fn push_log(&mut self, level: u8, text: String) {
        self.logs.push_back(LogLine { level, text });
        while self.logs.len() > self.settings.log_buffer_lines {
            self.logs.pop_front();
        }
        if self.log_offset > 0 {
            // Keep the viewport stable while scrolled back.
            self.log_offset = (self.log_offset + 1).min(self.logs.len().saturating_sub(1));
        }
    }

    /// Periodic housekeeping: traffic rates.
    pub fn on_tick(&mut self) {
        let elapsed = self.rate_sample.0.elapsed();
        if elapsed >= Duration::from_secs(1) {
            let (tx, rx) = events::stats();
            let secs = elapsed.as_secs_f64();
            self.rate = (
                (tx.saturating_sub(self.rate_sample.1) as f64 / secs) as u64,
                (rx.saturating_sub(self.rate_sample.2) as f64 / secs) as u64,
            );
            self.rate_sample = (Instant::now(), tx, rx);
        }
    }

    // ----- input ----------------------------------------------------------

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if self.modal.is_some() {
            self.on_modal_key(key);
            return;
        }
        match &mut self.screen {
            Screen::Dashboard => self.on_dashboard_key(key),
            Screen::Profile(form, _) => {
                let outcome = form.on_key(key);
                self.after_profile_form(outcome);
            }
            Screen::Settings(form) => {
                let outcome = form.on_key(key);
                self.after_settings_form(outcome);
            }
        }
    }

    fn on_dashboard_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c') if ctrl => self.request_quit(),
            KeyCode::Char('q') => self.request_quit(),
            KeyCode::Tab | KeyCode::BackTab => self.log_focused = !self.log_focused,
            KeyCode::Up | KeyCode::Char('k') => {
                if self.log_focused {
                    self.scroll_log_up(1);
                } else {
                    self.selected = self.selected.saturating_sub(1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.log_focused {
                    self.scroll_log_down(1);
                } else if self.selected + 1 < self.profiles.len() {
                    self.selected += 1;
                }
            }
            KeyCode::Enter | KeyCode::Char('c') => self.connect(),
            KeyCode::Char('d') => self.disconnect(),
            KeyCode::Char('r') => self.reconnect(),
            KeyCode::Char('t') => {
                if self.conn.is_none() && !self.quitting {
                    self.modal = Some(Modal::Cookie {
                        input: String::new(),
                    });
                }
            }
            KeyCode::Char('n') => {
                let draft = ProfileDraft {
                    name: String::new(),
                    config: Config::default(),
                };
                self.screen = Screen::Profile(Box::new(profile_form(draft, true)), None);
            }
            KeyCode::Char('e') => self.edit_selected(),
            KeyCode::Char('x') => self.delete_selected(),
            KeyCode::Char('a') => {
                self.modal = Some(Modal::Input {
                    title: "Path to an existing profile (.toml)".to_owned(),
                    input: String::new(),
                    action: InputAction::AddExternalProfile,
                })
            }
            KeyCode::Char('s') => {
                self.screen = Screen::Settings(Box::new(settings_form(self.settings.clone())))
            }
            KeyCode::Char('l') => self.cycle_log_level(),
            KeyCode::Char('?') | KeyCode::F(1) => self.modal = Some(Modal::Help),
            KeyCode::PageUp => self.scroll_log_up(LOG_PAGE_LINES),
            KeyCode::PageDown => self.scroll_log_down(LOG_PAGE_LINES),
            KeyCode::Home => self.log_offset = self.logs.len().saturating_sub(1),
            KeyCode::End => self.log_offset = 0,
            _ => {}
        }
    }

    fn scroll_log_up(&mut self, lines: usize) {
        self.log_offset = self
            .log_offset
            .saturating_add(lines)
            .min(self.logs.len().saturating_sub(1));
    }

    fn scroll_log_down(&mut self, lines: usize) {
        self.log_offset = self.log_offset.saturating_sub(lines);
    }

    fn edit_selected(&mut self) {
        if self.conn.is_some() {
            self.modal = Some(Modal::Message("Disconnect before editing.".to_owned()));
            return;
        }
        let Some(entry) = self.selected_entry() else {
            return;
        };
        match &entry.config {
            Ok(config) => {
                let draft = ProfileDraft {
                    name: entry.name.clone(),
                    config: config.clone(),
                };
                let path = entry.path.clone();
                self.screen = Screen::Profile(Box::new(profile_form(draft, false)), Some(path));
            }
            Err(err) => {
                self.modal = Some(Modal::Message(format!(
                    "Profile '{}' cannot be edited: {err}",
                    entry.name
                )))
            }
        }
    }

    fn delete_selected(&mut self) {
        if self.conn.is_some() {
            self.modal = Some(Modal::Message("Disconnect before deleting.".to_owned()));
            return;
        }
        if let Some(entry) = self.selected_entry() {
            let text = if entry.external {
                format!("Remove '{}' from the list? (the file is kept)", entry.name)
            } else {
                format!("Delete profile '{}'?", entry.name)
            };
            self.modal = Some(Modal::Confirm {
                text,
                action: ConfirmAction::Delete(self.selected),
            });
        }
    }

    fn cycle_log_level(&mut self) {
        let pos = LOG_LEVELS
            .iter()
            .position(|&level| level >= self.settings.log_verbosity)
            .unwrap_or(0);
        let next = if LOG_LEVELS[pos] == self.settings.log_verbosity {
            LOG_LEVELS[(pos + 1) % LOG_LEVELS.len()]
        } else {
            LOG_LEVELS[pos]
        };
        self.settings.log_verbosity = next;
        logger::init(false, next);
        self.save_settings();
    }

    fn after_profile_form(&mut self, outcome: FormOutcome) {
        match outcome {
            FormOutcome::None => {}
            FormOutcome::Cancel => self.screen = Screen::Dashboard,
            FormOutcome::Save => {
                let Screen::Profile(form, path) = &self.screen else {
                    return;
                };
                let Ok(draft) = form.build() else { return };
                let existing = path.clone();
                match self.save_profile(draft, existing) {
                    Ok(name) => {
                        self.screen = Screen::Dashboard;
                        self.reload_profiles(Some(&name));
                    }
                    Err(message) => {
                        if let Screen::Profile(form, _) = &mut self.screen {
                            form.error = Some(message);
                        }
                    }
                }
            }
        }
    }

    fn save_profile(
        &mut self,
        draft: ProfileDraft,
        existing: Option<PathBuf>,
    ) -> Result<String, String> {
        let path = match existing {
            Some(path) => path,
            None => {
                let path = self
                    .store
                    .profile_path(&draft.name)
                    .map_err(|err| err.to_string())?;
                if path.exists() {
                    return Err(format!("a profile named '{}' already exists", draft.name));
                }
                path
            }
        };
        self.store
            .save_profile(&path, &draft.config)
            .map_err(|err| format!("cannot save: {err}"))?;
        Ok(draft.name)
    }

    fn after_settings_form(&mut self, outcome: FormOutcome) {
        match outcome {
            FormOutcome::None => {}
            FormOutcome::Cancel => self.screen = Screen::Dashboard,
            FormOutcome::Save => {
                let Screen::Settings(form) = &self.screen else {
                    return;
                };
                let Ok(edited) = form.build() else { return };
                self.settings = AppSettings {
                    last_profile: self.settings.last_profile.clone(),
                    external_profiles: self.settings.external_profiles.clone(),
                    ..edited
                }
                .normalized();
                logger::init(false, self.settings.log_verbosity);
                while self.logs.len() > self.settings.log_buffer_lines {
                    self.logs.pop_front();
                }
                self.save_settings();
                self.screen = Screen::Dashboard;
            }
        }
    }

    fn on_modal_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let Some(modal) = self.modal.take() else {
            return;
        };
        match modal {
            Modal::Secret {
                prompt,
                mut input,
                reply,
            } => match key.code {
                KeyCode::Enter => {
                    let _ = reply.send(Ok(input));
                }
                KeyCode::Esc => {
                    let _ = reply.send(Err("input cancelled".to_owned()));
                }
                KeyCode::Backspace => {
                    input.pop();
                    self.modal = Some(Modal::Secret {
                        prompt,
                        input,
                        reply,
                    });
                }
                KeyCode::Char('u') if ctrl => {
                    input.clear();
                    self.modal = Some(Modal::Secret {
                        prompt,
                        input,
                        reply,
                    });
                }
                KeyCode::Char(ch) if !ctrl => {
                    input.push(ch);
                    self.modal = Some(Modal::Secret {
                        prompt,
                        input,
                        reply,
                    });
                }
                _ => {
                    self.modal = Some(Modal::Secret {
                        prompt,
                        input,
                        reply,
                    })
                }
            },
            Modal::Confirm { text, action } => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => match action {
                    ConfirmAction::Quit => self.begin_quit(),
                    ConfirmAction::Delete(index) => self.delete_profile(index),
                },
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {}
                _ => self.modal = Some(Modal::Confirm { text, action }),
            },
            Modal::Input {
                title,
                mut input,
                action,
            } => match key.code {
                KeyCode::Esc => {}
                KeyCode::Enter => match action {
                    InputAction::AddExternalProfile => self.add_external_profile(&input),
                },
                KeyCode::Backspace => {
                    input.pop();
                    self.modal = Some(Modal::Input {
                        title,
                        input,
                        action,
                    });
                }
                KeyCode::Char(ch) if !ctrl => {
                    input.push(ch);
                    self.modal = Some(Modal::Input {
                        title,
                        input,
                        action,
                    });
                }
                _ => {
                    self.modal = Some(Modal::Input {
                        title,
                        input,
                        action,
                    })
                }
            },
            Modal::Cookie { mut input } => match key.code {
                KeyCode::Esc => {}
                KeyCode::Enter => {
                    let cookie = input.trim().to_owned();
                    if cookie.is_empty() {
                        self.modal = Some(Modal::Cookie { input });
                    } else {
                        self.connect_with(Some(&cookie));
                    }
                }
                KeyCode::Backspace => {
                    input.pop();
                    self.modal = Some(Modal::Cookie { input });
                }
                KeyCode::Char('u') if ctrl => {
                    input.clear();
                    self.modal = Some(Modal::Cookie { input });
                }
                KeyCode::Char(ch) if !ctrl => {
                    input.push(ch);
                    self.modal = Some(Modal::Cookie { input });
                }
                _ => self.modal = Some(Modal::Cookie { input }),
            },
            Modal::Message(_) | Modal::Help => {}
        }
    }

    fn delete_profile(&mut self, index: usize) {
        let Some(entry) = self.profiles.get(index).cloned() else {
            return;
        };
        if entry.external {
            let path = entry.path.display().to_string();
            self.settings.external_profiles.retain(|item| *item != path);
            self.save_settings();
        } else if let Err(err) = self.store.delete_profile(&entry.path) {
            self.modal = Some(Modal::Message(format!("Cannot delete: {err}")));
            return;
        }
        if self.settings.last_profile.as_deref() == Some(entry.name.as_str()) {
            self.settings.last_profile = None;
            self.save_settings();
        }
        self.reload_profiles(None);
    }

    fn add_external_profile(&mut self, input: &str) {
        let path = expand_tilde(input.trim());
        if !path.is_file() {
            self.modal = Some(Modal::Message(format!(
                "'{}' is not a file.",
                path.display()
            )));
            return;
        }
        if let Err(err) = Config::from_file(&path) {
            self.modal = Some(Modal::Message(format!("Not a valid profile: {err}")));
            return;
        }
        let text = path.display().to_string();
        if !is_in_dir(&path, &self.store.connections_dir())
            && !self.settings.external_profiles.contains(&text)
        {
            self.settings.external_profiles.push(text);
            self.save_settings();
        }
        let name = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned());
        self.reload_profiles(name.as_deref());
    }
}

pub fn expand_tilde(text: &str) -> PathBuf {
    if let Some(rest) = text.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Path::new(&home).join(rest);
        }
    }
    PathBuf::from(text)
}

fn is_in_dir(path: &Path, dir: &Path) -> bool {
    match (path.canonicalize(), dir.canonicalize()) {
        (Ok(path), Ok(dir)) => path.parent() == Some(dir.as_path()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new_with_kind(
            code,
            KeyModifiers::NONE,
            KeyEventKind::Press,
        ));
    }

    fn type_text(app: &mut App, text: &str) {
        for ch in text.chars() {
            press(app, KeyCode::Char(ch));
        }
    }

    fn app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let app = App::new(Store::new(dir.path().join("home")), None);
        (dir, app)
    }

    fn create_profile(app: &mut App, name: &str, host: &str) {
        press(app, KeyCode::Char('n'));
        type_text(app, name);
        press(app, KeyCode::Tab);
        type_text(app, host);
        press(app, KeyCode::F(2));
    }

    #[test]
    fn wizard_creates_profile_file_and_selects_it() {
        let (_dir, mut app) = app();
        assert!(app.profiles.is_empty());
        create_profile(&mut app, "work", "vpn.example");

        assert!(matches!(app.screen, Screen::Dashboard));
        assert_eq!(app.profiles.len(), 1);
        let entry = app.selected_entry().unwrap();
        assert_eq!(entry.name, "work");
        assert_eq!(entry.config.as_ref().unwrap().gateway_host, "vpn.example");
        assert!(app.store.profile_path("work").unwrap().is_file());
    }

    #[test]
    fn duplicate_name_is_rejected_in_form() {
        let (_dir, mut app) = app();
        create_profile(&mut app, "work", "a.example");
        create_profile(&mut app, "work", "b.example");
        match &app.screen {
            Screen::Profile(form, _) => assert!(form.error.as_deref().unwrap().contains("already")),
            _ => panic!("form should stay open"),
        }
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Dashboard));
        assert_eq!(app.profiles.len(), 1);
    }

    #[test]
    fn edit_updates_existing_file() {
        let (_dir, mut app) = app();
        create_profile(&mut app, "work", "a.example");
        press(&mut app, KeyCode::Char('e'));
        press(&mut app, KeyCode::Tab); // skip locked name -> host
        type_text(&mut app, "2");
        press(&mut app, KeyCode::F(2));

        assert!(matches!(app.screen, Screen::Dashboard));
        let host = &app
            .selected_entry()
            .unwrap()
            .config
            .as_ref()
            .unwrap()
            .gateway_host;
        assert_eq!(host, "a.example2");
    }

    #[test]
    fn delete_requires_confirmation() {
        let (_dir, mut app) = app();
        create_profile(&mut app, "work", "a.example");
        let path = app.selected_entry().unwrap().path.clone();

        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('n'));
        assert!(path.exists());

        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('y'));
        assert!(!path.exists());
        assert!(app.profiles.is_empty());
    }

    #[test]
    fn navigation_clamps_selection() {
        let (_dir, mut app) = app();
        create_profile(&mut app, "a", "a.example");
        create_profile(&mut app, "b", "b.example");
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Up);
        assert_eq!(app.selected, 0);
        for _ in 0..5 {
            press(&mut app, KeyCode::Down);
        }
        assert_eq!(app.selected, 1);
    }

    #[test]
    fn external_profile_can_be_added_and_forgotten() {
        let (dir, mut app) = app();
        let path = dir.path().join("elsewhere.toml");
        std::fs::write(&path, "host = 'x.example'\n").unwrap();

        press(&mut app, KeyCode::Char('a'));
        type_text(&mut app, &path.display().to_string());
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.profiles.len(), 1);
        assert!(app.profiles[0].external);
        assert_eq!(
            app.store.load_settings().unwrap().external_profiles,
            [path.display().to_string()]
        );

        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('y'));
        assert!(app.profiles.is_empty());
        assert!(path.exists(), "external file must be kept");
    }

    #[test]
    fn invalid_external_path_shows_message() {
        let (_dir, mut app) = app();
        press(&mut app, KeyCode::Char('a'));
        type_text(&mut app, "/definitely/not/here.toml");
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Some(Modal::Message(_))));
    }

    #[test]
    fn secret_modal_replies_and_cancels() {
        let (_dir, mut app) = app();
        let (tx, rx) = mpsc::channel();
        app.on_secret_request(SecretRequest {
            hint: "h".to_owned(),
            prompt: "Password: ".to_owned(),
            reply: tx,
        });
        type_text(&mut app, "abc");
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Enter);
        assert_eq!(rx.recv().unwrap(), Ok("ab".to_owned()));
        assert!(app.modal.is_none());

        let (tx, rx) = mpsc::channel();
        app.on_secret_request(SecretRequest {
            hint: String::new(),
            prompt: String::new(),
            reply: tx,
        });
        press(&mut app, KeyCode::Esc);
        assert!(rx.recv().unwrap().is_err());
    }

    #[test]
    fn engine_events_update_state_and_logs() {
        let (_dir, mut app) = app();
        app.settings.log_buffer_lines = 3;
        for i in 0..5 {
            app.on_vpn_event(VpnEvent::Log {
                level: 3,
                message: format!("line {i}"),
            });
        }
        assert_eq!(app.logs.len(), 3);
        assert_eq!(app.logs.back().unwrap().text, "line 4");

        app.on_vpn_event(VpnEvent::State(ConnState::Connected));
        assert_eq!(app.state, ConnState::Connected);
        assert!(app.connected_since.is_some());

        app.on_vpn_event(VpnEvent::Finished(Err("boom".to_owned())));
        assert_eq!(app.state, ConnState::Idle);
        assert_eq!(app.last_error.as_deref(), Some("boom"));
        assert!(app.connected_since.is_none());
    }

    #[test]
    fn scrolled_log_view_stays_put_when_new_lines_arrive() {
        let (_dir, mut app) = app();
        for i in 0..30 {
            app.push_log(3, format!("l{i}"));
        }
        press(&mut app, KeyCode::PageUp);
        let offset = app.log_offset;
        assert_eq!(offset, 10);
        app.push_log(3, "new".to_owned());
        assert_eq!(app.log_offset, offset + 1);
        press(&mut app, KeyCode::End);
        assert_eq!(app.log_offset, 0);
    }

    #[test]
    fn directional_and_vim_keys_scroll_the_focused_log() {
        let (_dir, mut app) = app();
        create_profile(&mut app, "first", "first.example");
        create_profile(&mut app, "second", "second.example");
        app.selected = 0;
        for i in 0..30 {
            app.push_log(3, format!("line {i}"));
        }

        press(&mut app, KeyCode::Tab);
        assert!(app.log_focused);
        press(&mut app, KeyCode::Up);
        assert_eq!(app.log_offset, 1);
        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.log_offset, 2);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.log_offset, 1);
        press(&mut app, KeyCode::Char('j'));
        assert_eq!(app.log_offset, 0);
        assert_eq!(app.selected, 0);

        press(&mut app, KeyCode::Tab);
        assert!(!app.log_focused);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.selected, 1);
    }

    #[test]
    fn cookie_modal_builds_config_with_prefixed_cookie_and_is_not_saved() {
        let (_dir, mut app) = app();
        create_profile(&mut app, "work", "vpn.example");

        // 't' opens the cookie dialog; Esc and empty input never connect.
        press(&mut app, KeyCode::Char('t'));
        assert!(matches!(app.modal, Some(Modal::Cookie { .. })));
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Some(Modal::Cookie { .. })));
        press(&mut app, KeyCode::Esc);
        assert!(app.modal.is_none() && app.conn.is_none());

        let (name, config) = app.build_config(Some("abc123")).unwrap();
        assert_eq!(name, "work");
        assert_eq!(config.cookie.as_deref(), Some("SVPNCOOKIE=abc123"));
        let (_, config) = app.build_config(Some("SVPNCOOKIE=abc123")).unwrap();
        assert_eq!(config.cookie.as_deref(), Some("SVPNCOOKIE=abc123"));
        assert!(!crate::app::needs_password(&config));
        assert_eq!(app.build_config(None).unwrap().1.cookie, None);

        // The cookie must never reach the profile file.
        let text = std::fs::read_to_string(app.store.profile_path("work").unwrap()).unwrap();
        assert!(!text.contains("abc123") && !text.contains("cookie"));
    }

    #[test]
    fn quit_without_connection_exits_immediately() {
        let (_dir, mut app) = app();
        press(&mut app, KeyCode::Char('q'));
        assert!(app.should_quit);
    }

    #[test]
    fn connect_without_profile_or_with_broken_profile_shows_message() {
        let (_dir, mut app) = app();
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Some(Modal::Message(_))));
        press(&mut app, KeyCode::Esc);

        std::fs::create_dir_all(app.store.connections_dir()).unwrap();
        std::fs::write(app.store.connections_dir().join("bad.toml"), "host = 1").unwrap();
        app.reload_profiles(None);
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.modal, Some(Modal::Message(_))));
        assert!(app.conn.is_none());
    }

    #[test]
    fn settings_screen_persists_and_keeps_profile_bookkeeping() {
        let (_dir, mut app) = app();
        app.settings.last_profile = Some("work".to_owned());
        press(&mut app, KeyCode::Char('s'));
        assert!(matches!(app.screen, Screen::Settings(_)));
        press(&mut app, KeyCode::Backspace);
        type_text(&mut app, "5");
        press(&mut app, KeyCode::F(2));

        assert!(matches!(app.screen, Screen::Dashboard));
        assert_eq!(app.settings.log_verbosity, 5);
        let stored = app.store.load_settings().unwrap();
        assert_eq!(stored.log_verbosity, 5);
        assert_eq!(stored.last_profile.as_deref(), Some("work"));
    }

    #[test]
    fn log_level_hotkey_cycles_and_saves() {
        let (_dir, mut app) = app();
        assert_eq!(app.settings.log_verbosity, 3);
        press(&mut app, KeyCode::Char('l'));
        assert_eq!(app.settings.log_verbosity, 4);
        press(&mut app, KeyCode::Char('l'));
        assert_eq!(app.settings.log_verbosity, 6);
        press(&mut app, KeyCode::Char('l'));
        assert_eq!(app.settings.log_verbosity, 2);
        assert_eq!(app.store.load_settings().unwrap().log_verbosity, 2);
    }

    #[test]
    fn initial_profile_path_outside_connections_is_registered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ext.toml");
        std::fs::write(&path, "host = 'x.example'\n").unwrap();
        let app = App::new(
            Store::new(dir.path().join("home")),
            Some(path.display().to_string()),
        );
        assert_eq!(app.profiles.len(), 1);
        assert_eq!(app.profiles[0].name, "ext");
    }
}
