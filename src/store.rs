//! On-disk storage: application settings and connection profiles.
//!
//! Layout (default root `~/.openfortivpn_rs`):
//! - `config.toml`      application settings (this module's [`AppSettings`])
//! - `connections/*.toml` connection profiles (a [`Config`] each)
//!
//! Profiles may also live anywhere else; those paths are remembered in
//! [`AppSettings::external_profiles`].

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{OpenfortivpnError, Result};

pub const APP_DIR_NAME: &str = ".openfortivpn_rs";
pub const SETTINGS_FILE: &str = "config.toml";
pub const CONNECTIONS_DIR: &str = "connections";
pub const HOME_OVERRIDE_ENV: &str = "OPENFORTIVPN_HOME";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct AppSettings {
    /// 0 (mute) ..= 6; mirrors the logger levels.
    pub log_verbosity: u8,
    /// Maximum number of log lines kept in the dashboard.
    pub log_buffer_lines: usize,
    /// Ask for confirmation before quitting while connected.
    pub confirm_quit: bool,
    /// Profile selected on the dashboard at the next start.
    pub last_profile: Option<String>,
    /// Profiles stored outside the connections directory.
    pub external_profiles: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            log_verbosity: crate::config::DEFAULT_LOG_VERBOSITY,
            log_buffer_lines: 2000,
            confirm_quit: true,
            last_profile: None,
            external_profiles: Vec::new(),
        }
    }
}

impl AppSettings {
    /// Clamps values to what the rest of the program supports.
    pub fn normalized(mut self) -> Self {
        self.log_verbosity = self.log_verbosity.min(crate::config::MAX_LOG_VERBOSITY);
        self.log_buffer_lines = self.log_buffer_lines.clamp(100, 100_000);
        self
    }
}

#[derive(Debug, Clone)]
pub struct ProfileEntry {
    pub name: String,
    pub path: PathBuf,
    /// Stored outside the connections directory.
    pub external: bool,
    pub config: std::result::Result<Config, String>,
}

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Store at `$OPENFORTIVPN_HOME` or `~/.openfortivpn_rs`.
    pub fn default_location() -> Result<Self> {
        Ok(Self::new(default_root()?))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn settings_path(&self) -> PathBuf {
        self.root.join(SETTINGS_FILE)
    }

    pub fn connections_dir(&self) -> PathBuf {
        self.root.join(CONNECTIONS_DIR)
    }

    pub fn load_settings(&self) -> Result<AppSettings> {
        let path = self.settings_path();
        if !path.exists() {
            return Ok(AppSettings::default());
        }
        let text = fs::read_to_string(&path)?;
        let settings: AppSettings = toml::from_str(&text).map_err(|error| {
            OpenfortivpnError::InvalidConfig(format!(" in {}: {}", path.display(), error.message()))
        })?;
        Ok(settings.normalized())
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        let text = toml::to_string(settings)
            .map_err(|error| OpenfortivpnError::InvalidConfig(format!(": {error}")))?;
        write_private(&self.settings_path(), &text)
    }

    /// Lists profiles from the connections directory plus `external` paths,
    /// sorted by name. Unreadable profiles are returned with their error.
    pub fn list_profiles(&self, external: &[String]) -> Vec<ProfileEntry> {
        let mut entries = Vec::new();
        if let Ok(dir) = fs::read_dir(self.connections_dir()) {
            for item in dir.flatten() {
                let path = item.path();
                if path.is_file() && path.extension().is_some_and(|ext| ext == "toml") {
                    entries.push(load_entry(path, false));
                }
            }
        }
        for path in external {
            let path = PathBuf::from(path);
            if !entries.iter().any(|entry| entry.path == path) {
                entries.push(load_entry(path, true));
            }
        }
        entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        entries
    }

    /// Path of a profile called `name` inside the connections directory.
    pub fn profile_path(&self, name: &str) -> Result<PathBuf> {
        validate_profile_name(name)?;
        Ok(self.connections_dir().join(format!("{name}.toml")))
    }

    pub fn save_profile(&self, path: &Path, config: &Config) -> Result<()> {
        write_private(path, &config.to_toml_string()?)
    }

    pub fn delete_profile(&self, path: &Path) -> Result<()> {
        fs::remove_file(path)?;
        Ok(())
    }
}

fn load_entry(path: PathBuf, external: bool) -> ProfileEntry {
    let name = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let config = Config::from_file(&path).map_err(|error| error.to_string());
    ProfileEntry {
        name,
        path,
        external,
        config,
    }
}

/// Profile names become file names, so keep them boring.
pub fn validate_profile_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.' | ' '));
    if ok {
        Ok(())
    } else {
        Err(OpenfortivpnError::InvalidConfig(format!(
            ": invalid profile name {name:?} (use letters, digits, space, '-', '_', '.')"
        )))
    }
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn default_root() -> Result<PathBuf> {
    if let Some(root) = std::env::var_os(HOME_OVERRIDE_ENV).filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(root));
    }
    Ok(home_dir()?.join(APP_DIR_NAME))
}

/// Home of the invoking user. Under `sudo` (needed for tunnel mode) `HOME` may point at
/// root's home, so prefer the home of `SUDO_USER` in that case.
fn home_dir() -> Result<PathBuf> {
    if let Some(user) = std::env::var("SUDO_USER")
        .ok()
        .filter(|user| !user.is_empty() && user != "root" && !user.contains('/'))
    {
        let base = if cfg!(target_os = "macos") {
            "/Users"
        } else {
            "/home"
        };
        let candidate = Path::new(base).join(user);
        if candidate.is_dir() {
            return Ok(candidate);
        }
    }
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            OpenfortivpnError::InvalidConfig(": cannot determine the home directory".to_owned())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("app"));
        (dir, store)
    }

    #[test]
    fn missing_settings_use_defaults_and_round_trip() {
        let (_dir, store) = store();
        assert_eq!(store.load_settings().unwrap(), AppSettings::default());

        let settings = AppSettings {
            log_verbosity: 5,
            confirm_quit: false,
            last_profile: Some("work".to_owned()),
            external_profiles: vec!["/tmp/x.toml".to_owned()],
            ..AppSettings::default()
        };
        store.save_settings(&settings).unwrap();
        assert_eq!(store.load_settings().unwrap(), settings);
    }

    #[test]
    fn settings_are_clamped_and_unknown_keys_rejected() {
        let (_dir, store) = store();
        fs::create_dir_all(store.root()).unwrap();
        fs::write(
            store.settings_path(),
            "log-verbosity = 99\nlog-buffer-lines = 1\n",
        )
        .unwrap();
        let settings = store.load_settings().unwrap();
        assert_eq!(settings.log_verbosity, 6);
        assert_eq!(settings.log_buffer_lines, 100);

        fs::write(store.settings_path(), "bogus = 1\n").unwrap();
        assert!(store.load_settings().is_err());
    }

    #[test]
    fn profiles_save_list_delete() {
        let (dir, store) = store();
        let mut config = Config::default();
        config.gateway_host = "vpn.example".to_owned();
        config.username = "alice".to_owned();

        let path = store.profile_path("work").unwrap();
        store.save_profile(&path, &config).unwrap();

        let external_path = dir.path().join("elsewhere.toml");
        store.save_profile(&external_path, &config).unwrap();
        fs::write(store.connections_dir().join("broken.toml"), "host = 1").unwrap();
        fs::write(store.connections_dir().join("notes.txt"), "ignored").unwrap();

        let entries = store.list_profiles(&[external_path.display().to_string()]);
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["broken", "elsewhere", "work"]);
        assert!(entries[0].config.is_err());
        assert!(entries[1].external);
        assert_eq!(entries[2].config.as_ref().unwrap(), &config);

        store.delete_profile(&path).unwrap();
        assert_eq!(store.list_profiles(&[]).len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn profile_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = store();
        let path = store.profile_path("p").unwrap();
        store.save_profile(&path, &Config::default()).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn rejects_unsafe_profile_names() {
        for bad in ["", ".hidden", "a/b", "../x", "a\\b", &"x".repeat(65)] {
            assert!(validate_profile_name(bad).is_err(), "{bad}");
        }
        assert!(validate_profile_name("Work VPN-2.eu").is_ok());
    }
}
