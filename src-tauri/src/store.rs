use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::directory::HTTPS_URL;

pub const FRESH_FOR_SECONDS: u64 = 3600;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Notifications {
    #[default]
    IssuesOnly,
    All,
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Preferences {
    pub appearance: Appearance,
    pub notifications: Notifications,
    pub launch_at_login: bool,
    pub saw_privacy: bool,
    pub recovery_mirrors: Vec<String>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            appearance: Appearance::default(),
            notifications: Notifications::default(),
            launch_at_login: false,
            saw_privacy: false,
            recovery_mirrors: crate::recovery::default_mirrors(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    endpoint: String,
    fetched_at: u64,
    csv: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Disk {
    last_host_id: Option<String>,
    preferences: Preferences,
    verified_directory: Option<Snapshot>,
}

pub struct Store {
    path: PathBuf,
    disk: Disk,
}

pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Store {
    pub fn open_default() -> Result<Self, String> {
        if cfg!(debug_assertions) {
            if let Some(path) = std::env::var_os("VPNGATE_STATE_PATH") {
                return Ok(Self::open(path.into()));
            }
        }
        let dir = dirs::data_dir().ok_or("Application Support directory is unavailable")?;
        Ok(Self::open(dir.join("VPN Gate Connect").join("state.json")))
    }

    pub fn open(path: PathBuf) -> Self {
        let disk = fs::read(&path)
            .ok()
            .and_then(|data| serde_json::from_slice::<Disk>(&data).ok())
            .unwrap_or_default();
        Self { path, disk }
    }

    pub fn verified_csv(&self) -> Option<(&str, u64)> {
        let snapshot = self.disk.verified_directory.as_ref()?;
        (snapshot.version == 1 && snapshot.endpoint == HTTPS_URL)
            .then_some((&snapshot.csv, snapshot.fetched_at))
    }

    pub fn last_host_id(&self) -> Option<&str> {
        self.disk.last_host_id.as_deref()
    }

    pub fn preferences(&self) -> &Preferences {
        &self.disk.preferences
    }

    pub fn set_last_host(&mut self, id: String) -> Result<(), String> {
        if self.last_host_id() == Some(id.as_str()) {
            return Ok(());
        }
        self.update(|disk| disk.last_host_id = Some(id))
    }

    pub fn set_preferences(&mut self, preferences: Preferences) -> Result<(), String> {
        self.update(|disk| disk.preferences = preferences)
    }

    pub fn commit_directory(&mut self, csv: String) -> Result<(), String> {
        self.update(|disk| {
            disk.verified_directory = Some(Snapshot {
                version: 1,
                endpoint: HTTPS_URL.into(),
                fetched_at: unix_seconds(),
                csv,
            });
        })
    }

    fn update(&mut self, change: impl FnOnce(&mut Disk)) -> Result<(), String> {
        let mut next = self.disk.clone();
        change(&mut next);
        self.write(&next).map_err(|err| err.to_string())?;
        self.disk = next;
        Ok(())
    }

    fn write(&self, disk: &Disk) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent().filter(|path| *path != Path::new("")) {
            fs::create_dir_all(parent)?;
        }
        let tmp = self
            .path
            .with_extension(format!("{}.tmp", rand::random::<u64>()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            serde_json::to_writer(&mut file, disk)?;
            file.flush()?;
            file.sync_all()?;
            fs::rename(&tmp, &self.path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_cache_is_ignored_and_preferences_survive_a_verified_refresh() {
        let dir = std::env::temp_dir().join(format!("vpngate-store-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("state.json");
        fs::write(&path, r#"{"last_host_id":"vpn-a","csv":"legacy"}"#).unwrap();
        let mut store = Store::open(path.clone());
        assert!(store.verified_csv().is_none());
        assert_eq!(store.last_host_id(), Some("vpn-a"));
        assert_eq!(
            store.preferences().recovery_mirrors,
            crate::recovery::default_mirrors()
        );
        store
            .set_preferences(Preferences {
                appearance: Appearance::Dark,
                recovery_mirrors: vec!["https://example.com/relays.csv".into()],
                ..Preferences::default()
            })
            .unwrap();
        store.commit_directory("verified".into()).unwrap();
        let loaded = Store::open(path);
        assert_eq!(loaded.verified_csv().map(|(csv, _)| csv), Some("verified"));
        assert_eq!(loaded.preferences().appearance, Appearance::Dark);
        assert_eq!(
            loaded.preferences().recovery_mirrors,
            ["https://example.com/relays.csv"]
        );
        assert_eq!(loaded.last_host_id(), Some("vpn-a"));
        fs::remove_dir_all(dir).unwrap();
    }
}
