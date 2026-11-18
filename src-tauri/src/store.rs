use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::directory::{self, HTTPS_URL};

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

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Preferences {
    pub appearance: Appearance,
    pub notifications: Notifications,
    pub launch_at_login: bool,
    pub saw_privacy: bool,
    pub directory_sources: Vec<String>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            appearance: Appearance::default(),
            notifications: Notifications::default(),
            launch_at_login: false,
            saw_privacy: false,
            directory_sources: directory::default_sources(),
        }
    }
}

// Distinguish a missing new field (upgrade) from an explicitly saved source list.
impl<'de> Deserialize<'de> for Preferences {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Default, Deserialize)]
        #[serde(default, rename_all = "camelCase")]
        struct Saved {
            appearance: Appearance,
            notifications: Notifications,
            launch_at_login: bool,
            saw_privacy: bool,
            directory_sources: Option<Vec<String>>,
            recovery_mirrors: Option<Vec<String>>,
        }
        let saved = Saved::deserialize(deserializer)?;
        let sources = saved.directory_sources.unwrap_or_else(|| {
            let Some(mirrors) = saved.recovery_mirrors else {
                return directory::default_sources();
            };
            let mut sources = vec![directory::HTTP_URL.to_string()];
            for mirror in mirrors {
                if !sources.contains(&mirror) {
                    sources.push(mirror);
                }
            }
            if !sources.iter().any(|source| source == HTTPS_URL) {
                sources.push(HTTPS_URL.into());
            }
            sources
        });
        // Validate disk data as well as commands. Keep the app usable after a bad edit.
        let directory_sources =
            directory::validate_sources(sources).unwrap_or_else(|_| directory::default_sources());
        Ok(Self {
            appearance: saved.appearance,
            notifications: saved.notifications,
            launch_at_login: saved.launch_at_login,
            saw_privacy: saved.saw_privacy,
            directory_sources,
        })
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
    #[serde(alias = "verified_directory")]
    directory: Option<Snapshot>,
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

    pub fn cached_csv(&self) -> Option<(&str, u64)> {
        let snapshot = self.disk.directory.as_ref()?;
        ((snapshot.version == 1 && snapshot.endpoint == HTTPS_URL)
            || (snapshot.version == 2 && directory::source_url(&snapshot.endpoint).is_ok()))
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

    pub fn commit_directory(&mut self, csv: String, source: String) -> Result<(), String> {
        self.update(|disk| {
            disk.directory = Some(Snapshot {
                version: 2,
                endpoint: source,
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
    fn migrates_mirrors_and_respects_saved_source_order() {
        let old: Preferences = serde_json::from_str(
            r#"{"appearance":"dark","recoveryMirrors":["https://example.com/relays.csv"]}"#,
        )
        .unwrap();
        assert_eq!(
            old.directory_sources,
            [
                directory::HTTP_URL,
                "https://example.com/relays.csv",
                HTTPS_URL
            ]
        );
        let new: Preferences = serde_json::from_str(r#"{"directorySources":["https://example.com/relays.csv","http://www.vpngate.net/api/iphone/"],"recoveryMirrors":["https://ignored.example/"]}"#).unwrap();
        assert_eq!(
            new.directory_sources,
            ["https://example.com/relays.csv", directory::HTTP_URL]
        );
        let round_trip: Preferences =
            serde_json::from_str(&serde_json::to_string(&new).unwrap()).unwrap();
        assert_eq!(round_trip.directory_sources, new.directory_sources);
    }

    #[test]
    fn reads_previous_official_https_cache() {
        let dir = std::env::temp_dir().join(format!("vpngate-old-cache-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("state.json");
        fs::write(&path, format!(r#"{{"verified_directory":{{"version":1,"endpoint":"{HTTPS_URL}","fetched_at":42,"csv":"previous"}}}}"#)).unwrap();
        assert_eq!(Store::open(path).cached_csv(), Some(("previous", 42)));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_cache_is_ignored_and_preferences_survive_a_source_refresh() {
        let dir = std::env::temp_dir().join(format!("vpngate-store-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("state.json");
        fs::write(&path, r#"{"last_host_id":"vpn-a","csv":"legacy"}"#).unwrap();
        let mut store = Store::open(path.clone());
        assert!(store.cached_csv().is_none());
        assert_eq!(store.last_host_id(), Some("vpn-a"));
        assert_eq!(
            store.preferences().directory_sources,
            directory::default_sources()
        );
        store
            .set_preferences(Preferences {
                appearance: Appearance::Dark,
                directory_sources: vec!["https://example.com/relays.csv".into()],
                ..Preferences::default()
            })
            .unwrap();
        store
            .commit_directory(
                "catalog".into(),
                "http://www.vpngate.net/api/iphone/".into(),
            )
            .unwrap();
        let loaded = Store::open(path);
        assert_eq!(loaded.cached_csv().map(|(csv, _)| csv), Some("catalog"));
        assert_eq!(loaded.preferences().appearance, Appearance::Dark);
        assert_eq!(
            loaded.preferences().directory_sources,
            ["https://example.com/relays.csv"]
        );
        assert_eq!(loaded.last_host_id(), Some("vpn-a"));
        fs::remove_dir_all(dir).unwrap();
    }
}
