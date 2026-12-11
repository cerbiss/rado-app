//! `config.toml`: loading, saving, and bringing over the old `settings.json`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use rado_core::settings::Settings;
use rado_ipc::{AutoQuarantine, Config, UpdateEvery};

pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join("config.toml")
}

/// What the old app stored becomes the first configuration, so upgrading changes nothing
/// the user chose.
fn from_legacy(data_dir: &Path) -> Config {
    let mut config = Config::default();
    if !data_dir.join("settings.json").is_file() {
        return config;
    }
    let old = Settings::load(data_dir);
    config.realtime.enabled = old.keep_protection;
    if old.auto_quarantine {
        config.quarantine.auto = AutoQuarantine::Likely;
    }
    if !old.auto_update {
        config.updates.community_rules = UpdateEvery::Manual;
    }
    config.exclusions.folders = old.exclusions.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    // An old entry that is now refused must not make the whole file invalid.
    config.exclusions.folders.retain(|f| f.trim().trim_end_matches(['\\', '/']).len() >= 3);
    config
}

pub fn parse(text: &str) -> Result<Config, String> {
    let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
    config.check()?;
    Ok(config)
}

/// The configuration, and what was wrong with the file if it could not be used. A broken
/// file is left in place for the user to repair; defaults apply meanwhile.
pub fn load(data_dir: &Path) -> (Config, Option<String>) {
    match fs::read_to_string(path(data_dir)) {
        Ok(text) => match parse(&text) {
            Ok(config) => (config, None),
            Err(e) => (Config::default(), Some(e)),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let config = from_legacy(data_dir);
            let error = save(data_dir, &config).err().map(|e| e.to_string());
            (config, error)
        }
        Err(e) => (Config::default(), Some(e.to_string())),
    }
}

/// Written whole or not at all.
pub fn save(data_dir: &Path, config: &Config) -> std::io::Result<()> {
    let text = toml::to_string_pretty(config).map_err(std::io::Error::other)?;
    let temp = data_dir.join("config.toml.tmp");
    match fs::remove_file(&temp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path(data_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_survives_a_round_trip() {
        let text = toml::to_string_pretty(&Config::default()).unwrap();
        assert_eq!(parse(&text).unwrap(), Config::default());
    }

    #[test]
    fn partial_files_get_defaults_and_unknown_keys_are_refused() {
        let config = parse("[realtime]\nenabled = true\n").unwrap();
        assert!(config.realtime.enabled && config.realtime.watch_files);
        assert!(parse("[realtime]\nenabeld = true\n").is_err());
        assert!(parse("[scan]\nmax_file_mb = 999999\n").is_err());
    }
}
