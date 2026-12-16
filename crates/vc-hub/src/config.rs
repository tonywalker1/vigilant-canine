//! The hub's settings, `/etc/vigilant-canine/hub.toml`: a file of its own, since the hub is a package of its own and
//! runs on one machine of the household. Every key has a default, so no file at all is a working hub; an unknown key is
//! an error, so a misspelt one is not silently ignored.
//!
//! ```toml
//! [hub]
//! listen = "[::]:47460"          # where enrolled hosts report
//! enrol_listen = "[::]:47461"    # opened by `vigilant-canine-hub enrol` only while a code is live
//! database = "/var/lib/vigilant-canine-hub/hub.sqlite"
//!
//! [silence]                       # how long each kind of host may be quiet, in hours
//! desktop_hours = 16
//! laptop_hours = 168
//! server_hours = 2
//! ```

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::silence::Allowances;

pub const DEFAULT_PATH: &str = "/etc/vigilant-canine/hub.toml";
/// Where the hub keeps its CA and database when systemd gives no `STATE_DIRECTORY`.
const DEFAULT_STATE: &str = "/var/lib/vigilant-canine-hub";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub listen: SocketAddr,
    pub enrol_listen: SocketAddr,
    /// Set in the file, or `None` to take it from the state directory.
    pub database: Option<PathBuf>,
    pub allowances: Allowances,
}

#[derive(Debug)]
pub enum ConfigError {
    Read(PathBuf, io::Error),
    Syntax(toml::de::Error),
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Read(p, e) => write!(f, "{}: {e}", p.display()),
            ConfigError::Syntax(e) => write!(f, "{e}"),
            ConfigError::Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct File {
    hub: Option<HubTable>,
    silence: Option<SilenceTable>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HubTable {
    listen: Option<SocketAddr>,
    enrol_listen: Option<SocketAddr>,
    database: Option<PathBuf>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SilenceTable {
    desktop_hours: Option<u32>,
    laptop_hours: Option<u32>,
    server_hours: Option<u32>,
}

fn hours(h: Option<u32>, default: Duration, key: &str) -> Result<Duration, ConfigError> {
    match h {
        None => Ok(default),
        Some(0) => Err(ConfigError::Invalid(format!("[silence] {key} must be at least 1"))),
        Some(h) => Ok(Duration::from_secs(u64::from(h) * 3600)),
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Config::parse(&text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Config::parse(""),
            Err(e) => Err(ConfigError::Read(path.to_owned(), e)),
        }
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let file: File = toml::from_str(text).map_err(ConfigError::Syntax)?;
        let hub = file.hub.unwrap_or_default();
        let silence = file.silence.unwrap_or_default();
        let defaults = Allowances::default();
        if let Some(db) = &hub.database
            && !db.is_absolute()
        {
            return Err(ConfigError::Invalid(format!(
                "[hub] database {} is not absolute",
                db.display()
            )));
        }
        let any = |port| SocketAddr::from(([0u16; 8], port));
        let config = Config {
            listen: hub.listen.unwrap_or_else(|| any(vc_link::DEFAULT_REPORT_PORT)),
            enrol_listen: hub.enrol_listen.unwrap_or_else(|| any(vc_link::enrol::DEFAULT_PORT)),
            database: hub.database,
            allowances: Allowances {
                desktop: hours(silence.desktop_hours, defaults.desktop, "desktop_hours")?,
                laptop: hours(silence.laptop_hours, defaults.laptop, "laptop_hours")?,
                server: hours(silence.server_hours, defaults.server, "server_hours")?,
            },
        };
        if config.listen == config.enrol_listen {
            return Err(ConfigError::Invalid("[hub] listen and enrol_listen must differ".into()));
        }
        Ok(config)
    }

    /// The directory for the CA and, unless `database` says otherwise, the database: the first of systemd's
    /// `STATE_DIRECTORY`, else the default.
    pub fn state_dir(state_directory: Option<&std::ffi::OsStr>) -> PathBuf {
        state_directory
            .and_then(|s| std::env::split_paths(s).next())
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE))
    }

    pub fn database(&self, state_dir: &Path) -> PathBuf {
        self.database.clone().unwrap_or_else(|| state_dir.join("hub.sqlite"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_file_is_a_working_hub() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.listen, "[::]:47460".parse().unwrap());
        assert_eq!(c.enrol_listen, "[::]:47461".parse().unwrap());
        assert_eq!(c.allowances, Allowances::default());
        assert_eq!(
            c.database(&Config::state_dir(None)),
            Path::new("/var/lib/vigilant-canine-hub/hub.sqlite")
        );
    }

    #[test]
    fn every_setting_is_read() {
        let c = Config::parse(
            "[hub]\nlisten = \"192.168.1.2:4000\"\nenrol_listen = \"192.168.1.2:4001\"\ndatabase = \"/srv/h.sqlite\"\n\
             [silence]\ndesktop_hours = 1\nlaptop_hours = 2\nserver_hours = 3\n",
        )
        .unwrap();
        assert_eq!(c.listen.port(), 4000);
        assert_eq!(c.database(Path::new("/x")), Path::new("/srv/h.sqlite"));
        assert_eq!(c.allowances.server, Duration::from_secs(3 * 3600));
    }

    #[test]
    fn mistakes_are_refused() {
        for bad in [
            "[hub]\nlistne = \"[::]:1\"\n",
            "[silence]\nserver_hours = 0\n",
            "[hub]\ndatabase = \"rel.sqlite\"\n",
            "[hub]\nlisten = \"[::]:5\"\nenrol_listen = \"[::]:5\"\n",
            "[other]\n",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }
}
