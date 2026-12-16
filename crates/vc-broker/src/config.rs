//! The broker's reading of `/etc/vigilant-canine/config.toml`. The socket path is the sensor's setting, read from
//! `[sensor]` so the two processes cannot disagree about it; the broker's own settings are in `[broker]`, where an
//! unknown key is an error. Other tables are ignored.

use serde::Deserialize;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

pub const DEFAULT_PATH: &str = "/etc/vigilant-canine/config.toml";
const DEFAULT_SOCKET: &str = "/run/vigilant-canine/sensor.sock";
/// Where the database goes when systemd gives no `STATE_DIRECTORY`.
const DEFAULT_STATE: &str = "/var/lib/vigilant-canine";
const DATABASE: &str = "broker.sqlite";

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    pub sensor_socket: PathBuf,
    /// Set in the file, or `None` to take it from the state directory.
    pub database: Option<PathBuf>,
}

#[derive(Debug)]
pub enum ConfigError {
    Read(PathBuf, io::Error),
    Syntax(toml::de::Error),
    NotAbsolute(&'static str, PathBuf),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Read(p, e) => write!(f, "{}: {e}", p.display()),
            ConfigError::Syntax(e) => write!(f, "{e}"),
            ConfigError::NotAbsolute(key, p) => write!(f, "{key} {} is not absolute", p.display()),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Deserialize)]
struct File {
    sensor: Option<SensorView>,
    broker: Option<Broker>,
}

/// The one `[sensor]` key the broker reads; the sensor checks the rest.
#[derive(Deserialize)]
struct SensorView {
    socket: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Broker {
    database: Option<PathBuf>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Config::parse(&text),
            // The broker has nothing it must be told, so no file means every default.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Config::parse(""),
            Err(e) => Err(ConfigError::Read(path.to_owned(), e)),
        }
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let file: File = toml::from_str(text).map_err(ConfigError::Syntax)?;
        let sensor_socket = file
            .sensor
            .and_then(|s| s.socket)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
        if !sensor_socket.is_absolute() {
            return Err(ConfigError::NotAbsolute("[sensor] socket", sensor_socket));
        }
        let database = file.broker.and_then(|b| b.database);
        if let Some(db) = &database
            && !db.is_absolute()
        {
            return Err(ConfigError::NotAbsolute("[broker] database", db.clone()));
        }
        Ok(Config {
            sensor_socket,
            database,
        })
    }

    /// The database path: the configured one, else in the first directory of systemd's `STATE_DIRECTORY`, else in
    /// the default state directory.
    pub fn database(&self, state_directory: Option<&std::ffi::OsStr>) -> PathBuf {
        match &self.database {
            Some(db) => db.clone(),
            None => Config::state_dir(state_directory).join(DATABASE),
        }
    }

    /// The first directory of systemd's `STATE_DIRECTORY`, else the default. The hub enrolment is kept there.
    pub fn state_dir(state_directory: Option<&std::ffi::OsStr>) -> PathBuf {
        state_directory
            .and_then(|s| std::env::split_paths(s).next())
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn an_empty_file_takes_every_default() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.sensor_socket, Path::new("/run/vigilant-canine/sensor.sock"));
        assert_eq!(c.database(None), Path::new("/var/lib/vigilant-canine/broker.sqlite"));
    }

    #[test]
    fn the_socket_comes_from_the_sensor_table() {
        let c = Config::parse("[sensor]\nwatch = [\"/etc\"]\nsocket = \"/run/x.sock\"\n").unwrap();
        assert_eq!(c.sensor_socket, Path::new("/run/x.sock"));
    }

    #[test]
    fn systemd_state_directory_places_the_database() {
        let c = Config::parse("").unwrap();
        assert_eq!(
            c.database(Some(OsStr::new("/var/lib/vc:/var/lib/other"))),
            Path::new("/var/lib/vc/broker.sqlite")
        );
        let set = Config::parse("[broker]\ndatabase = \"/srv/a.sqlite\"\n").unwrap();
        assert_eq!(
            set.database(Some(OsStr::new("/var/lib/vc"))),
            Path::new("/srv/a.sqlite")
        );
    }

    #[test]
    fn mistakes_are_refused() {
        assert!(matches!(
            Config::parse("[broker]\ndatabse = \"/a\"\n"),
            Err(ConfigError::Syntax(_))
        ));
        assert!(matches!(
            Config::parse("[broker]\ndatabase = \"a\"\n"),
            Err(ConfigError::NotAbsolute(..))
        ));
        assert!(matches!(
            Config::parse("[sensor]\nsocket = \"s\"\n"),
            Err(ConfigError::NotAbsolute(..))
        ));
    }
}
