//! The sensor's part of `/etc/vigilant-canine/config.toml`: the `[sensor]` table. The file is root's, and other
//! processes' tables are ignored here; inside `[sensor]` an unknown key is an error, so a misspelt one is not silently
//! dropped.

use serde::Deserialize;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::broker_link::BrokerUid;
use crate::watch::{ConfiguredPath, WatchError};

pub const DEFAULT_PATH: &str = "/etc/vigilant-canine/config.toml";
const DEFAULT_SOCKET: &str = "/run/vigilant-canine/sensor.sock";
const DEFAULT_BROKER_USER: &str = "vigilant-canine";

#[derive(Debug)]
pub struct Config {
    pub watch: Vec<ConfiguredPath>,
    pub broker_user: String,
    pub socket: PathBuf,
}

#[derive(Debug)]
pub enum ConfigError {
    Read(PathBuf, io::Error),
    Syntax(toml::de::Error),
    NoSensorTable,
    NothingWatched,
    Watch(WatchError),
    SocketNotAbsolute(PathBuf),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Read(p, e) => write!(f, "{}: {e}", p.display()),
            ConfigError::Syntax(e) => write!(f, "{e}"),
            ConfigError::NoSensorTable => write!(f, "no [sensor] table"),
            ConfigError::NothingWatched => write!(f, "[sensor] watch is empty"),
            ConfigError::Watch(e) => write!(f, "{e}"),
            ConfigError::SocketNotAbsolute(p) => write!(f, "[sensor] socket {} is not absolute", p.display()),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Deserialize)]
struct File {
    sensor: Option<Sensor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sensor {
    watch: Vec<PathBuf>,
    broker_user: Option<String>,
    socket: Option<PathBuf>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.to_owned(), e))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let file: File = toml::from_str(text).map_err(ConfigError::Syntax)?;
        let sensor = file.sensor.ok_or(ConfigError::NoSensorTable)?;
        if sensor.watch.is_empty() {
            return Err(ConfigError::NothingWatched);
        }
        let socket = sensor.socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
        if !socket.is_absolute() {
            return Err(ConfigError::SocketNotAbsolute(socket));
        }
        let mut watch = Vec::new();
        for p in &sensor.watch {
            let p = ConfiguredPath::new(p).map_err(ConfigError::Watch)?;
            if !watch.contains(&p) {
                watch.push(p);
            }
        }
        Ok(Config {
            watch,
            broker_user: sensor.broker_user.unwrap_or_else(|| DEFAULT_BROKER_USER.to_owned()),
            socket,
        })
    }
}

/// The uid of a user, from the system's user database.
pub fn uid_of(user: &str) -> io::Result<BrokerUid> {
    let name = CString::new(user).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 16 * 1024];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid and writable for the call, and buf.len() is the size of buf.
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            pwd.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    if found.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no user {user}")));
    }
    // SAFETY: getpwnam_r succeeded and found is non-null, so it points at pwd, now initialised.
    Ok(BrokerUid(unsafe { (*found).pw_uid }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_sensor_table_takes_the_defaults() {
        let c = Config::parse("[sensor]\nwatch = [\"/etc\"]\n").unwrap();
        assert_eq!(c.watch, [ConfiguredPath::new(Path::new("/etc")).unwrap()]);
        assert_eq!(c.broker_user, "vigilant-canine");
        assert_eq!(c.socket, Path::new("/run/vigilant-canine/sensor.sock"));
    }

    #[test]
    fn other_tables_are_ignored_and_unknown_sensor_keys_refused() {
        assert!(Config::parse("[broker]\nanything = 1\n[sensor]\nwatch = [\"/etc\"]\n").is_ok());
        assert!(matches!(
            Config::parse("[sensor]\nwatch = [\"/etc\"]\nwacth = [\"/usr\"]\n"),
            Err(ConfigError::Syntax(_))
        ));
    }

    #[test]
    fn nonsense_is_refused() {
        assert!(matches!(Config::parse("[broker]\n"), Err(ConfigError::NoSensorTable)));
        assert!(matches!(
            Config::parse("[sensor]\nwatch = []\n"),
            Err(ConfigError::NothingWatched)
        ));
        assert!(matches!(
            Config::parse("[sensor]\nwatch = [\"etc\"]\n"),
            Err(ConfigError::Watch(_))
        ));
        assert!(matches!(
            Config::parse("[sensor]\nwatch = [\"/etc\"]\nsocket = \"s.sock\"\n"),
            Err(ConfigError::SocketNotAbsolute(_))
        ));
    }

    #[test]
    fn users_are_looked_up() {
        assert_eq!(uid_of("root").unwrap(), BrokerUid(0));
        assert_eq!(uid_of("no-such-user-here").unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
