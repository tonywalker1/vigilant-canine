//! `vigilant-canine-broker [--config PATH]`: the local service.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;

use vc_broker::alert::Alert;
use vc_broker::config::{self, Config};
use vc_broker::sensor_link::{self, SensorUid};
use vc_broker::store::Store;
use vc_log::log;

/// The sensor runs as root.
const SENSOR: SensorUid = SensorUid(0);

fn main() -> ExitCode {
    let mut config_path = PathBuf::from(config::DEFAULT_PATH);
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match (arg.to_str(), args.next()) {
            (Some("--config"), Some(path)) => config_path = PathBuf::from(path),
            _ => {
                log!(Error, "usage: vigilant-canine-broker [--config PATH]");
                return ExitCode::from(2);
            }
        }
    }
    match run(&config_path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!(Error, "{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(config_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load(config_path)?;
    let database = config.database(std::env::var_os("STATE_DIRECTORY").as_deref());
    let store = Store::open(&database).map_err(|e| format!("{}: {e}", database.display()))?;
    log!(Info, "alerts are stored in {}", database.display());

    let (tx, rx) = mpsc::channel();
    let socket = config.sensor_socket.clone();
    std::thread::Builder::new()
        .name("sensor-link".into())
        .spawn(move || sensor_link::run(&socket, SENSOR, &tx))?;

    // This thread owns the store. The link holds the only sender, so the loop ends only if that thread does.
    for msg in rx {
        let Some(alert) = Alert::from_sensor(&msg) else {
            continue;
        };
        let id = store.record(&alert)?;
        log!(Info, "alert {id}: {}", alert.summary);
    }
    Err("the sensor link stopped".into())
}
