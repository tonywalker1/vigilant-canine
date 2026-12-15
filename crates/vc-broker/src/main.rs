//! `vigilant-canine-broker [--config PATH]`: the local service.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;

use vc_broker::config::{self, Config};
use vc_broker::dbus::{self, Bus};
use vc_broker::sensor_link::{self, SensorUid};
use vc_broker::service;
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

    // One channel into the store thread (this one), from each input thread (decided 2026-12-07).
    let (input, inputs) = mpsc::channel();

    let (ready, connected) = mpsc::channel();
    let dbus_input = input.clone();
    std::thread::Builder::new()
        .name("dbus".into())
        .spawn(move || dbus::run(Bus::System, dbus_input, ready))?;
    let bus = connected.recv()?.map_err(|e| format!("D-Bus: {e}"))?;
    log!(Info, "serving {} on the system bus", dbus::NAME);

    let socket = config.sensor_socket.clone();
    std::thread::Builder::new()
        .name("sensor-link".into())
        .spawn(move || sensor_link::run(&socket, SENSOR, &input))?;

    service::serve(&store, inputs, |id, severity| {
        if let Err(e) = dbus::raise(&bus, id, severity) {
            log!(Warning, "AlertRaised for alert {id}: {e}");
        }
    })?;
    Err("every input has stopped".into())
}
