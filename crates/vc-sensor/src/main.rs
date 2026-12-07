//! `vigilant-canined [--config PATH]`: the root sensor.

use std::path::PathBuf;
use std::process::ExitCode;

use vc_sensor::config::{self, Config};
use vc_sensor::log;
use vc_sensor::sensor::Sensor;

fn main() -> ExitCode {
    let mut config_path = PathBuf::from(config::DEFAULT_PATH);
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match (arg.to_str(), args.next()) {
            (Some("--config"), Some(path)) => config_path = PathBuf::from(path),
            _ => {
                log!(Error, "usage: vigilant-canined [--config PATH]");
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

fn run(config_path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load(config_path)?;
    let broker = config::uid_of(&config.broker_user).map_err(|e| format!("broker user {}: {e}", config.broker_user))?;
    let mut sensor = Sensor::start(&config, broker)?;
    log!(
        Info,
        "watching {} paths; listening at {}",
        config.watch.iter().count(),
        config.socket.display()
    );
    sensor.run()?;
    Ok(())
}
