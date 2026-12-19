//! `vigilant-canine-broker [--config PATH] [COMMAND]`: the local service.
//!
//! With no command, runs the broker. The one command enrols this host with a hub, from a terminal, as the broker's
//! user, using the code the hub shows:
//!
//! ```text
//! enrol [--name NAME] [--replace] HUB CODE   HUB is a name or address, with :PORT if not 47461; CODE is two words
//! ```

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;

use vc_broker::config::{self, Config};
use vc_broker::dbus::{self, Bus};
use vc_broker::health;
use vc_broker::hub_link::{self, Timing};
use vc_broker::sensor_link::{self, SensorUid};
use vc_broker::service::{self, Event};
use vc_broker::store::Store;
use vc_log::log;

/// The sensor runs as root.
const SENSOR: SensorUid = SensorUid(0);

const USAGE: &str = "usage: vigilant-canine-broker [--config PATH] [enrol [--name NAME] [--replace] HUB CODE]";

struct Enrol {
    name: Option<String>,
    replace: bool,
    hub: String,
    code: String,
}

fn parse(args: &[String]) -> Option<(PathBuf, Option<Enrol>)> {
    let mut config = PathBuf::from(config::DEFAULT_PATH);
    let mut rest = args;
    if let [flag, path, tail @ ..] = rest
        && flag == "--config"
    {
        config = PathBuf::from(path);
        rest = tail;
    }
    let [command, tail @ ..] = rest else {
        return Some((config, None));
    };
    let mut rest = tail;
    if command != "enrol" {
        return None;
    }
    let mut enrol = Enrol {
        name: None,
        replace: false,
        hub: String::new(),
        code: String::new(),
    };
    loop {
        match rest {
            [flag, name, tail @ ..] if flag == "--name" => (enrol.name, rest) = (Some(name.clone()), tail),
            [flag, tail @ ..] if flag == "--replace" => (enrol.replace, rest) = (true, tail),
            // The code may be typed as one argument or as two words.
            [hub, code @ ..] if !code.is_empty() => {
                enrol.hub = hub.clone();
                enrol.code = code.join(" ");
                return Some((config, Some(enrol)));
            }
            _ => return None,
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((config_path, command)) = parse(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match command {
        None => match run(&config_path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                log!(Error, "{e}");
                ExitCode::FAILURE
            }
        },
        Some(enrol) => match enrol_host(&enrol) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("vigilant-canine-broker: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

fn enrol_host(enrol: &Enrol) -> Result<(), Box<dyn std::error::Error>> {
    if rustix::process::geteuid().is_root() {
        return Err(
            "not as root, which would leave a file the broker cannot read; run it as the broker's user: \
                    sudo -u vigilant-canine vigilant-canine-broker enrol ..."
                .into(),
        );
    }
    let name = match &enrol.name {
        Some(n) => n.clone(),
        None => {
            let node = rustix::system::uname();
            let node = node.nodename().to_string_lossy();
            node.split('.').next().unwrap_or_default().to_ascii_lowercase()
        }
    };
    let state = Config::state_dir(std::env::var_os("STATE_DIRECTORY").as_deref());
    let enrolled = hub_link::enrol(&state, &enrol.hub, &enrol.code, &name, enrol.replace)?;
    println!(
        "Enrolled as {name}. The broker reports to the hub at {}, port {}, within a minute; nothing needs restarting.",
        enrolled.hub, enrolled.report_port
    );
    Ok(())
}

fn run(config_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load(config_path)?;
    let state_directory = std::env::var_os("STATE_DIRECTORY");
    let database = config.database(state_directory.as_deref());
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

    // A wake needs no queue: one pending wake has the link look at everything stored since.
    let (wake, woken) = mpsc::sync_channel(1);
    let state = Config::state_dir(state_directory.as_deref());
    let hub_input = input.clone();
    std::thread::Builder::new()
        .name("hub-link".into())
        .spawn(move || hub_link::run(&state, &hub_input, &woken, Timing::default()))?;

    let socket = config.sensor_socket.clone();
    std::thread::Builder::new()
        .name("sensor-link".into())
        .spawn(move || sensor_link::run(&socket, SENSOR, sensor_link::PATIENCE, &input))?;

    service::serve(&store, inputs, health::SETTLE, |event| {
        if let Err(e) = dbus::announce(&bus, event) {
            log!(Warning, "announcing {event:?}: {e}");
        }
        if !matches!(event, Event::WatchChanged) {
            let _ = wake.try_send(());
        }
    })?;
    Err("every input has stopped".into())
}
