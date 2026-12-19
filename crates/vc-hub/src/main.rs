//! `vigilant-canine-hub [--config PATH] [COMMAND]`
//!
//! With no command, runs the hub. The commands act on the same store and CA, from a process of their own, and must
//! run as the hub's user, as the daemon does:
//!
//! ```text
//! enrol [--kind desktop|laptop|server]   show a code and enrol the host that uses it (default: desktop)
//! hosts                                   list the enrolled hosts
//! remove NAME                             forget a host; its certificate opens nothing from then on
//! ```

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use vc_hub::config::{self, Config};
use vc_hub::enrol::{self, Show};
use vc_hub::store::{Kind, Store};
use vc_hub::{ca_file, server, service, silence};
use vc_link::code::Code;
use vc_link::enrol::{CODE_LIFETIME, EnrolError};
use vc_link::policy;
use vc_log::log;
use vc_proto::Health;

/// How often the hub looks for hosts gone quiet.
const SILENCE_CHECK: Duration = Duration::from_secs(60);

const USAGE: &str =
    "usage: vigilant-canine-hub [--config PATH] [enrol [--kind desktop|laptop|server] | hosts | remove NAME]";

enum Command {
    Serve,
    Enrol(Kind),
    Hosts,
    Remove(String),
}

fn parse(args: &[String]) -> Option<(PathBuf, Command)> {
    let mut config = PathBuf::from(config::DEFAULT_PATH);
    let mut rest = args;
    if let [flag, path, tail @ ..] = rest
        && flag == "--config"
    {
        config = PathBuf::from(path);
        rest = tail;
    }
    let command = match rest {
        [] => Command::Serve,
        [c] if c == "enrol" => Command::Enrol(Kind::Desktop),
        [c, flag, kind] if c == "enrol" && flag == "--kind" => Command::Enrol(Kind::parse(kind)?),
        [c] if c == "hosts" => Command::Hosts,
        [c, name] if c == "remove" => Command::Remove(name.clone()),
        _ => return None,
    };
    Some((config, command))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((config_path, command)) = parse(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if rustix::process::geteuid().is_root() {
        eprintln!(
            "vigilant-canine-hub: not as root, which would leave files the hub's user cannot use; run it as that \
             user: sudo -u vigilant-canine-hub vigilant-canine-hub {}",
            args.join(" ")
        );
        return ExitCode::from(2);
    }
    let result = Config::load(&config_path).map_err(Into::into).and_then(|config| {
        let state = Config::state_dir(std::env::var_os("STATE_DIRECTORY").as_deref());
        match command {
            Command::Serve => serve(&config, &state),
            Command::Enrol(kind) => enrol_one(&config, &state, kind),
            Command::Hosts => hosts(&config, &state),
            Command::Remove(name) => remove(&config, &state, &name),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            match command_is_daemon(&args) {
                true => log!(Error, "{e}"),
                false => eprintln!("vigilant-canine-hub: {e}"),
            }
            ExitCode::FAILURE
        }
    }
}

fn command_is_daemon(args: &[String]) -> bool {
    matches!(parse(args), Some((_, Command::Serve)))
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn serve(config: &Config, state: &Path) -> Result<()> {
    let ca = ca_file::load_or_create(state).map_err(|e| format!("the CA in {}: {e}", state.display()))?;
    let database = config.database(state);
    let store = Store::open(&database).map_err(|e| format!("{}: {e}", database.display()))?;
    let (cert, key) = ca.issue_hub()?;
    let tls = policy::hub_config(ca.cert(), cert, key.private_key_der())?;
    let listener = TcpListener::bind(config.listen).map_err(|e| format!("listening on {}: {e}", config.listen))?;
    log!(
        Info,
        "taking reports on {}; alerts are stored in {}",
        config.listen,
        database.display()
    );

    let (input, inputs) = mpsc::channel();
    let reports = input.clone();
    std::thread::Builder::new()
        .name("listener".into())
        .spawn(move || server::serve(listener, tls, reports))?;
    std::thread::Builder::new().name("silence".into()).spawn(move || {
        while input.send(service::Input::Tick).is_ok() {
            std::thread::sleep(SILENCE_CHECK);
        }
    })?;
    let started = Instant::now();
    service::serve(&store, inputs, &config.allowances, || silence::Moment {
        wall: enrol::now(),
        running: started.elapsed(),
    })?;
    Err("every input has stopped".into())
}

struct Terminal;

impl Show for Terminal {
    fn code(&mut self, code: &Code, listening: std::net::SocketAddr, lifetime: Duration) {
        let host = rustix::system::uname().nodename().to_string_lossy().into_owned();
        println!("Enrolment code:  {code}");
        println!();
        println!("On the new host, run:");
        println!("    vigilant-canine-broker enrol {host} {code}");
        println!();
        println!(
            "Four letters of each word are enough. The code is good for one attempt, for {}, on port {}.",
            silence::spoken(lifetime),
            listening.port()
        );
        println!("Waiting...");
    }

    fn turned_away(&mut self, why: &EnrolError) {
        println!("(a connection that did not try the code: {why})");
    }
}

fn enrol_one(config: &Config, state: &Path, kind: Kind) -> Result<()> {
    let ca = ca_file::load_or_create(state).map_err(|e| format!("the CA in {}: {e}", state.display()))?;
    let name = enrol::run(
        &ca,
        &config.database(state),
        config.enrol_listen,
        config.listen.port(),
        kind,
        CODE_LIFETIME,
        &mut Terminal,
    )?;
    println!("Enrolled {name} as a {}.", kind.as_str());
    Ok(())
}

fn hosts(config: &Config, state: &Path) -> Result<()> {
    let store = Store::open(&config.database(state))?;
    let now = enrol::now();
    for h in store.hosts()? {
        let seen = match h.last_seen {
            Some(t) => format!(
                "{} ago",
                silence::spoken(Duration::from_secs(u64::try_from(now - t).unwrap_or(0)))
            ),
            None => "never".into(),
        };
        let quiet = if h.silent { "  (silent)" } else { "" };
        let watched = match h.health {
            Some(Health::Watching) | None => "",
            Some(Health::Partly) => "  (some files not watched)",
            Some(Health::NotWatching) => "  (NOT WATCHED)",
        };
        println!(
            "{:<24} {:<8} last heard from {seen}{quiet}{watched}",
            h.name,
            h.kind.as_str()
        );
    }
    Ok(())
}

fn remove(config: &Config, state: &Path, name: &str) -> Result<()> {
    let store = Store::open(&config.database(state))?;
    if !store.remove(name, enrol::now())? {
        return Err(format!("no enrolled host is named {name:?}").into());
    }
    println!("Removed {name}. Its certificate opens nothing from now on; its alerts are kept.");
    Ok(())
}
