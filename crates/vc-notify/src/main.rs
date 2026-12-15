//! `vigilant-canine-notify`: the per-session notifier. Takes no arguments; started by the user unit in `data/`.

use std::process::ExitCode;
use std::sync::mpsc;

use vc_api::Bus;
use vc_log::log;
use vc_notify::{Options, WINDOW};

fn main() -> ExitCode {
    if std::env::args_os().len() > 1 {
        log!(Error, "usage: vigilant-canine-notify");
        return ExitCode::from(2);
    }
    let options = Options {
        system: Bus::System,
        session: Bus::Session,
        window: WINDOW,
    };
    // Nobody here waits to be told the notifier has subscribed.
    let (subscribed, _) = mpsc::channel();
    match vc_notify::run(options, subscribed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!(Error, "{e}");
            ExitCode::FAILURE
        }
    }
}
