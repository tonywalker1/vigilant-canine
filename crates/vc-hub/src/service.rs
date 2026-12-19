//! The thread that owns the hub's store. Every connection's thread and the silence timer reach the store through one
//! channel of [`Input`], so SQLite has exactly one user in the daemon, as in the broker (decided 2026-12-07).

use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

use vc_log::log;
use vc_proto::hub::ForwardedAlert;
use vc_proto::{Health, Severity};

use crate::silence::{self, Allowances, Moment, Vigil};
use crate::store::{Recorded, Store, StoreError};

/// A failed request, as the connection thread sees it; the store's own error stays in the hub's log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Failed;

pub type Reply<T> = Sender<Result<T, Failed>>;

/// An enrolled host, as a connection knows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Peer {
    pub id: i64,
    pub name: String,
}

#[derive(Debug)]
pub enum Input {
    /// Which enrolled host holds the certificate with this fingerprint, if any.
    Identify {
        certificate: [u8; 32],
        reply: Reply<Option<Peer>>,
    },
    /// A host sent an alert; answer once it is committed.
    Forwarded {
        host: i64,
        alert: Box<ForwardedAlert>,
        reply: Reply<Recorded>,
    },
    /// A host sent something: it is not silent. With what it said of its health, if it did.
    HeardFrom { host: i64, health: Option<Health> },
    /// Time to look for hosts gone quiet.
    Tick,
}

/// Handles input until every sender has gone. `now` gives the time. A failure to write is fatal, as
/// in the broker; a failed lookup is answered as failed and logged.
pub fn serve(
    store: &Store,
    input: Receiver<Input>,
    allowances: &Allowances,
    now: impl Fn() -> Moment,
) -> Result<(), StoreError> {
    let mut vigil = Vigil::default();
    for item in input {
        match item {
            Input::Identify { certificate, reply } => {
                let found = store
                    .host_by_certificate(&certificate)
                    .map(|h| h.map(|h| Peer { id: h.id, name: h.name }));
                drop(reply.send(answered(found)));
            }
            Input::Forwarded { host, alert, reply } => {
                heard_from(store, host, now().wall)?;
                let recorded = store.record_forwarded(host, &alert)?;
                let _ = reply.send(Ok(recorded));
            }
            Input::HeardFrom { host, health } => {
                heard_from(store, host, now().wall)?;
                if let Some(health) = health {
                    store.set_health(host, health)?;
                }
            }
            Input::Tick => {
                let now = now();
                store.forget_the_future(now.wall)?;
                if !vigil.look(now) {
                    continue;
                }
                let hosts = store.hosts()?;
                for (host, quiet) in silence::newly_silent(&hosts, now.wall, allowances) {
                    let summary = format!("{} has not reported for {}", host.name, silence::spoken(quiet));
                    store.raise(host.id, Severity::Warning, &summary)?;
                    store.mark_silent(host.id)?;
                    log!(Warning, "{summary}");
                }
            }
        }
    }
    Ok(())
}

/// Notes the host as heard from, and if it had gone quiet, says that it is back.
fn heard_from(store: &Store, host: i64, now: i64) -> Result<(), StoreError> {
    let Some(before) = store.heard_from(host, now)? else {
        return Ok(());
    };
    if before.silent {
        let since = before.last_seen.unwrap_or(before.enrolled_at);
        let quiet = Duration::from_secs(u64::try_from(now - since).unwrap_or(0));
        let summary = format!("{} is reporting again after {}", before.name, silence::spoken(quiet));
        store.raise(host, Severity::Info, &summary)?;
        log!(Notice, "{summary}");
    }
    Ok(())
}

fn answered<T>(r: Result<T, StoreError>) -> Result<T, Failed> {
    r.map_err(|e| {
        log!(Error, "the store could not answer: {e}");
        Failed
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Kind;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};

    /// Runs the service over `store`, giving it each input at its time: the wall clock's, and how long the hub has run.
    fn play(store: &Store, allow: &Allowances, steps: Vec<(i64, u64, Input)>) -> Vec<(String, String)> {
        let clock = Arc::new(Mutex::new(Moment {
            wall: 0,
            running: Duration::ZERO,
        }));
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|s| {
            let c = clock.clone();
            s.spawn(move || {
                for (wall, running, input) in steps {
                    // Answered once everything before it was handled, so the clock moves only between inputs.
                    let (reply, handled) = mpsc::channel();
                    let certificate = [0; 32];
                    tx.send(Input::Identify { certificate, reply }).unwrap();
                    handled.recv().unwrap().unwrap();
                    *c.lock().unwrap() = Moment {
                        wall,
                        running: Duration::from_secs(running),
                    };
                    tx.send(input).unwrap();
                }
            });
            serve(store, rx, allow, || *clock.lock().unwrap()).unwrap();
        });
        store.alerts().unwrap().into_iter().map(|a| (a.1, a.3)).collect()
    }

    fn allow(server: u64) -> Allowances {
        Allowances {
            server: Duration::from_secs(server),
            ..Allowances::default()
        }
    }

    #[test]
    fn a_host_that_goes_quiet_is_reported_once_and_its_return_once() {
        let store = Store::in_memory().unwrap();
        let host = store.enrol("pi", Kind::Server, &[1; 32], 0).unwrap();
        let health = None;
        let said = play(
            &store,
            &allow(1500),
            vec![
                (0, 0, Input::Tick),
                (1000, 1000, Input::Tick),
                (1560, 1560, Input::Tick),
                (1620, 1620, Input::Tick),
                (3000, 3000, Input::HeardFrom { host, health }),
            ],
        );
        assert_eq!(
            said,
            vec![
                ("warning".into(), "pi has not reported for 26 minutes".into()),
                ("info".into(), "pi is reporting again after 50 minutes".into()),
            ]
        );
    }

    #[test]
    fn a_hub_back_after_hours_gives_hosts_time_to_report_and_then_reports_those_that_do_not() {
        let store = Store::in_memory().unwrap();
        let back = store.enrol("pi", Kind::Server, &[1; 32], 0).unwrap();
        let gone = store.enrol("nas", Kind::Server, &[2; 32], 0).unwrap();
        for h in [back, gone] {
            store.heard_from(h, 1000).unwrap();
        }
        // The hub was off from 1000 for three hours, longer than a server may be quiet.
        let health = None;
        let on = 1000 + 3 * 3600;
        let mut steps = vec![
            (on, 0, Input::Tick),
            (on + 30, 30, Input::HeardFrom { host: back, health }),
        ];
        steps.extend((1..=16).map(|m| (on + m * 60, m as u64 * 60, Input::Tick)));
        assert_eq!(
            play(&store, &Allowances::default(), steps),
            vec![("warning".into(), "nas has not reported for 3 hours".into())]
        );
    }

    #[test]
    fn a_clock_set_forward_does_not_make_every_host_silent() {
        let store = Store::in_memory().unwrap();
        let host = store.enrol("pi", Kind::Server, &[1; 32], 0).unwrap();
        // A board without a clock of its own, listening since it thought it was 1970, learns the time from NTP.
        let now = 1_800_000_000;
        let health = None;
        let steps = vec![
            (0, 0, Input::Tick),
            (1200, 1200, Input::HeardFrom { host, health }),
            (1260, 1260, Input::Tick),
            (now, 1320, Input::Tick),
            (now + 60, 1380, Input::HeardFrom { host, health }),
            (now + 1000, 2320, Input::Tick),
        ];
        assert_eq!(play(&store, &Allowances::default(), steps), vec![]);
    }

    #[test]
    fn a_host_last_heard_under_a_clock_since_set_back_is_still_missed() {
        let store = Store::in_memory().unwrap();
        let host = store.enrol("pi", Kind::Server, &[1; 32], 0).unwrap();
        store.heard_from(host, 1_000_000_000).unwrap();
        let steps = (0..60).map(|m| (500 + m * 60, m as u64 * 60, Input::Tick)).collect();
        assert_eq!(
            play(&store, &allow(1800), steps),
            vec![("warning".into(), "pi has not reported for 31 minutes".into())]
        );
    }

    #[test]
    fn a_hosts_health_is_kept_with_it() {
        let store = Store::in_memory().unwrap();
        let host = store.enrol("pi", Kind::Server, &[1; 32], 0).unwrap();
        let heard = |health| Input::HeardFrom { host, health };
        play(
            &store,
            &Allowances::default(),
            vec![(1, 1, heard(Some(Health::NotWatching))), (2, 2, heard(None))],
        );
        let h = store.hosts().unwrap().remove(0);
        assert_eq!((h.last_seen, h.health), (Some(2), Some(Health::NotWatching)));
    }
}
