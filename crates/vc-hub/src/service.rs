//! The thread that owns the hub's store. Every connection's thread and the silence timer reach the store through one
//! channel of [`Input`], so SQLite has exactly one user in the daemon, as in the broker (decided 2026-12-07).

use std::sync::mpsc::{Receiver, Sender};
use std::time::Duration;

use vc_log::log;
use vc_proto::Severity;
use vc_proto::hub::ForwardedAlert;

use crate::silence::{self, Allowances};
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
    /// A host sent something: it is not silent.
    HeardFrom { host: i64 },
    /// Time to look for hosts gone quiet.
    Tick,
}

/// Handles input until every sender has gone. `now` gives the time in Unix seconds. A failure to write is fatal, as
/// in the broker; a failed lookup is answered as failed and logged.
pub fn serve(
    store: &Store,
    input: Receiver<Input>,
    allowances: &Allowances,
    now: impl Fn() -> i64,
) -> Result<(), StoreError> {
    for item in input {
        match item {
            Input::Identify { certificate, reply } => {
                let found = store
                    .host_by_certificate(&certificate)
                    .map(|h| h.map(|h| Peer { id: h.id, name: h.name }));
                drop(reply.send(answered(found)));
            }
            Input::Forwarded { host, alert, reply } => {
                heard_from(store, host, now())?;
                let recorded = store.record_forwarded(host, &alert)?;
                let _ = reply.send(Ok(recorded));
            }
            Input::HeardFrom { host } => heard_from(store, host, now())?,
            Input::Tick => {
                let hosts = store.hosts()?;
                for (host, quiet) in silence::newly_silent(&hosts, now(), allowances) {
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

    #[test]
    fn a_host_that_goes_quiet_is_reported_once_and_its_return_once() {
        let store = Store::in_memory().unwrap();
        let id = store.enrol("pi", Kind::Server, &[1; 32], 0).unwrap();
        let clock = Arc::new(Mutex::new(0i64));
        let allow = Allowances {
            server: Duration::from_secs(100),
            ..Allowances::default()
        };
        let (tx, rx) = mpsc::channel();
        let steps = [
            (50, Input::Tick),
            (150, Input::Tick),
            (200, Input::Tick),
            (300, Input::HeardFrom { host: id }),
        ];
        for (t, input) in steps {
            *clock.lock().unwrap() = t;
            tx.send(input).unwrap();
            // One input at a time, each at its own time.
            let (one_tx, one_rx) = mpsc::channel();
            one_tx.send(rx.recv().unwrap()).unwrap();
            drop(one_tx);
            let c = clock.clone();
            serve(&store, one_rx, &allow, move || *c.lock().unwrap()).unwrap();
        }
        let said: Vec<(String, String)> = store.alerts().unwrap().into_iter().map(|a| (a.1, a.3)).collect();
        assert_eq!(
            said,
            vec![
                ("warning".into(), "pi has not reported for 2 minutes".into()),
                ("info".into(), "pi is reporting again after 5 minutes".into()),
            ]
        );
    }
}
