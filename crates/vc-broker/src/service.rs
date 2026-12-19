//! The thread that owns the store. Everything that reaches the store arrives here as an [`Input`] over one channel --
//! what the sensor observed, and questions from the D-Bus side -- so SQLite has exactly one user (decided 2026-12-07,
//! "Its inputs run on threads"). It also keeps this host's health (`health`), which the sensor's messages and the
//! loss of the sensor change.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use vc_log::log;
use vc_proto::{Health, SensorMessage};

use crate::alert::{Alert, Category, Severity};
use crate::health::{Monitor, Watch};
use crate::store::{Store, StoreError, StoredAlert};

/// A failed query, as the asker sees it: the store's own error stays in the broker's log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QueryFailed;

pub type Reply<T> = Sender<Result<T, QueryFailed>>;

#[derive(Debug)]
pub enum Query {
    /// The unacknowledged alerts first (`Store::list`).
    List {
        limit: u32,
        reply: Reply<Vec<StoredAlert>>,
    },
    Get {
        id: i64,
        reply: Reply<Option<StoredAlert>>,
    },
    /// Answers false if there is no such alert.
    Acknowledge {
        id: i64,
        reply: Reply<bool>,
    },
    /// The oldest alerts the hub has not stored yet.
    Unforwarded {
        limit: u32,
        reply: Reply<Vec<StoredAlert>>,
    },
    /// What is being watched at this moment.
    Watch {
        reply: Reply<Watch>,
    },
    /// The health that has settled, if any has yet.
    Settled {
        reply: Reply<Option<Health>>,
    },
}

#[derive(Debug)]
pub enum Input {
    Sensor(SensorMessage),
    /// The connection to the sensor has ended.
    SensorLost,
    Query(Query),
    /// The hub has stored this alert.
    Forwarded(i64),
}

/// What others are told of as it happens.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// An alert was stored.
    Raised { id: i64, severity: Severity },
    /// What is being watched at this moment changed.
    WatchChanged,
    /// A health has settled: there is something new to tell the hub.
    Settled,
}

/// Handles input until every sender has gone. `tell` is told of each event. A failure to store an alert ends the
/// loop, since the broker cannot do its job; a failed query is answered as failed and logged. `settle` is how long a
/// change in what is watched lasts before it is reported (`health::SETTLE`).
pub fn serve(
    store: &Store,
    input: Receiver<Input>,
    settle: Duration,
    mut tell: impl FnMut(Event),
) -> Result<(), StoreError> {
    let mut monitor = Monitor::new(Instant::now(), settle);
    loop {
        // Looked at before each input, not only when there is none, so that a stream of changes cannot put it off.
        if let Some(watch) = monitor.settle(Instant::now()) {
            let alert = watch.alert();
            if worth_raising(store, &alert)? {
                raise(store, &alert, &mut tell)?;
            }
            tell(Event::Settled);
        }
        let item = match monitor.due() {
            Some(at) => input.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => input.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        let watch = match item {
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Ok(Input::Sensor(SensorMessage::Coverage(c))) => Watch::Sensor(c),
            Ok(Input::SensorLost) => Watch::NoSensor,
            Ok(other) => {
                handle(store, other, &monitor, &mut tell)?;
                continue;
            }
        };
        if monitor.set(Instant::now(), watch) {
            tell(Event::WatchChanged);
        }
    }
}

/// Whether a settled state is news: trouble, unless it is the trouble last reported, which a restart of the broker
/// finds again; and the end of trouble, if some was reported.
fn worth_raising(store: &Store, alert: &Alert) -> Result<bool, StoreError> {
    let last = store.last_of(Category::Monitoring)?.map(|s| s.alert);
    Ok(match (&last, alert.severity) {
        (None, Severity::Info) => false,
        (None, _) => true,
        (Some(last), _) => last != alert,
    })
}

fn raise(store: &Store, alert: &Alert, tell: &mut impl FnMut(Event)) -> Result<(), StoreError> {
    let id = store.record(alert)?;
    log!(Info, "alert {id}: {}", alert.summary);
    tell(Event::Raised {
        id,
        severity: alert.severity,
    });
    Ok(())
}

/// Everything but a change in what is watched.
fn handle(store: &Store, input: Input, monitor: &Monitor, tell: &mut impl FnMut(Event)) -> Result<(), StoreError> {
    match input {
        Input::Sensor(msg) => {
            if let Some(alert) = Alert::from_sensor(&msg) {
                raise(store, &alert, tell)?;
            }
        }
        Input::SensorLost => {}
        // A dropped reply means the asker has gone; nothing to do about it.
        Input::Query(Query::List { limit, reply }) => drop(reply.send(answer(store.list(limit)))),
        Input::Query(Query::Get { id, reply }) => drop(reply.send(answer(store.get(id)))),
        Input::Query(Query::Acknowledge { id, reply }) => drop(reply.send(answer(store.acknowledge(id)))),
        Input::Query(Query::Unforwarded { limit, reply }) => drop(reply.send(answer(store.unforwarded(limit)))),
        Input::Query(Query::Watch { reply }) => drop(reply.send(Ok(monitor.current().clone()))),
        Input::Query(Query::Settled { reply }) => drop(reply.send(Ok(monitor.settled().map(Watch::health)))),
        // Not fatal: an alert left unmarked is sent again, and the hub stores it once.
        Input::Forwarded(id) => drop(answer(store.mark_forwarded(id))),
    }
    Ok(())
}

fn answer<T>(result: Result<T, StoreError>) -> Result<T, QueryFailed> {
    result.map_err(|e| {
        log!(Error, "store query failed: {e}");
        QueryFailed
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::SETTLE;
    use std::sync::mpsc;
    use vc_proto::{Coverage, EntryChange, EventPath, FileChange, Object, RawPath};

    fn written(p: &str) -> Input {
        Input::Sensor(SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Written,
            object: Object::File,
            path: EventPath::Resolved(RawPath::new(p.as_bytes().to_vec()).unwrap()),
        }))
    }

    #[test]
    fn changes_are_stored_and_announced_and_queries_answered_in_order() {
        let store = Store::in_memory().unwrap();
        let (tx, rx) = mpsc::channel();
        let (recent_tx, recent_rx) = mpsc::channel();
        let (ack_tx, ack_rx) = mpsc::channel();
        tx.send(written("/etc/a")).unwrap();
        tx.send(Input::Sensor(SensorMessage::Hello { version: 1 })).unwrap(); // not an alert
        tx.send(Input::Query(Query::Acknowledge { id: 1, reply: ack_tx }))
            .unwrap();
        tx.send(Input::Query(Query::List {
            limit: 10,
            reply: recent_tx,
        }))
        .unwrap();
        drop(tx);

        let mut announced = Vec::new();
        serve(&store, rx, SETTLE, |e| announced.push(e)).unwrap();

        let severity = Severity::Warning;
        assert_eq!(announced, vec![Event::Raised { id: 1, severity }]);
        assert_eq!(ack_rx.recv().unwrap(), Ok(true));
        let recent = recent_rx.recv().unwrap().unwrap();
        assert_eq!(recent.len(), 1);
        assert!(
            recent[0].acknowledged,
            "the acknowledgement was handled before the read that followed it"
        );
    }

    /// Runs the service over `store`, giving it each input after its pause, and returns the summaries it then holds,
    /// oldest first, and the events told.
    fn run(store: &Store, settle: Duration, steps: Vec<(u64, Input)>) -> (Vec<String>, Vec<Event>) {
        let (tx, rx) = mpsc::channel();
        let sender = std::thread::spawn(move || {
            for (pause, input) in steps {
                std::thread::sleep(Duration::from_millis(pause));
                tx.send(input).unwrap();
            }
            std::thread::sleep(settle * 3);
        });
        let mut told = Vec::new();
        serve(store, rx, settle, |e| told.push(e)).unwrap();
        sender.join().unwrap();
        let mut all = store.list(100).unwrap();
        all.sort_by_key(|a| a.id);
        (all.into_iter().map(|a| a.alert.summary).collect(), told)
    }

    const QUICK: Duration = Duration::from_millis(100);

    fn covered() -> Input {
        Input::Sensor(SensorMessage::Coverage(Coverage::new(1, vec![])))
    }

    #[test]
    fn a_stopped_sensor_raises_an_alert_and_its_return_another() {
        let store = Store::in_memory().unwrap();
        let (said, told) = run(
            &store,
            QUICK,
            vec![(0, covered()), (300, Input::SensorLost), (300, covered())],
        );
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("the sensor is not running"));
        assert!(said[1].contains("being watched again"));
        let count = |e: Event| told.iter().filter(|t| **t == e).count();
        assert_eq!((count(Event::WatchChanged), count(Event::Settled)), (3, 3), "{told:?}");
    }

    #[test]
    fn a_healthy_start_raises_nothing() {
        let (said, told) = run(&Store::in_memory().unwrap(), QUICK, vec![(0, covered())]);
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(told, [Event::WatchChanged, Event::Settled]);
    }

    #[test]
    fn a_broker_that_restarts_does_not_repeat_trouble_already_reported() {
        let store = Store::in_memory().unwrap();
        for _ in 0..2 {
            let (said, _) = run(&store, QUICK, vec![]);
            assert_eq!(said.len(), 1, "{said:?}");
        }
        let (said, _) = run(&store, QUICK, vec![(0, covered())]);
        assert_eq!(
            said.len(),
            2,
            "its end is reported by whichever broker sees it: {said:?}"
        );
    }

    #[test]
    fn a_stream_of_changes_does_not_put_off_the_report() {
        let store = Store::in_memory().unwrap();
        let steps = (0..60).map(|_| (10, written("/etc/a"))).collect();
        let (said, _) = run(&store, QUICK, steps);
        let at = said
            .iter()
            .position(|s| s.contains("the sensor is not running"))
            .unwrap();
        assert!(at < 40, "reported after {at} changes of 60");
    }
}
