//! The thread that owns the store. Everything that reaches the store arrives here as an [`Input`] over one channel —
//! what the sensor observed, and questions from the D-Bus side — so SQLite has exactly one user (decided 2026-12-07,
//! "Its inputs run on threads").

use std::sync::mpsc::{Receiver, Sender};

use vc_log::log;
use vc_proto::SensorMessage;

use crate::alert::{Alert, Severity};
use crate::store::{Store, StoreError, StoredAlert};

/// A failed query, as the asker sees it: the store's own error stays in the broker's log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QueryFailed;

pub type Reply<T> = Sender<Result<T, QueryFailed>>;

#[derive(Debug)]
pub enum Query {
    Recent {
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
}

#[derive(Debug)]
pub enum Input {
    Sensor(SensorMessage),
    Query(Query),
    /// The hub has stored this alert.
    Forwarded(i64),
}

/// Handles input until every sender has gone. `raised` is told of each alert once it is stored. A failure to store
/// an alert ends the loop, since the broker cannot do its job; a failed query is answered as failed and logged.
pub fn serve(store: &Store, input: Receiver<Input>, mut raised: impl FnMut(i64, Severity)) -> Result<(), StoreError> {
    for item in input {
        match item {
            Input::Sensor(msg) => {
                let Some(alert) = Alert::from_sensor(&msg) else {
                    continue;
                };
                let id = store.record(&alert)?;
                log!(Info, "alert {id}: {}", alert.summary);
                raised(id, alert.severity);
            }
            // A dropped reply means the asker has gone; nothing to do about it.
            Input::Query(Query::Recent { limit, reply }) => drop(reply.send(answer(store.recent(limit)))),
            Input::Query(Query::Get { id, reply }) => drop(reply.send(answer(store.get(id)))),
            Input::Query(Query::Acknowledge { id, reply }) => drop(reply.send(answer(store.acknowledge(id)))),
            Input::Query(Query::Unforwarded { limit, reply }) => drop(reply.send(answer(store.unforwarded(limit)))),
            // Not fatal: an alert left unmarked is sent again, and the hub stores it once.
            Input::Forwarded(id) => drop(answer(store.mark_forwarded(id))),
        }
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
    use std::sync::mpsc;
    use vc_proto::{EntryChange, EventPath, FileChange, Object, RawPath};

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
        tx.send(Input::Query(Query::Recent {
            limit: 10,
            reply: recent_tx,
        }))
        .unwrap();
        drop(tx);

        let mut announced = Vec::new();
        serve(&store, rx, |id, sev| announced.push((id, sev))).unwrap();

        assert_eq!(announced, vec![(1, Severity::Warning)]);
        assert_eq!(ack_rx.recv().unwrap(), Ok(true));
        let recent = recent_rx.recv().unwrap().unwrap();
        assert_eq!(recent.len(), 1);
        assert!(
            recent[0].acknowledged,
            "the acknowledgement was handled before the read that followed it"
        );
    }
}
