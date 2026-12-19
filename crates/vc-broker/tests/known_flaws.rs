//! Flaws found in the review of 2026-12-18 and not fixed yet, each as the test its fix must pass. `should_panic` expects
//! the flaw, by the words it is asserted with, so the fix makes its test fail until the attribute is taken off and the
//! test moved to where it belongs.

use std::sync::mpsc;

use vc_broker::health::SETTLE;
use vc_broker::service::{self, Input};
use vc_broker::store::Store;
use vc_proto::{Coverage, EntryChange, EventPath, FileChange, Object, RawPath, SensorMessage};

fn path(p: &str) -> EventPath {
    EventPath::Resolved(RawPath::new(p.as_bytes().to_vec()).unwrap())
}

/// What the sensor says of one file replaced as dpkg replaces it: written beside the old one, then renamed over it.
/// Measured in the VM: five messages a file.
fn replaced(file: &str) -> Vec<SensorMessage> {
    let new = format!("{file}.dpkg-new");
    let object = Object::File;
    let mut said: Vec<FileChange> = [
        EntryChange::Created,
        EntryChange::Modified,
        EntryChange::Written,
        EntryChange::AttributesChanged,
    ]
    .map(|change| FileChange::Entry {
        change,
        object,
        path: path(&new),
    })
    .into();
    said.push(FileChange::Renamed {
        object,
        from: path(&new),
        to: path(file),
    });
    said.into_iter().map(SensorMessage::Change).collect()
}

/// How many alerts are left once the service has handled `said`.
fn alerts_after(store: &Store, said: Vec<SensorMessage>) -> usize {
    let (tx, rx) = mpsc::channel();
    tx.send(Input::Sensor(SensorMessage::Coverage(Coverage::new(1, vec![]))))
        .unwrap();
    said.into_iter().for_each(|m| tx.send(Input::Sensor(m)).unwrap());
    drop(tx);
    service::serve(store, rx, SETTLE, |_| {}).unwrap();
    store.list(u32::MAX).unwrap().len()
}

#[test]
#[should_panic(expected = "KNOWN FLAW: one file replaced")]
fn one_file_replaced_is_one_alert() {
    let n = alerts_after(&Store::in_memory().unwrap(), replaced("/etc/a"));
    assert_eq!(n, 1, "KNOWN FLAW: one file replaced raised {n} alerts");
}

#[test]
#[should_panic(expected = "KNOWN FLAW: an upgrade of 1000 files")]
fn an_upgrade_is_not_one_alert_for_each_file() {
    let said = (0..1000).flat_map(|i| replaced(&format!("/usr/bin/f{i}"))).collect();
    let n = alerts_after(&Store::in_memory().unwrap(), said);
    assert!(n < 1000, "KNOWN FLAW: an upgrade of 1000 files raised {n} alerts");
}

#[test]
#[should_panic(expected = "KNOWN FLAW: an alert from long ago")]
fn alerts_from_long_ago_are_not_kept_for_ever() {
    let dir = std::env::temp_dir().join(format!("vc-broker-flaw-old-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.sqlite");
    alerts_after(&Store::open(&db).unwrap(), replaced("/etc/a"));
    // Seen, sent on, and far past the 90 days the design keeps an alert.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("UPDATE alerts SET acknowledged = 1, forwarded = 1, created_at = '2020-01-01T00:00:00.000Z'")
        .unwrap();
    let kept = alerts_after(&Store::open(&db).unwrap(), vec![]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(kept, 0, "KNOWN FLAW: an alert from long ago is still kept");
}
