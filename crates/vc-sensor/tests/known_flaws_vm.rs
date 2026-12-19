//! Flaws found in the review of 2026-12-18 and not fixed yet, each as the test its fix must pass. `should_panic` expects
//! the flaw, by the words it is asserted with, so the fix makes its test fail until the attribute is taken off and the
//! test moved to `sensor_vm.rs`. Needs root and the VM: `scripts/vm-test.sh`.

mod common;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use common::{Sensor, scratch};
use vc_proto::SensorMessage;

/// Long enough for the sensor to have dealt with everything before it.
fn pause() {
    std::thread::sleep(Duration::from_millis(500));
}

fn names(said: &[SensorMessage], path: &Path) -> bool {
    let path = format!("{path:?}");
    said.iter().any(|m| format!("{m:?}").contains(&path))
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
#[should_panic(expected = "KNOWN FLAW: a file put in place by renaming a parent")]
fn a_file_put_in_place_by_renaming_a_parent_is_reported() {
    let home = scratch("flaw-rename");
    let autostart = home.join(".config/autostart");
    fs::create_dir_all(&autostart).unwrap();
    let sensor = Sensor::start("flaw-rename", &[&autostart]);
    sensor.coverage();

    fs::rename(home.join(".config"), home.join("x")).unwrap();
    pause();
    fs::write(home.join("x/autostart/evil.desktop"), b"x").unwrap();
    pause();
    fs::rename(home.join("x"), home.join(".config")).unwrap();
    pause();
    assert!(autostart.join("evil.desktop").exists());
    let got = sensor.until(&autostart.join("end"));
    assert!(
        !got.is_empty(),
        "KNOWN FLAW: a file put in place by renaming a parent went unreported"
    );
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
#[should_panic(expected = "KNOWN FLAW: a write through a hard link")]
fn a_write_through_a_hard_link_is_reported() {
    let home = scratch("flaw-link");
    let (ssh, keys) = (home.join(".ssh"), home.join(".ssh/authorized_keys"));
    fs::create_dir(&ssh).unwrap();
    fs::write(&keys, b"good\n").unwrap();
    let sensor = Sensor::start("flaw-link", &[&ssh]);
    sensor.coverage();

    fs::hard_link(&keys, home.join("notes")).unwrap();
    let mut notes = fs::OpenOptions::new().append(true).open(home.join("notes")).unwrap();
    notes.write_all(b"evil\n").unwrap();
    drop(notes);
    assert_eq!(fs::read(&keys).unwrap(), b"good\nevil\n");
    let got = sensor.until(&ssh.join("end"));
    assert!(
        !got.is_empty(),
        "KNOWN FLAW: a write through a hard link went unreported"
    );
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
#[should_panic(expected = "KNOWN FLAW: deleting an unwatched tree")]
fn deleting_an_unwatched_tree_reports_nothing() {
    let home = scratch("flaw-tree");
    let watched = home.join("watched");
    fs::create_dir(&watched).unwrap();
    // Fewer deletions than the kernel queues (16384), or the marker could be lost with the rest.
    for d in 0..1000 {
        let d = home.join(format!("build/d{d}"));
        fs::create_dir_all(&d).unwrap();
        for f in 0..10 {
            fs::write(d.join(format!("f{f}")), b"x").unwrap();
        }
    }
    let sensor = Sensor::start("flaw-tree", &[&watched]);
    sensor.coverage();
    fs::remove_dir_all(home.join("build")).unwrap();
    let got = sensor.until(&watched.join("end"));
    assert!(
        got.is_empty(),
        "KNOWN FLAW: deleting an unwatched tree sent {} messages",
        got.len()
    );
}

/// An ordinary user can fill the kernel's queue: 2.5 seconds of making and deleting files did it three times.
#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
#[should_panic(expected = "KNOWN FLAW: a change lost to an overflow")]
fn a_change_lost_to_an_overflow_is_found() {
    let home = scratch("flaw-overflow");
    let (watched, churn) = (home.join("watched"), home.join("churn"));
    fs::create_dir(&watched).unwrap();
    fs::create_dir(&churn).unwrap();
    let sensor = Sensor::start("flaw-overflow", &[&watched]);
    sensor.coverage();

    let evil = watched.join("evil");
    sensor.stopped(|| {
        for i in 0..20_000 {
            fs::write(churn.join(format!("f{i}")), b"").unwrap();
        }
        fs::write(&evil, b"x").unwrap();
    });
    pause();
    let got = sensor.until(&watched.join("end"));
    assert!(got.contains(&SensorMessage::Overflow), "the queue did not overflow");
    assert!(
        names(&got, &evil),
        "KNOWN FLAW: a change lost to an overflow was never found"
    );
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
#[should_panic(expected = "KNOWN FLAW: a change made while no broker was connected")]
fn a_change_made_while_no_broker_was_connected_is_found() {
    let watched = scratch("flaw-no-broker");
    let sensor = Sensor::start("flaw-no-broker", &[&watched]);
    sensor.coverage();
    let evil = watched.join("evil");
    let sensor = sensor.without_a_broker(|| fs::write(&evil, b"x").unwrap());
    sensor.coverage();
    pause();
    let got = sensor.until(&watched.join("end"));
    assert!(
        names(&got, &evil),
        "KNOWN FLAW: a change made while no broker was connected was never found"
    );
}
