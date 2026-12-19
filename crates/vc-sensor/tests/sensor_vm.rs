//! `vigilant-canined` end to end: the real binary, real filesystems in the VM, and this test as the broker. Needs root,
//! so it is `#[ignore]`d and `scripts/vm-test.sh` runs it.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use common::{Sensor, fixture, scratch};
use vc_proto::{Coverage, EntryChange, EventPath, FileChange, Health, Object, RawPath, SensorMessage};

fn resolved(path: &Path) -> EventPath {
    EventPath::Resolved(RawPath::new(path.as_os_str().as_encoded_bytes()).unwrap())
}

fn entry(change: EntryChange, object: Object, path: &Path) -> SensorMessage {
    SensorMessage::Change(FileChange::Entry {
        change,
        object,
        path: resolved(path),
    })
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn only_changes_under_watched_paths_reach_the_broker() {
    let root = scratch("sensor-loop");
    let (watched, near, other) = (root.join("watched"), root.join("watched-not"), root.join("other"));
    for d in [&watched, &near, &other] {
        fs::create_dir_all(d).unwrap();
    }
    let sensor = Sensor::start("loop", &[&watched]);
    assert_eq!(sensor.next(), SensorMessage::Coverage(Coverage::new(1, vec![])));

    fs::write(other.join("a"), b"x").unwrap(); // dropped: elsewhere on the same filesystem
    fs::write(near.join("a"), b"x").unwrap(); // dropped: a sibling sharing the watched path's prefix
    fs::write(watched.join("f"), b"hi").unwrap();
    fs::rename(watched.join("f"), other.join("f")).unwrap(); // sent: a watched file leaving
    fs::rename(other.join("a"), other.join("b")).unwrap(); // dropped: neither end watched

    let f = watched.join("f");
    assert_eq!(
        sensor.until(&watched.join("end")),
        vec![
            entry(EntryChange::Created, Object::File, &f),
            entry(EntryChange::Modified, Object::File, &f),
            entry(EntryChange::Written, Object::File, &f),
            SensorMessage::Change(FileChange::Renamed {
                object: Object::File,
                from: resolved(&f),
                to: resolved(&other.join("f")),
            }),
        ]
    );
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn a_place_that_cannot_be_watched_is_named_and_the_others_are_watched() {
    let watched = scratch("sensor-gap");
    let subvolume = fixture("VC_VM_BTRFS_SUB"); // takes no filesystem mark: EXDEV
    let sensor = Sensor::start("gap", &[&subvolume, &watched]);
    let coverage = sensor.coverage();
    assert_eq!((coverage.places, coverage.health()), (2, Health::Partly));
    assert_eq!(
        coverage.gaps[0].path,
        RawPath::new(subvolume.as_os_str().as_encoded_bytes()).unwrap()
    );
    assert!(coverage.gaps[0].reason.contains("btrfs"), "{coverage:?}");

    fs::write(watched.join("f"), b"x").unwrap();
    assert!(!sensor.until(&watched.join("end")).is_empty());
}

/// Unmounts when the test ends, if the test has not.
struct Mounted<'a>(&'a Path);

impl Drop for Mounted<'_> {
    fn drop(&mut self) {
        // Lazily: the sensor holds a directory of a filesystem it watches open.
        let _ = Command::new("umount").arg("-l").arg(self.0).status();
    }
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn a_filesystem_mounted_after_the_sensor_started_is_watched() {
    let home = scratch("sensor-mount").join("home");
    fs::create_dir(&home).unwrap();
    let watched = home.join(".config/autostart");
    let sensor = Sensor::start("mount", &[&watched]);
    assert_eq!(
        sensor.coverage().health(),
        Health::Watching,
        "a place not there yet is no gap"
    );

    // As a home directory mounted at login: the mark made at the start is on the filesystem underneath.
    let made = Command::new("mount").args(["-t", "tmpfs", "none"]).arg(&home).status();
    assert!(made.unwrap().success());
    let _mounted = Mounted(&home);
    // Well under a pulse, so it was the mount that told the sensor and not its next look around.
    std::thread::sleep(Duration::from_millis(500));
    fs::create_dir_all(&watched).unwrap();
    let evil = watched.join("evil.desktop");
    fs::write(&evil, b"x").unwrap();
    let got = sensor.until(&watched.join("end"));
    assert!(
        got.contains(&entry(EntryChange::Written, Object::File, &evil)),
        "{got:?}"
    );
}
