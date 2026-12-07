//! `vigilant-canined` end to end: the real binary, a filesystem mark on the VM's ext4 fixture, and this test as the
//! broker. Needs root, so it is `#[ignore]`d and `scripts/vm-test.sh` runs it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use vc_proto::{
    BrokerCommand, Channel, EntryChange, EventPath, FileChange, Object, PROTOCOL_VERSION, RawPath, SensorMessage,
};

/// The sensor process, killed when the test ends however it ends.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connect(socket: &Path) -> Channel {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Channel::connect(socket) {
            Ok(ch) => return ch,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("the sensor never listened at {}: {e}", socket.display()),
        }
    }
}

fn entry(change: EntryChange, object: Object, path: &Path) -> SensorMessage {
    SensorMessage::Change(FileChange::Entry {
        change,
        object,
        path: resolved(path),
    })
}

fn resolved(path: &Path) -> EventPath {
    EventPath::Resolved(RawPath::new(path.as_os_str().as_encoded_bytes()).unwrap())
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn only_changes_under_watched_paths_reach_the_broker() {
    let ext4 = PathBuf::from(std::env::var_os("VC_VM_EXT4").expect("VC_VM_EXT4 is set by scripts/vm-guest.sh"));
    let root = fs::canonicalize(&ext4).unwrap().join("sensor-loop");
    let _ = fs::remove_dir_all(&root);
    let (watched, near, other) = (root.join("watched"), root.join("watched-not"), root.join("other"));
    for d in [&watched, &near, &other] {
        fs::create_dir_all(d).unwrap();
    }
    let run = std::env::temp_dir().join(format!("vc-sensor-loop-{}", std::process::id()));
    fs::create_dir_all(&run).unwrap();
    let socket = run.join("sensor.sock");
    let config = run.join("config.toml");
    fs::write(
        &config,
        format!(
            "[sensor]\nwatch = [{:?}]\nbroker_user = \"root\"\nsocket = {:?}\n",
            watched.display().to_string(),
            socket.display().to_string()
        ),
    )
    .unwrap();

    let _daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_vigilant-canined"))
            .arg("--config")
            .arg(&config)
            .spawn()
            .unwrap(),
    );
    let broker = connect(&socket);
    broker
        .send(&BrokerCommand::Hello {
            version: PROTOCOL_VERSION,
        })
        .unwrap();
    broker.set_recv_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(
        broker.recv::<SensorMessage>().unwrap(),
        Some(SensorMessage::Hello {
            version: PROTOCOL_VERSION
        })
    );

    fs::write(other.join("a"), b"x").unwrap(); // dropped: elsewhere on the same filesystem
    fs::write(near.join("a"), b"x").unwrap(); // dropped: a sibling sharing the watched path's prefix
    fs::write(watched.join("f"), b"hi").unwrap();
    fs::rename(watched.join("f"), other.join("f")).unwrap(); // sent: a watched file leaving
    fs::rename(other.join("a"), other.join("b")).unwrap(); // dropped: neither end watched
    fs::create_dir(watched.join("end")).unwrap();

    let end = entry(EntryChange::Created, Object::Directory, &watched.join("end"));
    let mut got = Vec::new();
    while got.last() != Some(&end) {
        match broker.recv::<SensorMessage>() {
            Ok(Some(msg)) => got.push(msg),
            other => panic!("after {got:#?}: {other:?}"),
        }
    }
    let f = watched.join("f");
    assert_eq!(
        got,
        vec![
            entry(EntryChange::Created, Object::File, &f),
            entry(EntryChange::Modified, Object::File, &f),
            entry(EntryChange::Written, Object::File, &f),
            SensorMessage::Change(FileChange::Renamed {
                object: Object::File,
                from: resolved(&f),
                to: resolved(&other.join("f")),
            }),
            end.clone(),
        ]
    );
    fs::remove_dir_all(&run).unwrap();
}
