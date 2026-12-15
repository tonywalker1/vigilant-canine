//! Sensor and broker end to end: `vigilant-canined` as root, `vigilant-canine-broker` as `nobody`, a write in a watched
//! directory on the VM's ext4 fixture, and the alerts read back from the broker's database. Needs root, so it is
//! `#[ignore]`d and `scripts/vm-test.sh` runs it.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};

const NOBODY: u32 = 65534;

/// A child process, killed when the test ends however it ends.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The sensor binary, built beside this test's own crate's binaries by `cargo test --workspace`.
fn sensor_binary() -> PathBuf {
    let broker = PathBuf::from(env!("CARGO_BIN_EXE_vigilant-canine-broker"));
    let sensor = broker.with_file_name("vigilant-canined");
    assert!(
        sensor.exists(),
        "{} is built by `cargo test --workspace --no-run`",
        sensor.display()
    );
    sensor
}

/// Every alert's summary and path, oldest first.
fn alerts(db: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let Ok(conn) = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare("SELECT summary, path FROM alerts ORDER BY id") else {
        return Vec::new();
    };
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn uid_of_process(pid: u32) -> u32 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    line.split_whitespace().nth(2).unwrap().parse().unwrap() // the effective uid
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn a_write_in_a_watched_directory_is_stored_by_the_unprivileged_broker() {
    let ext4 = PathBuf::from(std::env::var_os("VC_VM_EXT4").expect("VC_VM_EXT4 is set by scripts/vm-guest.sh"));
    let watched = fs::canonicalize(&ext4).unwrap().join("broker-e2e/watched");
    let _ = fs::remove_dir_all(watched.parent().unwrap());
    fs::create_dir_all(&watched).unwrap();

    let run = std::env::temp_dir().join(format!("vc-broker-e2e-{}", std::process::id()));
    let state = run.join("state");
    fs::create_dir_all(&state).unwrap();
    rustix::fs::chown(&state, Some(rustix::process::Uid::from_raw(NOBODY)), None).unwrap();
    let (socket, db, config) = (
        run.join("sensor.sock"),
        state.join("broker.sqlite"),
        run.join("config.toml"),
    );
    fs::write(
        &config,
        format!(
            "[sensor]\nwatch = [{:?}]\nbroker_user = \"nobody\"\nsocket = {:?}\n\n[broker]\ndatabase = {:?}\n",
            watched.display().to_string(),
            socket.display().to_string(),
            db.display().to_string(),
        ),
    )
    .unwrap();

    // The build is under the developer's home, which `nobody` cannot enter; it runs a copy from here instead.
    let broker_exe = run.join("vigilant-canine-broker");
    fs::copy(env!("CARGO_BIN_EXE_vigilant-canine-broker"), &broker_exe).unwrap();

    let mut sensor = Command::new(sensor_binary())
        .arg("--config")
        .arg(&config)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (lines_tx, lines) = mpsc::channel();
    let stderr = sensor.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            eprintln!("sensor: {line}");
            let _ = lines_tx.send(line);
        }
    });
    let _sensor = Daemon(sensor);
    let broker = Daemon(
        Command::new(&broker_exe)
            .arg("--config")
            .arg(&config)
            .uid(NOBODY)
            .gid(NOBODY)
            .spawn()
            .unwrap(),
    );

    // Changes made before the broker is connected are dropped by design, so wait for the sensor to say it is.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match lines.recv_timeout(left) {
            Ok(line) if line.contains("broker connected") => break,
            Ok(_) => {}
            Err(e) => panic!("the broker never connected: {e}"),
        }
    }

    fs::write(watched.join("f"), b"hi").unwrap();
    fs::create_dir(watched.join("end")).unwrap();

    let q = |p: &Path| format!("{p:?}");
    let (f, end) = (watched.join("f"), watched.join("end"));
    let want = vec![
        (
            format!("Created {}", q(&f)),
            Some(f.as_os_str().as_encoded_bytes().to_vec()),
        ),
        (
            format!("Modified {}", q(&f)),
            Some(f.as_os_str().as_encoded_bytes().to_vec()),
        ),
        (
            format!("Wrote {}", q(&f)),
            Some(f.as_os_str().as_encoded_bytes().to_vec()),
        ),
        (
            format!("Created directory {}", q(&end)),
            Some(end.as_os_str().as_encoded_bytes().to_vec()),
        ),
    ];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got = alerts(&db);
    while got.len() < want.len() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        got = alerts(&db);
    }
    assert_eq!(got, want);

    assert_eq!(uid_of_process(broker.0.id()), NOBODY, "the broker runs unprivileged");
    assert_eq!(fs::metadata(&db).unwrap().uid(), NOBODY, "and owns its database");
    drop(broker);
    let _ = fs::remove_dir_all(&run);
}
