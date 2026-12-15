//! Sensor and broker end to end: `vigilant-canined` as root, `vigilant-canine-broker` as `nobody`, a write in a watched
//! directory on the VM's ext4 fixture, the alerts read back from the broker's database, and `AlertRaised` heard on a
//! bus standing in for the system bus, which the VM does not run. Needs root, so it is `#[ignore]`d and
//! `scripts/vm-test.sh` runs it.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use futures_core::Stream;
use rusqlite::{Connection, OpenFlags};
use vc_broker::dbus;

const NOBODY: u32 = 65534;

/// A child process, killed when the test ends however it ends.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A message bus at `dir/bus` that admits anyone, standing in for the system bus; returns it and its address.
fn bus(dir: &Path) -> (Daemon, String) {
    let config = dir.join("bus.conf");
    fs::write(
        &config,
        format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path={}/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <!-- A bus admits only its own uid unless told otherwise; the system bus's system.conf says the same. -->
    <allow user="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
            dir.display()
        ),
    )
    .unwrap();
    let mut daemon = Command::new("dbus-daemon")
        .arg(format!("--config-file={}", config.display()))
        .args(["--nofork", "--print-address"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut address = String::new();
    BufReader::new(daemon.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    (Daemon(daemon), address.trim().to_owned())
}

/// Listens on `address` for the broker's `AlertRaised`, passing each (id, severity) to the returned channel. Returns
/// once the subscription is in place.
fn alert_raised(address: String) -> mpsc::Receiver<(i64, String)> {
    let (tx, rx) = mpsc::channel();
    let (ready, subscribed) = mpsc::channel();
    std::thread::spawn(move || {
        zbus::block_on(async move {
            let conn = zbus::connection::Builder::address(address.as_str())
                .build()
                .await
                .unwrap();
            let proxy = zbus::Proxy::new(&conn, dbus::NAME, dbus::PATH, dbus::NAME)
                .await
                .unwrap();
            let mut stream = proxy.receive_signal("AlertRaised").await.unwrap();
            ready.send(()).unwrap();
            while let Some(msg) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await {
                if tx.send(msg.body().deserialize::<(i64, String)>().unwrap()).is_err() {
                    break;
                }
            }
        })
    });
    subscribed.recv().unwrap();
    rx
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

    let (_bus, bus_address) = bus(&run);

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
            .env("DBUS_SYSTEM_BUS_ADDRESS", &bus_address)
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

    // The broker took its bus name before it connected to the sensor, so the subscription finds it.
    let raised = alert_raised(bus_address.clone());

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
    let heard: Vec<(i64, String)> = (0..4)
        .map(|_| raised.recv_timeout(Duration::from_secs(5)).unwrap())
        .collect();
    let warned = |id| (id, "warning".to_owned());
    assert_eq!(
        heard,
        vec![warned(1), warned(2), warned(3), warned(4)],
        "one signal per stored alert"
    );

    assert_eq!(uid_of_process(broker.0.id()), NOBODY, "the broker runs unprivileged");
    assert_eq!(fs::metadata(&db).unwrap().uid(), NOBODY, "and owns its database");
    drop(broker);
    let _ = fs::remove_dir_all(&run);
}
