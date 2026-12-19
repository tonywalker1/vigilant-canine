//! The broker's hub link against the real hub on the loopback interface: the hub's enrolment, listener and store
//! thread from `vc_hub`, and on this side the broker's enrolment, store thread and link thread, with short timings.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use vc_broker::hub_link::{self, Timing};
use vc_broker::service::{self, Event, Input};
use vc_broker::store::Store;
use vc_hub::enrol::{self as hub_enrol, Show};
use vc_hub::silence::{Allowances, Moment};
use vc_hub::store::{Kind, Store as HubStore};
use vc_hub::{ca_file, server, service as hub_service};
use vc_link::code::Code;
use vc_link::enrol::EnrolError;
use vc_link::policy;
use vc_proto::{Coverage, EntryChange, EventPath, FileChange, Health, Object, RawPath, SensorMessage};

/// How long a change in what is watched lasts before it is reported, here.
const SETTLE: Duration = Duration::from_millis(300);

const FAST: Timing = Timing {
    heartbeat: Duration::from_millis(200),
    not_enrolled: Duration::from_millis(50),
    first_retry: Duration::from_millis(20),
    longest_retry: Duration::from_millis(100),
};

struct Hub {
    dir: PathBuf,
    report: SocketAddr,
    offset: Arc<AtomicI64>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Captured(Sender<(Code, SocketAddr)>);

impl Show for Captured {
    fn code(&mut self, code: &Code, listening: SocketAddr, _: Duration) {
        self.0.send((code.clone(), listening)).unwrap();
    }
    fn turned_away(&mut self, _: &EnrolError) {}
}

impl Hub {
    /// A hub with its CA, store thread and a port reserved for reports, not yet taking them.
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("vc-broker-hub-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("broker")).unwrap();
        ca_file::load_or_create(&dir).unwrap();
        let report = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        Hub {
            dir,
            report,
            offset: Arc::new(AtomicI64::new(0)),
        }
    }

    fn database(&self) -> PathBuf {
        self.dir.join("hub.sqlite")
    }

    fn broker_dir(&self) -> PathBuf {
        self.dir.join("broker")
    }

    /// Starts taking reports on the reserved port.
    fn serve(&self) {
        let ca = ca_file::load_or_create(&self.dir).unwrap();
        let (cert, key) = ca.issue_hub().unwrap();
        let tls = policy::hub_config(ca.cert(), cert, key.private_key_der()).unwrap();
        let listener = TcpListener::bind(self.report).unwrap();
        let (input, inputs) = mpsc::channel();
        let (db, clock) = (self.database(), self.offset.clone());
        std::thread::spawn(move || {
            let store = HubStore::open(&db).unwrap();
            let started = Instant::now();
            let now = move || Moment {
                wall: hub_enrol::now() + clock.load(Ordering::SeqCst),
                running: started.elapsed(),
            };
            hub_service::serve(&store, inputs, &Allowances::default(), now).unwrap();
        });
        std::thread::spawn(move || server::serve(listener, tls, input));
    }

    /// Runs `vigilant-canine-hub enrol` and the broker's `enrol` against it.
    fn enrol(&self, name: &str) -> Result<(), String> {
        let ca = ca_file::load_or_create(&self.dir).unwrap();
        let (database, port) = (self.database(), self.report.port());
        let (shown, code) = mpsc::channel();
        let command = std::thread::spawn(move || {
            hub_enrol::run(
                &ca,
                &database,
                "127.0.0.1:0".parse().unwrap(),
                port,
                Kind::Server,
                Duration::from_secs(30),
                &mut Captured(shown),
            )
            .map_err(|e| e.to_string())
        });
        let (code, at) = code.recv().unwrap();
        let enrolled = hub_link::enrol(&self.broker_dir(), &at.to_string(), code.as_str(), name, false);
        command.join().unwrap()?;
        enrolled.map(drop).map_err(|e| e.to_string())
    }

    fn summaries(&self) -> Vec<String> {
        HubStore::open(&self.database())
            .unwrap()
            .alerts()
            .unwrap()
            .into_iter()
            .map(|a| a.3)
            .collect()
    }
}

/// A broker whose sensor watches everything it should.
fn broker(hub: &Hub) -> Sender<Input> {
    let input = broker_without_sensor(hub);
    input.send(covered()).unwrap();
    input
}

fn covered() -> Input {
    Input::Sensor(SensorMessage::Coverage(Coverage::new(1, vec![])))
}

/// The broker's store thread and hub link, as `main` runs them. Returns the store thread's channel.
fn broker_without_sensor(hub: &Hub) -> Sender<Input> {
    let db = hub.broker_dir().join("broker.sqlite");
    let (input, inputs) = mpsc::channel();
    let (wake, woken) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let store = Store::open(&db).unwrap();
        service::serve(&store, inputs, SETTLE, |event| {
            if event != Event::WatchChanged {
                let _ = wake.try_send(());
            }
        })
        .unwrap();
    });
    let (dir, link_input) = (hub.broker_dir(), input.clone());
    std::thread::spawn(move || hub_link::run(&dir, &link_input, &woken, FAST));
    input
}

fn written(input: &Sender<Input>, path: &str) {
    let path = EventPath::Resolved(RawPath::new(path.as_bytes().to_vec()).unwrap());
    let change = FileChange::Entry {
        change: EntryChange::Written,
        object: Object::File,
        path,
    };
    input.send(Input::Sensor(SensorMessage::Change(change))).unwrap();
}

fn unforwarded(hub: &Hub) -> usize {
    Store::open(&hub.broker_dir().join("broker.sqlite"))
        .unwrap()
        .unforwarded(100)
        .unwrap()
        .len()
}

/// Waits up to ten seconds for `done`.
fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "never: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn alerts_reach_the_hub_and_are_marked_forwarded() {
    let hub = Hub::new("forwarded");
    hub.serve();
    hub.enrol("laptop").unwrap();
    let input = broker(&hub);
    for p in ["/etc/a", "/etc/b", "/etc/c"] {
        written(&input, p);
    }
    eventually("three alerts on the hub", || hub.summaries().len() == 3);
    eventually("all marked forwarded", || unforwarded(&hub) == 0);
    std::thread::sleep(FAST.heartbeat * 2);
    assert_eq!(hub.summaries().len(), 3, "nothing was sent twice");
}

#[test]
fn alerts_from_before_enrolment_are_sent_once_enrolled() {
    let hub = Hub::new("late");
    hub.serve();
    let input = broker(&hub);
    written(&input, "/etc/before");
    eventually("the alert is stored", || unforwarded(&hub) == 1);
    std::thread::sleep(FAST.not_enrolled * 3);
    assert!(hub.summaries().is_empty());
    hub.enrol("laptop").unwrap();
    eventually("the earlier alert on the hub", || hub.summaries().len() == 1);
}

#[test]
fn a_hub_that_is_down_is_retried_and_nothing_is_lost() {
    let hub = Hub::new("down");
    // Enrolment runs on its own port, so the hub can enrol the host while taking no reports.
    hub.enrol("laptop").unwrap();
    let input = broker(&hub);
    written(&input, "/etc/a");
    written(&input, "/etc/b");
    std::thread::sleep(FAST.longest_retry * 3);
    assert_eq!(unforwarded(&hub), 2);
    hub.serve();
    eventually("both alerts on the hub", || hub.summaries().len() == 2);
    eventually("both marked forwarded", || unforwarded(&hub) == 0);
}

#[test]
fn a_heartbeat_keeps_a_quiet_host_from_being_reported_silent() {
    let hub = Hub::new("heartbeat");
    hub.serve();
    hub.enrol("pi").unwrap();
    let _input = broker(&hub);
    let hosts = || HubStore::open(&hub.database()).unwrap().hosts().unwrap();
    eventually("the host connected", || hosts()[0].last_seen.is_some());
    hub.offset.store(3 * 3600, Ordering::SeqCst);
    let later = hub_enrol::now() + 3 * 3600;
    eventually("a heartbeat with nothing to send", || {
        hosts()[0].last_seen >= Some(later)
    });
}

#[test]
fn a_host_whose_sensor_stops_is_not_taken_for_a_healthy_one() {
    let hub = Hub::new("sensor-stops");
    hub.serve();
    hub.enrol("pi").unwrap();
    let health = || HubStore::open(&hub.database()).unwrap().hosts().unwrap()[0].health;
    let input = broker(&hub);
    eventually("a watched host", || health() == Some(Health::Watching));
    assert!(hub.summaries().is_empty());

    // The sensor alone stops: the broker goes on, heartbeats and all.
    input.send(Input::SensorLost).unwrap();
    eventually("a host not watched", || health() == Some(Health::NotWatching));
    eventually("and an alert that says so", || {
        hub.summaries().iter().any(|s| s.contains("the sensor is not running"))
    });

    input.send(covered()).unwrap();
    eventually("a watched host again", || health() == Some(Health::Watching));
}

#[test]
fn a_host_that_never_had_a_sensor_says_so() {
    let hub = Hub::new("no-sensor");
    hub.serve();
    hub.enrol("pi").unwrap();
    let _input = broker_without_sensor(&hub);
    let health = || HubStore::open(&hub.database()).unwrap().hosts().unwrap()[0].health;
    eventually("a host not watched", || health() == Some(Health::NotWatching));
}

#[test]
fn alerts_after_the_brokers_database_is_lost_reach_the_hub() {
    let hub = Hub::new("database-lost");
    hub.serve();
    hub.enrol("laptop").unwrap();
    // Two brokers one after the other, the second with a fresh database and so numbering its alerts from 1 again.
    for (n, path) in ["/etc/old", "/etc/cron.d/evil"].into_iter().enumerate() {
        for f in ["broker.sqlite", "broker.sqlite-wal", "broker.sqlite-shm"] {
            let _ = std::fs::remove_file(hub.broker_dir().join(f));
        }
        let input = broker(&hub);
        written(&input, path);
        eventually(path, || hub.summaries().len() == n + 1);
    }
    assert!(hub.summaries()[1].contains("/etc/cron.d/evil"));
}

#[test]
fn a_host_removed_while_connected_forwards_nothing_more_and_keeps_its_alerts() {
    let hub = Hub::new("removed");
    hub.serve();
    hub.enrol("laptop").unwrap();
    let input = broker(&hub);
    let hosts = || HubStore::open(&hub.database()).unwrap().hosts().unwrap();
    eventually("the host connected", || {
        hosts().first().is_some_and(|h| h.last_seen.is_some())
    });
    assert!(
        HubStore::open(&hub.database())
            .unwrap()
            .remove("laptop", hub_enrol::now())
            .unwrap()
    );

    // The hub refuses the alert on the open connection, and every connection after it.
    written(&input, "/etc/a");
    eventually("the alert is stored", || unforwarded(&hub) == 1);
    std::thread::sleep(FAST.longest_retry * 3);
    assert_eq!(unforwarded(&hub), 1, "kept for a hub that takes it");
    assert!(hub.summaries().is_empty());
}

#[test]
fn enrolling_twice_needs_replace_and_does_not_spend_the_code() {
    let hub = Hub::new("twice");
    hub.enrol("laptop").unwrap();
    let err = hub_link::enrol(&hub.broker_dir(), "127.0.0.1:1", "acid zoo", "laptop", false).unwrap_err();
    assert!(err.to_string().contains("already enrolled"), "{err}");
}
