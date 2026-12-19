//! The hub's pieces together on the loopback interface: enrolment as `vigilant-canine-hub enrol` runs it, the report
//! listener and the store thread as the daemon runs them, and a host on the other end built from `vc_link`. The store
//! thread's clocks are the real ones plus an offset the test can move, so silence needs no waiting.

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use rustls::{ClientConnection, StreamOwned};
use vc_hub::enrol::{self, Show};
use vc_hub::service::{self, Input};
use vc_hub::silence::{Allowances, Moment};
use vc_hub::store::{Kind, Store};
use vc_hub::{ca_file, server};
use vc_link::code::Code;
use vc_link::enrol::{EnrolError, Issued};
use vc_link::frame::Framed;
use vc_link::pki::Key;
use vc_link::policy;
use vc_proto::hub::{self, ForwardedAlert, HostMessage, HubMessage, MAX_MESSAGE, OLDEST_VERSION, PROTOCOL_VERSION};
use vc_proto::path::RawPath;
use vc_proto::{Category, Severity, Source};

struct Hub {
    dir: PathBuf,
    database: PathBuf,
    report: SocketAddr,
    input: Sender<Input>,
    offset: Arc<AtomicI64>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Captures the code and the port `enrol` shows.
struct Captured(Sender<(Code, SocketAddr)>);

impl Show for Captured {
    fn code(&mut self, code: &Code, listening: SocketAddr, _: Duration) {
        self.0.send((code.clone(), listening)).unwrap();
    }
    fn turned_away(&mut self, _: &EnrolError) {}
}

/// A host as the broker will be: its key, and what enrolment issued it.
struct Host {
    key: Key,
    issued: Issued,
}

impl Hub {
    fn start(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("vc-hub-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let database = dir.join("hub.sqlite");
        let ca = ca_file::load_or_create(&dir).unwrap();
        let (cert, key) = ca.issue_hub().unwrap();
        let tls = policy::hub_config(ca.cert(), cert, key.private_key_der()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let report = listener.local_addr().unwrap();

        let (input, inputs) = mpsc::channel();
        let offset = Arc::new(AtomicI64::new(0));
        let (db, clock) = (database.clone(), offset.clone());
        std::thread::spawn(move || {
            let store = Store::open(&db).unwrap();
            let allow = Allowances {
                server: Duration::from_secs(2 * 3600),
                ..Allowances::default()
            };
            let started = Instant::now();
            service::serve(&store, inputs, &allow, move || {
                let offset = clock.load(Ordering::SeqCst);
                Moment {
                    wall: enrol::now() + offset,
                    running: started.elapsed() + Duration::from_secs(offset.try_into().unwrap()),
                }
            })
            .unwrap();
        });
        // The daemon looks for silent hosts as it starts, which is when its wait before judging begins.
        input.send(Input::Tick).unwrap();
        let reports = input.clone();
        std::thread::spawn(move || server::serve(listener, tls, reports));
        Hub {
            dir,
            database,
            report,
            input,
            offset,
        }
    }

    /// Runs `enrol` and a host that answers it, and returns the host, or why it was not enrolled.
    fn enrol(&self, name: &str, kind: Kind) -> Result<Host, EnrolError> {
        let ca = ca_file::load_or_create(&self.dir).unwrap();
        let (database, report_port) = (self.database.clone(), self.report.port());
        let (shown, code) = mpsc::channel();
        let command = std::thread::spawn(move || {
            enrol::run(
                &ca,
                &database,
                "127.0.0.1:0".parse().unwrap(),
                report_port,
                kind,
                Duration::from_secs(30),
                &mut Captured(shown),
            )
            .map_err(|e| e.to_string())
        });
        let Ok((code, at)) = code.recv() else {
            panic!("enrol did not show a code: {:?}", command.join().unwrap());
        };
        let key = Key::generate().unwrap();
        let issued = vc_link::enrol::connect(at, &code, name, &key);
        let _ = command.join().unwrap();
        Ok(Host { key, issued: issued? })
    }

    fn store(&self) -> Store {
        Store::open(&self.database).unwrap()
    }
}

type Link = Framed<StreamOwned<ClientConnection, TcpStream>>;

/// Connects to the report port as `host`, without saying anything yet.
fn connect(hub: &Hub, host: &Host) -> Link {
    let tls = policy::host_config(
        &host.issued.ca,
        host.issued.certificate.clone(),
        host.key.private_key_der(),
    )
    .unwrap();
    let stream = TcpStream::connect(("127.0.0.1", host.issued.report_port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    assert_eq!(host.issued.report_port, hub.report.port());
    Framed::new(
        StreamOwned::new(ClientConnection::new(tls, policy::hub_name()).unwrap(), stream),
        MAX_MESSAGE,
    )
}

/// Waits until the store has recorded `name` as heard from at `at` or later, since the hub records a host's messages
/// on its store thread, after it has answered them.
fn heard(hub: &Hub, name: &str, at: i64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let hosts = hub.store().hosts().unwrap();
        let host = hosts.iter().find(|h| h.name == name).expect("enrolled");
        if host.last_seen >= Some(at) {
            return;
        }
        assert!(Instant::now() < deadline, "{name} was never heard from at {at}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn hello(link: &mut Link) {
    link.send(&hub::hello()).unwrap();
    assert_eq!(
        link.expect::<HubMessage>().unwrap(),
        HubMessage::Hello {
            version: PROTOCOL_VERSION
        }
    );
}

/// An alert whose `uid` is made from its id and path, as one the host made once has.
fn alert(id: i64, path: &[u8]) -> HostMessage {
    let mut uid = [0; 16];
    uid[..8].copy_from_slice(&id.to_be_bytes());
    uid[8..].iter_mut().zip(path).for_each(|(u, p)| *u = *p);
    HostMessage::Alert(ForwardedAlert {
        uid,
        id,
        severity: Severity::Warning,
        category: Category::FileIntegrity.into(),
        source: Source::Fanotify.into(),
        path: Some(RawPath::new(path.to_vec()).unwrap()),
        summary: format!("Wrote {:?}", String::from_utf8_lossy(path)),
        created_at: "2026-12-15T10:00:00.000Z".into(),
    })
}

/// Whether the hub has closed `link` without a word.
fn refused(link: &mut Link) -> bool {
    !matches!(link.recv::<HubMessage>(), Ok(Some(_)))
}

#[test]
fn an_enrolled_host_reports_and_each_alert_is_stored_once() {
    let hub = Hub::start("reports");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    let mut link = connect(&hub, &host);
    hello(&mut link);
    for (id, path) in [(1, &b"/etc/a"[..]), (2, b"/etc/b"), (1, b"/etc/a")] {
        link.send(&alert(id, path)).unwrap();
        assert_eq!(link.expect::<HubMessage>().unwrap(), HubMessage::Stored { id });
    }
    let stored = hub.store().alerts().unwrap();
    assert_eq!(stored.len(), 2, "the resent alert was stored once: {stored:?}");
    assert!(stored.iter().all(|a| a.0 == "laptop"));
}

#[test]
fn a_removed_host_is_refused_at_its_next_connection() {
    let hub = Hub::start("removed");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    assert!(hub.store().remove("laptop", enrol::now()).unwrap());
    let mut link = connect(&hub, &host);
    link.send(&hub::hello()).unwrap();
    assert!(refused(&mut link));
}

#[test]
fn an_alert_before_hello_is_refused() {
    let hub = Hub::start("hello");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    let mut early = connect(&hub, &host);
    early.send(&alert(1, b"/etc/a")).unwrap();
    assert!(refused(&mut early));
    assert!(hub.store().alerts().unwrap().is_empty());
}

#[test]
fn a_host_newer_than_the_hub_reports_in_the_hubs_version() {
    let hub = Hub::start("newer");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    let mut link = connect(&hub, &host);
    link.send(&HostMessage::Hello {
        oldest: PROTOCOL_VERSION,
        newest: PROTOCOL_VERSION + 7,
    })
    .unwrap();
    let version = PROTOCOL_VERSION;
    assert_eq!(link.expect::<HubMessage>().unwrap(), HubMessage::Hello { version });
    link.send(&alert(1, b"/etc/a")).unwrap();
    assert_eq!(link.expect::<HubMessage>().unwrap(), HubMessage::Stored { id: 1 });
}

#[test]
fn a_host_with_no_version_in_common_is_told_which_the_hub_speaks() {
    let hub = Hub::start("incompatible");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    let mut link = connect(&hub, &host);
    link.send(&HostMessage::Hello {
        oldest: PROTOCOL_VERSION + 1,
        newest: PROTOCOL_VERSION + 2,
    })
    .unwrap();
    assert_eq!(
        link.expect::<HubMessage>().unwrap(),
        HubMessage::Incompatible {
            oldest: OLDEST_VERSION,
            newest: PROTOCOL_VERSION
        }
    );
    assert!(refused(&mut link), "and the hub closes the connection");
    assert_eq!(hub.store().hosts().unwrap()[0].last_seen, None, "it has not reported");
}

#[test]
fn a_host_whose_alerts_are_numbered_from_one_again_loses_none() {
    let hub = Hub::start("again");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    let mut link = connect(&hub, &host);
    hello(&mut link);
    // The host's database was lost after the first; its enrolment, in a file of its own, was not.
    for path in [&b"/etc/old"[..], b"/etc/cron.d/evil"] {
        link.send(&alert(1, path)).unwrap();
        assert_eq!(link.expect::<HubMessage>().unwrap(), HubMessage::Stored { id: 1 });
    }
    let said: Vec<String> = hub.store().alerts().unwrap().into_iter().map(|a| a.3).collect();
    assert_eq!(said, ["Wrote \"/etc/old\"", "Wrote \"/etc/cron.d/evil\""]);
}

#[test]
fn strangers_holding_connections_do_not_keep_a_host_from_reporting() {
    let hub = Hub::start("strangers");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    // No certificate: each begins a TLS record and then sends a byte now and then, so no read ever times out.
    let strangers: Vec<TcpStream> = (0..200)
        .map(|_| {
            let mut s = TcpStream::connect(hub.report).unwrap();
            s.write_all(&[0x16, 3, 1, 2, 0]).unwrap();
            s
        })
        .collect();
    std::thread::spawn(move || {
        loop {
            for mut s in &strangers {
                let _ = s.write_all(&[1]);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    for n in 1..=20 {
        let mut link = connect(&hub, &host);
        hello(&mut link);
        link.send(&alert(n, b"/etc/a")).unwrap();
        assert_eq!(link.expect::<HubMessage>().unwrap(), HubMessage::Stored { id: n });
    }
}

#[test]
fn a_stranger_is_cut_off_however_it_paces_itself() {
    let hub = Hub::start("drip");
    let mut s = TcpStream::connect(hub.report).unwrap();
    s.write_all(&[0x16, 3, 1, 2, 0]).unwrap();
    let start = Instant::now();
    while s.write_all(&[1]).is_ok() {
        assert!(start.elapsed() < server::HELLO * 2, "still held");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn a_host_with_nothing_to_say_is_not_cut_off_as_a_stranger_is() {
    let hub = Hub::start("quiet");
    let host = hub.enrol("pi", Kind::Server).unwrap();
    let mut link = connect(&hub, &host);
    hello(&mut link);
    std::thread::sleep(server::HELLO + Duration::from_secs(1));
    link.send(&alert(1, b"/etc/a")).unwrap();
    assert_eq!(link.expect::<HubMessage>().unwrap(), HubMessage::Stored { id: 1 });
}

#[test]
fn a_name_already_enrolled_or_not_a_hostname_is_refused() {
    let hub = Hub::start("names");
    hub.enrol("laptop", Kind::Laptop).unwrap();
    let again = hub.enrol("laptop", Kind::Laptop).err().expect("refused");
    assert!(
        matches!(&again, EnrolError::Refused(why) if why.contains("already enrolled")),
        "{again}"
    );
    let bad = hub.enrol("Not A Name", Kind::Laptop).err().expect("refused");
    assert!(
        matches!(&bad, EnrolError::Refused(why) if why.contains("cannot name a host")),
        "{bad}"
    );
    assert_eq!(hub.store().hosts().unwrap().len(), 1);
}

#[test]
fn a_host_gone_quiet_is_reported_and_so_is_its_return() {
    let hub = Hub::start("silence");
    let host = hub.enrol("pi", Kind::Server).unwrap();

    // Three hours on, past a server's two: the hub says so, once.
    hub.offset.store(3 * 3600, Ordering::SeqCst);
    hub.input.send(Input::Tick).unwrap();
    hub.input.send(Input::Tick).unwrap();
    let mut link = connect(&hub, &host);
    hello(&mut link);
    link.send(&HostMessage::Heartbeat { health: None }).unwrap();

    // The store thread handles input in order; once it has stored this alert, it has handled everything before it.
    link.send(&alert(1, b"/etc/a")).unwrap();
    link.expect::<HubMessage>().unwrap();
    let said: Vec<(String, String)> = hub.store().alerts().unwrap().into_iter().map(|a| (a.2, a.3)).collect();
    assert_eq!(
        said,
        vec![
            ("silence".into(), "pi has not reported for 3 hours".into()),
            ("silence".into(), "pi is reporting again after 3 hours".into()),
            ("file_integrity".into(), "Wrote \"/etc/a\"".into()),
        ]
    );
}

#[test]
fn a_heartbeat_on_an_open_connection_counts_as_reporting() {
    let hub = Hub::start("heartbeat");
    let host = hub.enrol("pi", Kind::Server).unwrap();
    let mut link = connect(&hub, &host);
    let connected = enrol::now();
    hello(&mut link);
    heard(&hub, "pi", connected);

    // Three hours into one connection, with nothing to report but a heartbeat.
    hub.offset.store(3 * 3600, Ordering::SeqCst);
    let beat = enrol::now() + 3 * 3600;
    link.send(&HostMessage::Heartbeat { health: None }).unwrap();
    heard(&hub, "pi", beat);
    hub.input.send(Input::Tick).unwrap();
    link.send(&alert(1, b"/etc/a")).unwrap();
    link.expect::<HubMessage>().unwrap();
    let silences = hub
        .store()
        .alerts()
        .unwrap()
        .into_iter()
        .filter(|a| a.2 == "silence")
        .count();
    assert_eq!(silences, 0);
}
