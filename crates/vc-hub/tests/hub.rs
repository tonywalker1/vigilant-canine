//! The hub's pieces together on the loopback interface: enrolment as `vigilant-canine-hub enrol` runs it, the report
//! listener and the store thread as the daemon runs them, and a host on the other end built from `vc_link`. The store
//! thread's clock is the real one plus an offset the test can move, so silence needs no waiting.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use rustls::{ClientConnection, StreamOwned};
use vc_hub::enrol::{self, Show};
use vc_hub::service::{self, Input};
use vc_hub::silence::Allowances;
use vc_hub::store::{Kind, Store};
use vc_hub::{ca_file, server};
use vc_link::code::Code;
use vc_link::enrol::{EnrolError, Issued};
use vc_link::frame::Framed;
use vc_link::pki::Key;
use vc_link::policy;
use vc_proto::hub::{ForwardedAlert, HostMessage, HubMessage, MAX_MESSAGE, PROTOCOL_VERSION};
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
            service::serve(&store, inputs, &allow, move || {
                enrol::now() + clock.load(Ordering::SeqCst)
            })
            .unwrap();
        });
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
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let hosts = hub.store().hosts().unwrap();
        let host = hosts.iter().find(|h| h.name == name).expect("enrolled");
        if host.last_seen >= Some(at) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{name} was never heard from at {at}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn hello(link: &mut Link) {
    link.send(&HostMessage::Hello {
        version: PROTOCOL_VERSION,
    })
    .unwrap();
    assert_eq!(
        link.expect::<HubMessage>().unwrap(),
        HubMessage::Hello {
            version: PROTOCOL_VERSION
        }
    );
}

fn alert(id: i64, path: &[u8]) -> HostMessage {
    HostMessage::Alert(ForwardedAlert {
        id,
        severity: Severity::Warning,
        category: Category::FileIntegrity,
        source: Source::Fanotify,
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
    link.send(&HostMessage::Hello {
        version: PROTOCOL_VERSION,
    })
    .unwrap();
    assert!(refused(&mut link));
}

#[test]
fn a_host_is_heard_only_after_it_says_hello_in_its_version() {
    let hub = Hub::start("hello");
    let host = hub.enrol("laptop", Kind::Laptop).unwrap();
    let mut early = connect(&hub, &host);
    early.send(&alert(1, b"/etc/a")).unwrap();
    assert!(refused(&mut early), "an alert before hello");
    let mut future = connect(&hub, &host);
    future.send(&HostMessage::Hello { version: 99 }).unwrap();
    assert!(refused(&mut future), "an unknown protocol version");
    assert!(hub.store().alerts().unwrap().is_empty());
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
    link.send(&HostMessage::Heartbeat).unwrap();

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
    link.send(&HostMessage::Heartbeat).unwrap();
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
