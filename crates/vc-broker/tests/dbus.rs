//! The broker's D-Bus API on a private bus, with a stand-in for polkit that answers from a list and records what it
//! was asked. Needs `dbus-daemon` and no root, so these run in the ordinary `cargo test`.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use futures_core::Stream;
use vc_broker::dbus::{self, ACKNOWLEDGE, Bus, READ, WireAlert};
use vc_broker::service::{self, Input};
use vc_broker::store::Store;
use vc_proto::{EntryChange, EventPath, FileChange, Object, RawPath, SensorMessage};
use zbus::connection::Builder;
use zbus::proxy::MethodFlags;
use zbus::{Connection, OwnedVariant, fdo, interface, proxy};

/// One question polkit was asked: the subject's bus name, the action and the flags.
type Asked = (String, String, u32);

struct FakeAuthority {
    granted: HashSet<String>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl FakeAuthority {
    fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedVariant>),
        action_id: String,
        _details: HashMap<String, String>,
        flags: u32,
        _cancellation_id: String,
    ) -> fdo::Result<(bool, bool, HashMap<String, String>)> {
        assert_eq!(subject.0, "system-bus-name");
        let name = subject.1["name"].downcast_ref::<&str>().unwrap().to_owned();
        self.asked.lock().unwrap().push((name, action_id.clone(), flags));
        Ok((self.granted.contains(&action_id), false, HashMap::new()))
    }
}

#[proxy(
    interface = "io.github.tonywalker1.VigilantCanine1",
    default_service = "io.github.tonywalker1.VigilantCanine1",
    default_path = "/io/github/tonywalker1/VigilantCanine1"
)]
trait Broker {
    fn list_alerts(&self, limit: u32) -> zbus::Result<Vec<WireAlert>>;
    fn get_alert(&self, id: i64) -> zbus::Result<WireAlert>;
    fn acknowledge(&self, id: i64) -> zbus::Result<()>;
    #[zbus(signal)]
    fn alert_raised(&self, id: i64, severity: String) -> zbus::Result<()>;
}

/// A private bus, the broker serving on it, and optionally a fake polkit.
struct Harness {
    daemon: Child,
    dir: PathBuf,
    address: String,
    input: mpsc::Sender<Input>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Harness {
    /// `polkit` is the actions the fake grants, or `None` for no polkit on the bus at all.
    fn new(test: &str, polkit: Option<&[&str]>) -> Self {
        let dir = std::env::temp_dir().join(format!("vc-broker-dbus-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("bus.conf");
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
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
            .expect("dbus-daemon is installed");
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let address = address.trim().to_owned();

        let asked = Arc::new(Mutex::new(Vec::new()));
        if let Some(granted) = polkit {
            let authority = FakeAuthority {
                granted: granted.iter().map(|s| s.to_string()).collect(),
                asked: asked.clone(),
            };
            let (ready, up) = mpsc::channel();
            let a = address.clone();
            std::thread::spawn(move || {
                zbus::block_on(async move {
                    let conn = Builder::address(a.as_str())
                        .name("org.freedesktop.PolicyKit1")
                        .serve_at("/org/freedesktop/PolicyKit1/Authority", authority)
                        .build()
                        .await
                        .unwrap();
                    ready.send(()).unwrap();
                    std::future::pending::<()>().await;
                    drop(conn);
                })
            });
            up.recv().unwrap();
        }

        let (input, inputs) = mpsc::channel();
        let (ready, connected) = mpsc::channel();
        let (dbus_input, bus) = (input.clone(), Bus::Address(address.clone()));
        std::thread::spawn(move || dbus::run(bus, dbus_input, ready));
        let conn = connected.recv().unwrap().unwrap();
        std::thread::spawn(move || {
            let store = Store::in_memory().unwrap();
            service::serve(&store, inputs, |id, severity| dbus::raise(&conn, id, severity).unwrap()).unwrap();
        });
        Harness {
            daemon,
            dir,
            address,
            input,
            asked,
        }
    }

    fn change(&self, path: &[u8]) {
        let msg = SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Written,
            object: Object::File,
            path: EventPath::Resolved(RawPath::new(path.to_vec()).unwrap()),
        });
        self.input.send(Input::Sensor(msg)).unwrap();
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }
}

async fn client(address: &str) -> (Connection, BrokerProxy<'static>) {
    let conn = Builder::address(address).build().await.unwrap();
    let proxy = BrokerProxy::new(&conn).await.unwrap();
    (conn, proxy)
}

async fn next<S: Stream + Unpin>(stream: &mut S) -> S::Item {
    std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx))
        .await
        .expect("the stream ended")
}

/// Whether a call was refused with AccessDenied. A proxy reports the standard errors as `FDO`, any other as
/// `MethodError`.
fn denied(e: &zbus::Error) -> bool {
    match e {
        zbus::Error::FDO(e) => matches!(**e, fdo::Error::AccessDenied(_)),
        zbus::Error::MethodError(name, _, _) => name.as_str() == "org.freedesktop.DBus.Error.AccessDenied",
        _ => false,
    }
}

#[test]
fn an_authorized_caller_is_told_of_an_alert_and_reads_it_with_its_raw_path() {
    let h = Harness::new("read", Some(&[READ]));
    let raw: &[u8] = b"/home/u/.config/autostart/\xff.desktop";
    zbus::block_on(async {
        let (conn, broker) = client(&h.address).await;
        let mut raised = broker.receive_alert_raised().await.unwrap();
        h.change(raw);

        let signal = next(&mut raised).await;
        // zbus holds a body's signature as one structure and writes it without the outer parentheses; this is the
        // form on the wire, where a body of one struct would read `(xs)`.
        let wire_signature = signal.message().body().signature().to_string_no_parens();
        assert_eq!(
            wire_signature, "xs",
            "two arguments, the id and the severity, and nothing more"
        );
        let args = signal.args().unwrap();
        assert_eq!((args.id, args.severity.as_str()), (1, "warning"));

        let listed = broker.list_alerts(10).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].4, raw, "the path arrives byte for byte");
        assert_eq!(broker.get_alert(1).await.unwrap(), listed[0]);

        let me = conn.unique_name().unwrap().to_string();
        assert_eq!(h.asked(), vec![(me.clone(), READ.into(), 0), (me, READ.into(), 0)]);
    });
}

#[test]
fn an_unauthorized_caller_is_refused_and_nothing_changes() {
    let h = Harness::new("refused", Some(&[READ]));
    zbus::block_on(async {
        let (_conn, broker) = client(&h.address).await;
        let mut raised = broker.receive_alert_raised().await.unwrap();
        h.change(b"/etc/passwd");
        next(&mut raised).await;

        let err = broker.acknowledge(1).await.unwrap_err();
        assert!(denied(&err), "{err}");
        assert!(!broker.get_alert(1).await.unwrap().6, "still unacknowledged");
    });
}

#[test]
fn an_authorized_acknowledgement_is_kept_and_an_unknown_alert_is_an_error() {
    let h = Harness::new("ack", Some(&[READ, ACKNOWLEDGE]));
    zbus::block_on(async {
        let (_conn, broker) = client(&h.address).await;
        let mut raised = broker.receive_alert_raised().await.unwrap();
        h.change(b"/etc/passwd");
        next(&mut raised).await;

        broker.acknowledge(1).await.unwrap();
        assert!(broker.get_alert(1).await.unwrap().6);
        let err = broker.acknowledge(99).await.unwrap_err();
        assert!(err.to_string().contains("no alert 99"), "{err}");
    });
}

#[test]
fn polkit_may_prompt_only_when_the_caller_asked_for_it() {
    let h = Harness::new("interactive", Some(&[READ]));
    zbus::block_on(async {
        let (_conn, broker) = client(&h.address).await;
        broker.list_alerts(1).await.unwrap();
        let _: Option<Vec<WireAlert>> = broker
            .inner()
            .call_with_flags("ListAlerts", MethodFlags::ALLOW_INTERACTIVE_AUTH, &(1u32,))
            .await
            .unwrap();
        let flags: Vec<u32> = h.asked().iter().map(|a| a.2).collect();
        assert_eq!(flags, vec![0, 1]);
    });
}

#[test]
fn with_no_polkit_every_call_is_refused() {
    let h = Harness::new("no-polkit", None);
    zbus::block_on(async {
        let (_conn, broker) = client(&h.address).await;
        let err = broker.list_alerts(10).await.unwrap_err();
        assert!(denied(&err), "fails closed: {err}");
    });
}

#[test]
fn a_reply_never_exceeds_the_list_limit() {
    let h = Harness::new("limit", Some(&[READ]));
    for i in 0..(dbus::LIST_LIMIT + 5) {
        h.change(format!("/etc/{i}").as_bytes());
    }
    zbus::block_on(async {
        let (_conn, broker) = client(&h.address).await;
        // The store thread handles input in order, so once the last alert is readable every one is.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let got = broker.list_alerts(u32::MAX).await.unwrap();
            if got.first().map(|a| a.0) == Some(i64::from(dbus::LIST_LIMIT) + 5) {
                assert_eq!(got.len(), dbus::LIST_LIMIT as usize);
                break;
            }
            assert!(std::time::Instant::now() < deadline, "the alerts never all arrived");
        }
    });
}
