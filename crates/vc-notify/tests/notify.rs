//! The notifier between two private buses: on the "system" one the real broker and a stand-in polkit, on the
//! "session" one a stand-in notification server that records what it is asked to show. Needs `dbus-daemon` and no
//! root, so these run in the ordinary `cargo test`.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use futures_core::Stream;
use vc_api::{Bus, NAME, PATH, READ};
use vc_broker::dbus;
use vc_broker::health::SETTLE;
use vc_broker::service::{self, Input};
use vc_broker::store::Store;
use vc_notify::Options;
use vc_proto::{EntryChange, EventPath, FileChange, Object, RawPath, SensorMessage};
use vc_testbus::{Polkit, PrivateBus};
use zbus::connection::Builder;
use zbus::message::Type;
use zbus::{MatchRule, MessageStream, OwnedVariant, interface};

/// One notification the server was asked to show.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Posted {
    replaces: u32,
    id: u32,
    title: String,
    body: String,
    urgency: u8,
    actions: usize,
    /// The `desktop-entry` hint, which names the app a click opens.
    entry: String,
}

#[derive(Default)]
struct FakeServer {
    posted: Arc<Mutex<Vec<Posted>>>,
}

#[interface(name = "org.freedesktop.Notifications")]
impl FakeServer {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: String,
        replaces_id: u32,
        _app_icon: String,
        summary: String,
        body: String,
        actions: Vec<String>,
        hints: HashMap<String, OwnedVariant>,
        _expire_timeout: i32,
    ) -> u32 {
        assert_eq!(app_name, "Vigilant Canine");
        let mut posted = self.posted.lock().unwrap();
        let id = if replaces_id == 0 {
            posted.len() as u32 + 1
        } else {
            replaces_id
        };
        posted.push(Posted {
            replaces: replaces_id,
            id,
            title: summary,
            body,
            urgency: hints["urgency"].downcast_ref::<u8>().unwrap(),
            actions: actions.len(),
            entry: hints["desktop-entry"].downcast_ref::<&str>().unwrap().to_owned(),
        });
        id
    }

    fn get_capabilities(&self) -> Vec<String> {
        vec!["body".into(), "body-markup".into()]
    }
}

/// Two private buses, the broker and a stand-in polkit on one, a stand-in notification server on the other.
struct Harness {
    system: PrivateBus,
    session: PrivateBus,
    polkit: Polkit,
    posted: Arc<Mutex<Vec<Posted>>>,
    broker: Option<mpsc::Sender<Input>>,
}

impl Harness {
    /// `granted` is the polkit actions the notifier's user holds. The broker is started only if `broker` is true.
    fn new(test: &str, granted: &[&str], broker: bool) -> Self {
        let system = PrivateBus::start(&format!("notify-{test}-system"));
        let session = PrivateBus::start(&format!("notify-{test}-session"));
        let polkit = Polkit::serve(&system, granted);
        let posted = Arc::new(Mutex::new(Vec::new()));
        let server = FakeServer { posted: posted.clone() };
        let (ready, up) = mpsc::channel();
        let address = session.address.clone();
        std::thread::spawn(move || {
            zbus::block_on(async move {
                let conn = Builder::address(address.as_str())
                    .name("org.freedesktop.Notifications")
                    .serve_at("/org/freedesktop/Notifications", server)
                    .build()
                    .await
                    .unwrap();
                ready.send(()).unwrap();
                std::future::pending::<()>().await;
                drop(conn);
            })
        });
        up.recv().unwrap();
        let mut h = Harness {
            system,
            session,
            polkit,
            posted,
            broker: None,
        };
        if broker {
            h.start_broker();
        }
        h
    }

    fn start_broker(&mut self) {
        let (input, inputs) = mpsc::channel();
        let (ready, connected) = mpsc::channel();
        let (dbus_input, bus) = (input.clone(), Bus::Address(self.system.address.clone()));
        std::thread::spawn(move || dbus::run(bus, dbus_input, ready));
        let conn = connected.recv().unwrap().unwrap();
        std::thread::spawn(move || {
            let store = Store::in_memory().unwrap();
            service::serve(&store, inputs, SETTLE, |event| dbus::announce(&conn, event).unwrap()).unwrap();
        });
        self.broker = Some(input);
    }

    fn options(&self, window: Duration) -> Options {
        Options {
            system: Bus::Address(self.system.address.clone()),
            session: Bus::Address(self.session.address.clone()),
            window,
        }
    }

    /// Starts a notifier and returns once it is listening.
    fn start_notifier(&self, window: Duration) {
        let (subscribed, listening) = mpsc::channel();
        let options = self.options(window);
        std::thread::spawn(move || vc_notify::run(options, subscribed));
        listening
            .recv_timeout(Duration::from_secs(10))
            .expect("the notifier subscribes");
    }

    fn change(&self, path: &[u8]) {
        let msg = SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Written,
            object: Object::File,
            path: EventPath::Resolved(RawPath::new(path.to_vec()).unwrap()),
        });
        self.broker.as_ref().unwrap().send(Input::Sensor(msg)).unwrap();
    }

    /// Waits for at least `n` notifications, then returns all of them.
    fn wait_for(&self, n: usize) -> Vec<Posted> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let posted = self.posted.lock().unwrap().clone();
            if posted.len() >= n {
                return posted;
            }
            assert!(
                Instant::now() < deadline,
                "only {} of {n} notifications: {posted:?}",
                posted.len()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Everything posted once nothing more has arrived for `quiet`.
    fn settled(&self, quiet: Duration) -> Vec<Posted> {
        std::thread::sleep(quiet);
        self.posted.lock().unwrap().clone()
    }
}

const SHORT: Duration = Duration::from_millis(200);

#[test]
fn an_administrator_is_shown_what_the_alert_says_with_markup_escaped() {
    let h = Harness::new("admin", &[READ], true);
    h.start_notifier(SHORT);
    h.change(b"/home/u/<b>x</b>");
    let posted = h.wait_for(1);
    assert_eq!(
        posted[0],
        Posted {
            replaces: 0,
            id: 1,
            title: "Security warning".into(),
            body: "Wrote &quot;/home/u/&lt;b&gt;x&lt;/b&gt;&quot;".into(),
            urgency: 1,
            actions: 0,
            entry: "io.github.tonywalker1.VigilantCanine".into(),
        }
    );
    let asked = h.polkit.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (asked[0].1.as_str(), asked[0].2),
        (READ, 0),
        "a read, never allowed to prompt"
    );
}

#[test]
fn a_user_who_may_not_read_alerts_is_told_only_that_there_is_one() {
    let h = Harness::new("withheld", &[], true);
    h.start_notifier(SHORT);
    h.change(b"/home/u/.bashrc");
    let posted = h.wait_for(1);
    assert_eq!(posted[0].title, "Security warning");
    assert_eq!(posted[0].body, "An administrator can see what it was.");
    assert!(!posted[0].body.contains("bashrc"));
    let flags: Vec<u32> = h.polkit.asked().iter().map(|a| a.2).collect();
    assert_eq!(flags, vec![0], "refused without a password dialog");
}

#[test]
fn a_signal_from_anyone_but_the_broker_is_ignored() {
    let h = Harness::new("forged", &[READ], true);
    h.start_notifier(SHORT);
    h.change(b"/etc/passwd");
    h.wait_for(1);

    // The system bus lets any connection send a signal naming the broker's interface. This one names a real alert,
    // so a notifier that heeded it would fetch the alert and post it a second time.
    zbus::block_on(async {
        // A witness that hears every AlertRaised, whoever sends it, proves the forgery was delivered: without it,
        // this test would pass just as well if the bus had dropped the signal.
        let witness = h.system.connect().await;
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .interface(NAME)
            .member("AlertRaised")
            .build()
            .unwrap();
        let mut heard = MessageStream::for_match_rule(rule, &witness, None).await.unwrap();

        let forger = h.system.connect().await;
        forger
            .emit_signal(None::<()>, PATH, NAME, "AlertRaised", &(1i64, "critical"))
            .await
            .unwrap();
        let delivered = std::future::poll_fn(|cx| Pin::new(&mut heard).poll_next(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            delivered.header().sender(),
            forger.unique_name().map(|n| &**n),
            "the forgery went out on the bus"
        );
    });
    let posted = h.settled(SHORT * 5);
    assert_eq!(posted.len(), 1, "{posted:?}");
    assert_eq!(
        h.polkit.asked().len(),
        1,
        "the forged signal did not even reach GetAlert"
    );
}

#[test]
fn a_burst_is_one_notification_updated_in_place() {
    let h = Harness::new("burst", &[READ], true);
    let window = Duration::from_millis(500);
    h.start_notifier(window);
    for name in ["a", "b", "c", "d"] {
        h.change(format!("/etc/{name}").as_bytes());
    }
    let posted = h.settled(window * 3);
    assert_eq!(posted.len(), 2, "one new notification and one update: {posted:?}");
    assert_eq!(posted[0].replaces, 0);
    assert_eq!(posted[1].replaces, posted[0].id, "the update replaces the first");
    assert_eq!(posted[1].title, "Security warning (4 alerts)");
    assert_eq!(posted[1].body, "Wrote &quot;/etc/d&quot;");
}

#[test]
fn a_notifier_started_before_the_broker_hears_it_once_it_starts() {
    let mut h = Harness::new("late-broker", &[READ], false);
    h.start_notifier(SHORT);
    h.start_broker();
    h.change(b"/etc/shadow");
    assert_eq!(h.wait_for(1)[0].body, "Wrote &quot;/etc/shadow&quot;");
}

#[test]
fn a_second_notifier_in_the_same_session_refuses_to_start() {
    let h = Harness::new("second", &[READ], true);
    h.start_notifier(SHORT);
    // On a different thread with a deadline: a second notifier that took over the name would run for ever, and this
    // test must fail then, not hang.
    let (done, result) = mpsc::channel();
    let options = h.options(SHORT);
    std::thread::spawn(move || {
        let (subscribed, _) = mpsc::channel();
        let _ = done.send(vc_notify::run(options, subscribed).map_err(|e| e.to_string()));
    });
    let err = result
        .recv_timeout(Duration::from_secs(5))
        .expect("the second notifier stops at once instead of running")
        .unwrap_err();
    assert!(err.contains("another vigilant-canine-notify"), "{err}");

    // The first is still the one posting, once.
    h.change(b"/etc/hosts");
    assert_eq!(h.settled(SHORT * 3).len(), 1);
}
