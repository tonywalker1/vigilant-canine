//! The broker's D-Bus API on a private bus, with a stand-in for polkit that answers from a list and records what it
//! was asked. Needs `dbus-daemon` and no root, so these run in the ordinary `cargo test`.

use std::pin::Pin;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use futures_core::Stream;
use vc_api::{
    ACKNOWLEDGE, BrokerProxy, Bus, LIST_LIMIT, READ, WireAlert, WireGap, WireHealth, access_denied as denied,
};
use vc_broker::dbus;
use vc_broker::health::SETTLE;
use vc_broker::service::{self, Input};
use vc_broker::store::Store;
use vc_proto::{Coverage, EntryChange, EventPath, FileChange, Gap, Object, RawPath, SensorMessage};
use vc_testbus::{Asked, Polkit, PrivateBus};
use zbus::proxy::MethodFlags;

/// A private bus, the broker serving on it, and optionally a stand-in polkit.
struct Harness {
    input: mpsc::Sender<Input>,
    polkit: Option<Polkit>,
    // Dropped last, after everything that talks on it.
    bus: PrivateBus,
}

impl Harness {
    /// `polkit` is the actions the stand-in grants, or `None` for no polkit on the bus at all.
    fn new(test: &str, polkit: Option<&[&str]>) -> Self {
        let bus = PrivateBus::start(&format!("broker-{test}"));
        let polkit = polkit.map(|granted| Polkit::serve(&bus, granted));
        let input = start_broker(&bus.address).expect("the broker takes its name");
        Harness { input, polkit, bus }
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
        self.polkit.as_ref().map(Polkit::asked).unwrap_or_default()
    }

    async fn client(&self) -> (zbus::Connection, BrokerProxy<'static>) {
        let conn = self.bus.connect().await;
        let proxy = BrokerProxy::new(&conn).await.unwrap();
        (conn, proxy)
    }
}

/// Starts a broker's D-Bus and store threads on the bus at `address`, and returns its input once it holds its name.
fn start_broker(address: &str) -> zbus::Result<mpsc::Sender<Input>> {
    let (input, inputs) = mpsc::channel();
    let (ready, connected) = mpsc::channel();
    let (dbus_input, bus) = (input.clone(), Bus::Address(address.to_owned()));
    std::thread::spawn(move || dbus::run(bus, dbus_input, ready));
    let conn = connected.recv().unwrap()?;
    std::thread::spawn(move || {
        let store = Store::in_memory().unwrap();
        service::serve(&store, inputs, SETTLE, |event| dbus::announce(&conn, event).unwrap()).unwrap();
    });
    Ok(input)
}

/// The next signal, within ten seconds: a signal that never comes is a failure, not a test that never ends.
async fn next<S: Stream + Unpin>(stream: &mut S) -> S::Item {
    const WITHIN: Duration = Duration::from_secs(10);
    let began = Instant::now();
    let mut waking = false;
    std::future::poll_fn(|cx| {
        assert!(began.elapsed() < WITHIN, "no signal came");
        if !waking {
            waking = true;
            let waker = cx.waker().clone();
            std::thread::spawn(move || {
                std::thread::sleep(WITHIN);
                waker.wake();
            });
        }
        Pin::new(&mut *stream).poll_next(cx)
    })
    .await
    .expect("the stream ended")
}

#[test]
fn an_authorized_caller_is_told_of_an_alert_and_reads_it_with_its_raw_path() {
    let h = Harness::new("read", Some(&[READ]));
    let raw: &[u8] = b"/home/u/.config/autostart/\xff.desktop";
    zbus::block_on(async {
        let (conn, broker) = h.client().await;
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
        assert_eq!(listed[0].path, raw, "the path arrives byte for byte");
        assert_eq!(broker.get_alert(1).await.unwrap(), listed[0]);

        let me = conn.unique_name().unwrap().to_string();
        assert_eq!(h.asked(), vec![(me.clone(), READ.into(), 0), (me, READ.into(), 0)]);
    });
}

#[test]
fn a_client_is_told_when_the_watching_changes_and_may_ask_what_is_not_watched() {
    let h = Harness::new("health", Some(&[READ]));
    zbus::block_on(async {
        let (_conn, broker) = h.client().await;
        let mut changed = broker.receive_health_changed().await.unwrap();
        let none = WireHealth {
            state: "not_watching".into(),
            unwatched: 0,
            gaps: vec![],
        };
        assert_eq!(broker.get_health().await.unwrap(), none, "no sensor has connected");

        let gap = Gap {
            path: RawPath::new(b"/home/\xff".to_vec()).unwrap(),
            reason: "why".into(),
        };
        let coverage = Coverage::new(2, vec![gap]);
        for _ in 0..2 {
            let msg = SensorMessage::Coverage(coverage.clone());
            h.input.send(Input::Sensor(msg)).unwrap();
        }
        let signal = next(&mut changed).await;
        assert_eq!(
            signal.message().body().signature().to_string_no_parens(),
            "",
            "the signal says nothing but that"
        );
        let partly = WireHealth {
            state: "partly".into(),
            unwatched: 1,
            gaps: vec![WireGap {
                path: b"/home/\xff".to_vec(),
                reason: "why".into(),
            }],
        };
        assert_eq!(broker.get_health().await.unwrap(), partly);

        h.input.send(Input::SensorLost).unwrap();
        next(&mut changed).await;
        assert_eq!(broker.get_health().await.unwrap(), none);
    });
}

#[test]
fn what_is_not_watched_is_told_only_to_those_who_may_read_alerts() {
    let h = Harness::new("health-refused", Some(&[]));
    zbus::block_on(async {
        let (_conn, broker) = h.client().await;
        let err = broker.get_health().await.unwrap_err();
        assert!(denied(&err), "{err}");
    });
}

#[test]
fn an_unauthorized_caller_is_refused_and_nothing_changes() {
    let h = Harness::new("refused", Some(&[READ]));
    zbus::block_on(async {
        let (_conn, broker) = h.client().await;
        let mut raised = broker.receive_alert_raised().await.unwrap();
        h.change(b"/etc/passwd");
        next(&mut raised).await;

        let err = broker.acknowledge(1).await.unwrap_err();
        assert!(denied(&err), "{err}");
        assert!(!broker.get_alert(1).await.unwrap().acknowledged, "still unacknowledged");
    });
}

#[test]
fn an_authorized_acknowledgement_is_kept_and_an_unknown_alert_is_an_error() {
    let h = Harness::new("ack", Some(&[READ, ACKNOWLEDGE]));
    zbus::block_on(async {
        let (_conn, broker) = h.client().await;
        let mut raised = broker.receive_alert_raised().await.unwrap();
        h.change(b"/etc/passwd");
        next(&mut raised).await;

        broker.acknowledge(1).await.unwrap();
        assert!(broker.get_alert(1).await.unwrap().acknowledged);
        let err = broker.acknowledge(99).await.unwrap_err();
        assert!(err.to_string().contains("no alert 99"), "{err}");
    });
}

#[test]
fn polkit_may_prompt_only_when_the_caller_asked_for_it() {
    let h = Harness::new("interactive", Some(&[READ]));
    zbus::block_on(async {
        let (_conn, broker) = h.client().await;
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
        let (_conn, broker) = h.client().await;
        let err = broker.list_alerts(10).await.unwrap_err();
        assert!(denied(&err), "fails closed: {err}");
    });
}

#[test]
fn a_reply_never_exceeds_the_list_limit() {
    let h = Harness::new("limit", Some(&[READ]));
    for i in 0..(LIST_LIMIT + 5) {
        h.change(format!("/etc/{i}").as_bytes());
    }
    zbus::block_on(async {
        let (_conn, broker) = h.client().await;
        // The store thread handles input in order, so once the last alert is readable every one is.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let got = broker.list_alerts(u32::MAX).await.unwrap();
            if got.first().map(|a| a.id) == Some(i64::from(LIST_LIMIT) + 5) {
                assert_eq!(got.len(), LIST_LIMIT as usize);
                break;
            }
            assert!(std::time::Instant::now() < deadline, "the alerts never all arrived");
        }
    });
}

#[test]
fn a_second_broker_cannot_take_the_name_from_a_running_one() {
    let h = Harness::new("second", Some(&[READ]));
    assert!(
        matches!(start_broker(&h.bus.address), Err(zbus::Error::NameTaken)),
        "the second broker fails to start"
    );
    h.change(b"/etc/passwd");
    zbus::block_on(async {
        let (_conn, broker) = h.client().await;
        // The first broker still answers, and its alert is still there.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while broker.list_alerts(10).await.unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the first broker stopped answering"
            );
        }
    });
}
