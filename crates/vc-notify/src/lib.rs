//! `vigilant-canine-notify`: posts the broker's alerts as desktop notifications, from inside a user's session
//! (`docs/architecture.md`, "vigilant-canine-notify").
//!
//! Two threads. One listens on the system bus for `AlertRaised` and asks the broker what each alert says; the other
//! batches what it hears and posts to the session's notification server.
//!
//! **Signals are trusted only from the broker.** The system bus lets any connection send any signal, so a signal that
//! names the broker's interface proves nothing. Only signals from the current owner of the broker's name are heard:
//! the bus policy lets only the broker's user own it, and zbus's signal stream follows the owner and drops the rest.
//! The signal is then only a cue. What the alert says, and its severity, come from `GetAlert`, a method call to that
//! same name, which a forger cannot answer.
//!
//! **A user who may not read alerts is told only that there is one, and how severe** (decided 2026-12-14). polkit
//! refuses `GetAlert` for anyone but an administrator unless they give an administrator's password. The notifier never
//! asks polkit to prompt: a password dialog that appears unbidden teaches people to type an administrator's password
//! into whatever asks for it.

pub mod batch;
pub mod notification;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use futures_core::Stream;
use vc_api::{APP_ID, BrokerProxy, Bus, Severity, access_denied};
use vc_log::log;
use zbus::{Connection, Variant};

use crate::batch::{Batcher, Notice, Post};
use crate::notification::{APP_NAME, NotificationsProxy, render};

/// The name the notifier holds on the session bus, so that a second one in the same session refuses to start rather
/// than posting every alert twice.
pub const INSTANCE_NAME: &str = "io.github.tonywalker1.VigilantCanine1.Notifier";

/// Alerts closer together than this share a notification (`batch`).
pub const WINDOW: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct Options {
    /// Where the broker is.
    pub system: Bus,
    /// Where the notification server is.
    pub session: Bus,
    pub window: Duration,
}

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Runs until either bus goes away. `subscribed` is told once the notifier is listening for the broker's signals.
pub fn run(options: Options, subscribed: Sender<()>) -> Result<(), Error> {
    let session = zbus::block_on(
        options
            .session
            .builder()
            .name(INSTANCE_NAME)
            .allow_name_replacements(false)
            .replace_existing_names(false)
            .build(),
    )
    .map_err(|e| match e {
        zbus::Error::NameTaken => "another vigilant-canine-notify is running in this session".into(),
        e => Error::from(format!("session bus: {e}")),
    })?;
    let server = zbus::block_on(NotificationsProxy::new(&session))?;
    let markup = match zbus::block_on(server.get_capabilities()) {
        Ok(caps) => caps.iter().any(|c| c == "body-markup"),
        Err(e) => {
            // Without markup an escaped body would show its entities; unescaped text is right for a server that
            // does not parse markup, and harmless if it does but did not answer.
            log!(
                Warning,
                "the notification server did not say what it supports ({e}); posting plain text"
            );
            false
        }
    };

    let (notices, heard) = mpsc::channel();
    let system = options.system.clone();
    let listener = std::thread::Builder::new()
        .name("broker".into())
        .spawn(move || listen(&system, &notices, &subscribed))?;

    let mut batcher = Batcher::new(options.window);
    let mut current = 0u32;
    loop {
        let event = match batcher.deadline() {
            Some(at) => heard.recv_timeout(at.saturating_duration_since(Instant::now())),
            None => heard.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        let posts: Vec<Post> = match event {
            Ok(notice) => batcher.alert(Instant::now(), notice),
            Err(RecvTimeoutError::Timeout) => batcher.tick(Instant::now()).into_iter().collect(),
            Err(RecvTimeoutError::Disconnected) => break,
        };
        for post in posts {
            current = post_one(&server, &post, current, markup);
        }
    }
    match listener.join() {
        Ok(Ok(())) => Err("stopped listening to the broker".into()),
        Ok(Err(e)) => Err(format!("system bus: {e}").into()),
        Err(_) => Err("the listening thread panicked".into()),
    }
}

/// Posts one notification and returns the id later updates replace. A failure is logged and the notifier goes on:
/// the next alert is worth trying for even if this one could not be shown.
fn post_one(server: &NotificationsProxy<'_>, post: &Post, current: u32, markup: bool) -> u32 {
    let (shown, replaces) = match post {
        Post::New(s) => (s, 0),
        Post::Replace(s) => (s, current),
    };
    let text = render(shown, markup);
    // GNOME opens the app named here when a notification without actions is clicked (GNOME Shell 48,
    // notificationDaemon.js: `source.open()` activates the app found from `desktop-entry`).
    let hints = HashMap::from([
        ("urgency", Variant::from(text.urgency)),
        ("desktop-entry", Variant::from(APP_ID)),
    ]);
    match zbus::block_on(server.notify(APP_NAME, replaces, text.icon, &text.title, &text.body, &[], &hints, -1)) {
        Ok(id) => id,
        Err(e) => {
            log!(Warning, "could not post a notification: {e}");
            current
        }
    }
}

/// Listens for the broker's `AlertRaised` and sends what each alert says to `notices`, until the system bus goes away
/// or nobody is receiving.
fn listen(bus: &Bus, notices: &Sender<Notice>, subscribed: &Sender<()>) -> zbus::Result<()> {
    zbus::block_on(async {
        let conn: Connection = bus.builder().build().await?;
        let broker = BrokerProxy::new(&conn).await?;
        let mut raised = broker.receive_alert_raised().await?;
        let _ = subscribed.send(());
        loop {
            let Some(signal) = std::future::poll_fn(|cx| Pin::new(&mut raised).poll_next(cx)).await else {
                return Ok(());
            };
            let Ok(args) = signal.args() else {
                log!(
                    Warning,
                    "ignored an AlertRaised that did not carry an id and a severity"
                );
                continue;
            };
            let Some(notice) = ask(&broker, args.id, &args.severity).await else {
                continue;
            };
            if notices.send(notice).is_err() {
                return Ok(());
            }
        }
    })
}

/// What alert `id` says, as far as this user may know. `signalled` is the severity the signal carried, used only when
/// the broker will not say more.
async fn ask(broker: &BrokerProxy<'_>, id: i64, signalled: &str) -> Option<Notice> {
    match broker.get_alert(id).await {
        Ok(alert) => Some(Notice {
            severity: severity(&alert.severity),
            summary: Some(alert.summary),
        }),
        Err(e) if access_denied(&e) => Some(Notice {
            severity: severity(signalled),
            summary: None,
        }),
        Err(e) => {
            log!(Warning, "could not read alert {id}: {e}");
            None
        }
    }
}

/// A severity this notifier does not know comes from a broker newer than it; it is shown as a warning, not dropped.
fn severity(s: &str) -> Severity {
    Severity::parse(s).unwrap_or_else(|| {
        log!(Warning, "unknown severity {s:?}; showing it as a warning");
        Severity::Warning
    })
}
