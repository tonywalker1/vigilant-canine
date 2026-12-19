//! The broker's local API: `io.github.tonywalker1.VigilantCanine1` on the system bus (`docs/architecture.md`, "The
//! local API").
//!
//! Every method asks polkit first, with the caller's unique bus name as the subject, and refuses if polkit says no or
//! cannot be asked. The default policy (`data/`) lets the distribution's administrators read and acknowledge without
//! a prompt and asks anyone else for an administrator's password (decided 2026-12-14). A caller that wants that
//! prompt shown sets the message's interactive-authorisation flag; without it, polkit answers at once.
//!
//! The `AlertRaised` signal carries only the alert's id and severity (decided 2026-12-14). Signals reach whoever the
//! bus policy lets listen, before polkit is asked anything, so what an alert says is fetched with `GetAlert`, which
//! polkit guards.
//!
//! zbus 6 is async; the broker drives it from one thread of its own that stays inside `zbus::block_on`. A method does
//! not block that thread waiting for the store: the round trip to the store thread runs on zruntime's blocking pool.

use std::collections::HashMap;
use std::sync::mpsc::{self, Sender};

use zbus::message::{Flags, Header};
use zbus::object_server::SignalEmitter;
use zbus::{Connection, Variant, fdo, interface, proxy};

use crate::health::Watch;
use crate::service::{Event, Input, Query, QueryFailed, Reply};
use crate::store::StoredAlert;

pub use vc_api::{ACKNOWLEDGE, Bus, LIST_LIMIT, NAME, PATH, READ, WireAlert, WireGap, WireHealth};

fn wire(a: StoredAlert) -> WireAlert {
    WireAlert {
        id: a.id,
        severity: a.alert.severity.as_str().to_owned(),
        category: a.alert.category.as_str().to_owned(),
        source: a.alert.source.as_str().to_owned(),
        path: a.alert.path.unwrap_or_default(),
        summary: a.alert.summary,
        acknowledged: a.acknowledged,
        created_at: a.created_at,
    }
}

fn wire_health(watch: Watch) -> WireHealth {
    let state = watch.health().as_str().to_owned();
    let (unwatched, gaps) = match watch {
        Watch::NoSensor => (0, Vec::new()),
        Watch::Sensor(c) => (c.unwatched, c.gaps),
    };
    WireHealth {
        state,
        unwatched,
        gaps: gaps
            .into_iter()
            .map(|g| WireGap {
                path: g.path.into(),
                reason: g.reason,
            })
            .collect(),
    }
}

#[proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait Authority {
    /// polkit's CheckAuthorization; the reply is (is_authorized, is_challenge, details).
    fn check_authorization(
        &self,
        subject: &(&str, HashMap<&str, Variant<'_>>),
        action_id: &str,
        details: &HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)>;
}

/// polkit's `AllowUserInteraction` flag.
const ALLOW_USER_INTERACTION: u32 = 1;

/// Asks polkit whether the sender of `header` may perform `action`. Fails closed: no sender, or no answer from
/// polkit, is a refusal.
async fn authorize(conn: &Connection, header: &Header<'_>, action: &str) -> fdo::Result<()> {
    let denied = |why: String| Err(fdo::Error::AccessDenied(why));
    let Some(sender) = header.sender() else {
        return denied("the call has no sender".into());
    };
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Variant::from(sender.as_str()))]),
    );
    let flags = if header.primary().flags().contains(Flags::ALLOW_INTERACTIVE_AUTH) {
        ALLOW_USER_INTERACTION
    } else {
        0
    };
    let authority = match AuthorityProxy::new(conn).await {
        Ok(a) => a,
        Err(e) => return denied(format!("cannot reach polkit: {e}")),
    };
    match authority
        .check_authorization(&subject, action, &HashMap::new(), flags, "")
        .await
    {
        Ok((true, _, _)) => Ok(()),
        Ok((false, _, _)) => denied(format!("not authorized for {action}")),
        Err(e) => denied(format!("cannot reach polkit: {e}")),
    }
}

/// The served object.
#[derive(Debug)]
pub struct Alerts {
    input: Sender<Input>,
}

impl Alerts {
    pub fn new(input: Sender<Input>) -> Self {
        Alerts { input }
    }

    /// Puts a query to the store thread and waits for the answer off the D-Bus thread.
    async fn ask<T: Send + 'static>(&self, query: impl FnOnce(Reply<T>) -> Query) -> fdo::Result<T> {
        let (reply, answer) = mpsc::channel();
        let input = self.input.clone();
        let query = query(reply);
        let got = zruntime::unblock(move || {
            input.send(Input::Query(query)).ok()?;
            answer.recv().ok()
        })
        .await;
        match got {
            Some(Ok(value)) => Ok(value),
            Some(Err(QueryFailed)) => Err(fdo::Error::Failed(
                "the store could not answer; see the broker's log".into(),
            )),
            None => Err(fdo::Error::Failed("the store is not running".into())),
        }
    }
}

#[interface(name = "io.github.tonywalker1.VigilantCanine1")]
impl Alerts {
    /// At most `limit` alerts, and never more than `LIST_LIMIT`: the unacknowledged first, each kind newest first.
    async fn list_alerts(
        &self,
        limit: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<Vec<WireAlert>> {
        authorize(conn, &header, READ).await?;
        let limit = limit.min(LIST_LIMIT);
        Ok(self
            .ask(|reply| Query::List { limit, reply })
            .await?
            .into_iter()
            .map(wire)
            .collect())
    }

    async fn get_alert(
        &self,
        id: i64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<WireAlert> {
        authorize(conn, &header, READ).await?;
        match self.ask(|reply| Query::Get { id, reply }).await? {
            Some(a) => Ok(wire(a)),
            None => Err(fdo::Error::InvalidArgs(format!("no alert {id}"))),
        }
    }

    async fn acknowledge(
        &self,
        id: i64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<()> {
        authorize(conn, &header, ACKNOWLEDGE).await?;
        match self.ask(|reply| Query::Acknowledge { id, reply }).await? {
            true => Ok(()),
            false => Err(fdo::Error::InvalidArgs(format!("no alert {id}"))),
        }
    }

    /// Whether this computer is being watched at this moment. A client that shows "no alerts" without asking this
    /// cannot tell a quiet computer from one nobody is looking at.
    async fn get_health(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> fdo::Result<WireHealth> {
        authorize(conn, &header, READ).await?;
        Ok(wire_health(self.ask(|reply| Query::Watch { reply }).await?))
    }

    /// What `GetHealth` answers has changed; what to is for it to say, to those polkit lets ask.
    #[zbus(signal)]
    async fn health_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// An alert was stored. Only its id and severity: what it says needs `GetAlert`, which polkit guards.
    #[zbus(signal)]
    async fn alert_raised(emitter: &SignalEmitter<'_>, id: i64, severity: &str) -> zbus::Result<()>;
}

/// Runs the D-Bus side on the calling thread, for ever: connects, takes the name, serves the object, then hands a
/// handle to the connection to `ready`, which the store thread uses to emit `AlertRaised`. A failure to connect or to
/// take the name goes to `ready` instead, and the call returns.
pub fn run(bus: Bus, input: Sender<Input>, ready: Sender<zbus::Result<Connection>>) {
    zbus::block_on(async move {
        // Never hand the name to a second broker, nor take it from a running one: whichever started first keeps it,
        // and the other fails to start.
        let builder = bus
            .builder()
            .name(NAME)
            .allow_name_replacements(false)
            .replace_existing_names(false);
        match builder.serve_at(PATH, Alerts::new(input)).build().await {
            Ok(conn) => {
                let _ = ready.send(Ok(conn));
                std::future::pending::<()>().await
            }
            Err(e) => drop(ready.send(Err(e))),
        }
    })
}

/// Emits the signal for an event, if it has one, from a thread other than the D-Bus one; that thread keeps driving the
/// connection meanwhile. It goes through the functions `#[interface]` generates, so the body is, by construction, the
/// arguments the interface declares and introspects as.
pub fn announce(conn: &Connection, event: Event) -> zbus::Result<()> {
    let emitter = SignalEmitter::new(conn, PATH)?;
    match event {
        Event::Raised { id, severity } => zbus::block_on(Alerts::alert_raised(&emitter, id, severity.as_str())),
        Event::WatchChanged => zbus::block_on(Alerts::health_changed(&emitter)),
        // For the hub alone: a client of this interface is told of the change itself, at once.
        Event::Settled => Ok(()),
    }
}
