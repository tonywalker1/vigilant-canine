//! The app's side of the broker's D-Bus API (`vc_api`). The app holds no credentials of its own: everything it shows
//! comes from the broker, and polkit decides whether this user may see it.
//!
//! **polkit prompts only when the person asked for it** (decided 2026-12-16). Reading alerts is first asked without
//! the interactive-authorisation flag, so a person who is not an administrator sees "Alerts are locked" and an Unlock
//! button, never a password dialog they did not open — including when the app was opened from a notification.
//! Unlocking, and acknowledging, set the flag, because each follows a click.

use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use vc_api::{BrokerProxy, Bus, LIST_LIMIT, WireAlert, WireHealth, access_denied};
use zbus::Connection;
use zbus::proxy::MethodFlags;

/// Why the broker did not answer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Failure {
    /// polkit refused: this person needs an administrator's password, or gave none.
    Locked,
    /// Nothing owns the broker's name: the broker is not running.
    Unavailable,
    Failed(String),
}

impl From<zbus::Error> for Failure {
    fn from(e: zbus::Error) -> Self {
        if access_denied(&e) {
            return Failure::Locked;
        }
        let name = match &e {
            zbus::Error::FDO(f) => match **f {
                zbus::fdo::Error::ServiceUnknown(_) => "org.freedesktop.DBus.Error.ServiceUnknown",
                zbus::fdo::Error::NameHasNoOwner(_) => "org.freedesktop.DBus.Error.NameHasNoOwner",
                _ => "",
            },
            zbus::Error::MethodError(name, _, _) => name.as_str(),
            _ => "",
        };
        match name {
            "org.freedesktop.DBus.Error.ServiceUnknown" | "org.freedesktop.DBus.Error.NameHasNoOwner" => {
                Failure::Unavailable
            }
            _ => Failure::Failed(e.to_string()),
        }
    }
}

/// A stream of cues to read the alerts again.
pub type Cues = Pin<Box<dyn Stream<Item = ()>>>;

/// An item from either stream, ending when either ends.
struct Either<A, B> {
    a: Pin<Box<A>>,
    b: Pin<Box<B>>,
}

impl<A: Stream, B: Stream> Stream for Either<A, B> {
    type Item = ();

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<()>> {
        // Both are polled every time, so that each has a waker registered when the answer is Pending.
        let a = self.a.as_mut().poll_next(cx);
        let b = self.b.as_mut().poll_next(cx);
        match (a, b) {
            (Poll::Ready(None), _) | (_, Poll::Ready(None)) => Poll::Ready(None),
            (Poll::Ready(Some(_)), _) | (_, Poll::Ready(Some(_))) => Poll::Ready(Some(())),
            _ => Poll::Pending,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    broker: BrokerProxy<'static>,
}

impl Client {
    pub async fn connect(bus: &Bus) -> Result<Self, Failure> {
        let conn: Connection = bus.builder().build().await?;
        let broker = BrokerProxy::new(&conn).await?;
        Ok(Client { broker })
    }

    /// Cues to read again: a new alert, a change in what is watched, or the broker starting or stopping. Like the notifier, this hears
    /// `AlertRaised` only from the current owner of the broker's name; and since the signal is only a cue to ask, a
    /// forged one costs a needless read and shows nothing.
    pub async fn cues(&self) -> Result<Cues, Failure> {
        let raised = self.broker.receive_alert_raised().await?;
        let health = self.broker.receive_health_changed().await?;
        let owner = self.broker.inner().receive_owner_changed().await?;
        Ok(Box::pin(Either {
            a: Box::pin(raised),
            b: Box::pin(Either {
                a: Box::pin(health),
                b: Box::pin(owner),
            }),
        }))
    }

    /// This computer's alerts, and whether it is being watched: without the second, no alerts says nothing. With
    /// `interactive`, polkit may show a password dialog.
    pub async fn read(&self, interactive: bool) -> Result<(Vec<WireAlert>, WireHealth), Failure> {
        let alerts = self.list(interactive).await?;
        // The same polkit action, so what the dialog granted covers this too.
        let health = self.broker.get_health().await?;
        Ok((alerts, health))
    }

    /// The unacknowledged alerts first, each kind newest first.
    async fn list(&self, interactive: bool) -> Result<Vec<WireAlert>, Failure> {
        if !interactive {
            return Ok(self.broker.list_alerts(LIST_LIMIT).await?);
        }
        self.broker
            .inner()
            .call_with_flags("ListAlerts", MethodFlags::ALLOW_INTERACTIVE_AUTH, &(LIST_LIMIT,))
            .await?
            .ok_or_else(|| Failure::Failed("the broker sent no reply".into()))
    }

    /// Acknowledges one alert. Always follows a click, so polkit may show a password dialog.
    pub async fn acknowledge(&self, id: i64) -> Result<(), Failure> {
        self.broker
            .inner()
            .call_with_flags::<_, _, ()>("Acknowledge", MethodFlags::ALLOW_INTERACTIVE_AUTH, &(id,))
            .await?;
        Ok(())
    }
}
