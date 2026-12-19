//! The broker's local API, `io.github.tonywalker1.VigilantCanine1` on the system bus (`docs/architecture.md`, "The
//! local API"): what the broker serves and what the notifier and the app call, in one place, so that the two ends
//! cannot drift apart. The broker's own tests call it through `BrokerProxy`.

use serde::{Deserialize, Serialize};
use zbus::connection::Builder;
use zbus::{Type, proxy};

pub const NAME: &str = "io.github.tonywalker1.VigilantCanine1";
/// The app's ID, and so its desktop entry's name. The notifier names it on each notification, which is how GNOME
/// knows to open the app when one is clicked.
pub const APP_ID: &str = "io.github.tonywalker1.VigilantCanine";
pub const PATH: &str = "/io/github/tonywalker1/VigilantCanine1";
/// The polkit action that guards `ListAlerts`, `GetAlert` and `GetHealth`.
pub const READ: &str = "io.github.tonywalker1.VigilantCanine1.read";
/// The polkit action that guards `Acknowledge`.
pub const ACKNOWLEDGE: &str = "io.github.tonywalker1.VigilantCanine1.acknowledge";

/// The most alerts one `ListAlerts` reply carries, whatever the caller asks for.
pub const LIST_LIMIT: u32 = 1000;

pub use vc_proto::{Health, Severity};

/// One alert as it crosses the bus, D-Bus signature `(xsssaysbs)`. The closed sets travel as their names, so a
/// client older than the broker reads a value it does not know as a string rather than failing to decode the reply.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Type)]
#[zbus(crate = "zbus::wire")]
pub struct WireAlert {
    pub id: i64,
    pub severity: String,
    pub category: String,
    pub source: String,
    /// Bytes, since a D-Bus string must be UTF-8 and a Linux path need not be. Empty when the change could not be
    /// located, which a real path, being absolute, never is.
    pub path: Vec<u8>,
    /// One line for a person, every path in it quoted and escaped by the broker. Not markup: a client that shows it
    /// as markup escapes it first.
    pub summary: String,
    pub acknowledged: bool,
    pub created_at: String,
}

/// Whether the computer is being watched, D-Bus signature `(sua(ays))`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Type)]
#[zbus(crate = "zbus::wire")]
pub struct WireHealth {
    /// A `Health` by name: `watching`, `partly` or `not_watching`.
    pub state: String,
    /// How many of the places configured are not watched; 0 when no sensor is running to say.
    pub unwatched: u32,
    /// Those places, or as many as the sensor could name.
    pub gaps: Vec<WireGap>,
}

/// A place that is not watched.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Type)]
#[zbus(crate = "zbus::wire")]
pub struct WireGap {
    pub path: Vec<u8>,
    /// For a person, and not markup.
    pub reason: String,
}

#[proxy(
    interface = "io.github.tonywalker1.VigilantCanine1",
    default_service = "io.github.tonywalker1.VigilantCanine1",
    default_path = "/io/github/tonywalker1/VigilantCanine1"
)]
pub trait Broker {
    /// At most `limit` alerts, and never more than `LIST_LIMIT`: the unacknowledged first, each kind newest first.
    fn list_alerts(&self, limit: u32) -> zbus::Result<Vec<WireAlert>>;
    fn get_alert(&self, id: i64) -> zbus::Result<WireAlert>;
    fn acknowledge(&self, id: i64) -> zbus::Result<()>;
    fn get_health(&self) -> zbus::Result<WireHealth>;
    /// What `get_health` answers has changed.
    #[zbus(signal)]
    fn health_changed(&self) -> zbus::Result<()>;
    /// An alert was stored. Only its id and severity: what it says needs `GetAlert`, which polkit guards.
    #[zbus(signal)]
    fn alert_raised(&self, id: i64, severity: String) -> zbus::Result<()>;
}

/// Whether a call was refused with `AccessDenied`. A proxy reports the standard errors as `FDO` and any other as
/// `MethodError`; this accepts both, so it does not depend on which one a given zbus version picks.
pub fn access_denied(e: &zbus::Error) -> bool {
    match e {
        zbus::Error::FDO(e) => matches!(**e, zbus::fdo::Error::AccessDenied(_)),
        zbus::Error::MethodError(name, _, _) => name.as_str() == "org.freedesktop.DBus.Error.AccessDenied",
        _ => false,
    }
}

/// Which bus to connect to: the system or session bus in use, or a given address in tests.
#[derive(Clone, Debug)]
pub enum Bus {
    System,
    Session,
    Address(String),
}

impl Bus {
    pub fn builder(&self) -> Builder<'_> {
        match self {
            Bus::System => Builder::system(),
            Bus::Session => Builder::session(),
            Bus::Address(a) => Builder::address(a.as_str()),
        }
    }
}
