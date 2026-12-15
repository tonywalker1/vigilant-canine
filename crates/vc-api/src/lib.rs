//! The broker's local API, `io.github.tonywalker1.VigilantCanine1` on the system bus (`docs/architecture.md`, "The
//! local API"): what the broker serves and what the notifier and the app call, in one place, so that the two ends
//! cannot drift apart. The broker's own tests call it through `BrokerProxy`.

use serde::{Deserialize, Serialize};
use zbus::connection::Builder;
use zbus::{Type, proxy};

pub const NAME: &str = "io.github.tonywalker1.VigilantCanine1";
pub const PATH: &str = "/io/github/tonywalker1/VigilantCanine1";
/// The polkit action that guards `ListAlerts` and `GetAlert`.
pub const READ: &str = "io.github.tonywalker1.VigilantCanine1.read";
/// The polkit action that guards `Acknowledge`.
pub const ACKNOWLEDGE: &str = "io.github.tonywalker1.VigilantCanine1.acknowledge";

/// The most alerts one `ListAlerts` reply carries, whatever the caller asks for.
pub const LIST_LIMIT: u32 = 1000;

/// How severe an alert is, least first, so that `max` and comparisons mean what they say.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Severity::Info, Severity::Warning, Severity::Critical]
            .into_iter()
            .find(|v| v.as_str() == s)
    }
}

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

#[proxy(
    interface = "io.github.tonywalker1.VigilantCanine1",
    default_service = "io.github.tonywalker1.VigilantCanine1",
    default_path = "/io/github/tonywalker1/VigilantCanine1"
)]
pub trait Broker {
    /// The newest alerts first, at most `limit` of them, and never more than `LIST_LIMIT`.
    fn list_alerts(&self, limit: u32) -> zbus::Result<Vec<WireAlert>>;
    fn get_alert(&self, id: i64) -> zbus::Result<WireAlert>;
    fn acknowledge(&self, id: i64) -> zbus::Result<()>;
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
