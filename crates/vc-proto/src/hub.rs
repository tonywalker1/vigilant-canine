//! What an enrolled host's broker and the hub say to each other, inside mutual TLS (`docs/architecture.md`,
//! "vigilant-canine-hub"; decided 2026-12-15: postcard frames, as on the sensor link).
//!
//! **Versions.** The hub and the hosts are separate machines, upgraded at different times, so neither may assume the
//! other's version. The host offers the range it speaks, the hub answers with the newest both do ([`agree`]), and the
//! connection then speaks that one. A release that changes a message below adds a version and keeps reading the last
//! one, for as long as a laptop may be away. `Hello` and `Incompatible` are how that is worked out, so **their bytes
//! never change**; a test holds them.
//!
//! An alert's category and source travel as names ([`Label`]), so a new kind of alert needs no new version, and a hub
//! older than its hosts keeps it.
//!
//! **Store-and-forward.** The broker sends each alert it has not yet seen stored, and the hub answers `Stored` once the
//! alert is committed to its own database. The hub knows an alert by `uid`, made at random when the alert was, so one
//! sent twice -- after a lost acknowledgement, say -- is stored once. The host's own `id` is not enough: it begins again
//! when a host's database is lost or restored from a backup, and the hub then took new alerts for old ones and said
//! `Stored` without storing them. The hub sends nothing that changes the host's behaviour.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::alert::{Category, Severity, Source};
use crate::health::Health;
use crate::path::RawPath;

/// The newest version this build speaks. Bumped whenever a message below changes shape; postcard is not
/// self-describing, so both ends must agree on one.
pub const PROTOCOL_VERSION: u16 = 2;

/// The oldest version this build still speaks. Version 1 was never released.
pub const OLDEST_VERSION: u16 = 2;

/// The version for a connection between two ends that each speak from the first to the second of their pair: the
/// newest both do, or none.
pub fn agree(ours: (u16, u16), theirs: (u16, u16)) -> Option<u16> {
    let newest = ours.1.min(theirs.1);
    (newest >= ours.0.max(theirs.0)).then_some(newest)
}

/// The largest encoded message either side sends or accepts: an alert with a path of `PATH_MAX` and a summary that
/// quotes it, escaped, fits with room to spare.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// The stable name of a category or a source: lower-case ASCII letters and `_`, at most 32 of them. Checked whenever
/// one is made, decoding included.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Label(String);

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BadLabel(String);

impl fmt::Display for BadLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is not a label", self.0)
    }
}

impl std::error::Error for BadLabel {}

impl Label {
    pub fn new(name: impl Into<String>) -> Result<Self, BadLabel> {
        let name = name.into();
        match (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            true => Ok(Label(name)),
            false => Err(BadLabel(name)),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Label {
    type Error = BadLabel;
    fn try_from(name: String) -> Result<Self, BadLabel> {
        Label::new(name)
    }
}

impl From<Label> for String {
    fn from(l: Label) -> String {
        l.0
    }
}

impl From<Category> for Label {
    fn from(c: Category) -> Self {
        Label::new(c.as_str()).expect("every category's name is a label")
    }
}

impl From<Source> for Label {
    fn from(s: Source) -> Self {
        Label::new(s.as_str()).expect("every source's name is a label")
    }
}

/// One alert as the host stored it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ForwardedAlert {
    /// What tells this alert from every other: 16 random bytes, made when the host stored it.
    pub uid: [u8; 16],
    /// The host's own id for the alert, which `Stored` answers with.
    pub id: i64,
    pub severity: Severity,
    pub category: Label,
    pub source: Label,
    pub path: Option<RawPath>,
    pub summary: String,
    /// When the host says it recorded the alert, as its store wrote it. The hub keeps its own time of receipt beside
    /// it and trusts neither more than it trusts the host.
    pub created_at: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum HostMessage {
    /// First, and never changed: the versions this host speaks, from the oldest to the newest.
    Hello {
        oldest: u16,
        newest: u16,
    },
    Alert(ForwardedAlert),
    /// Still here: what the hub's silence detection waits for. A broker runs whether or not its sensor does, so it
    /// says too whether the host is being watched; `None` while it has not yet settled which.
    Heartbeat {
        health: Option<Health>,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum HubMessage {
    /// The answer to `Hello`, and never changed: the version to speak from here on.
    Hello { version: u16 },
    /// The other answer to `Hello`, and never changed: the versions the hub speaks, none of which the host does. The
    /// hub then closes the connection.
    Incompatible { oldest: u16, newest: u16 },
    /// The host's alert with this id is committed on the hub.
    Stored { id: i64 },
}

/// This build's opening message.
pub fn hello() -> HostMessage {
    HostMessage::Hello {
        oldest: OLDEST_VERSION,
        newest: PROTOCOL_VERSION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{decode_bounded, encode_bounded};

    fn alert(path: &[u8]) -> ForwardedAlert {
        ForwardedAlert {
            uid: [9; 16],
            id: 7,
            severity: Severity::Critical,
            category: Category::FileIntegrity.into(),
            source: Source::Fanotify.into(),
            path: Some(RawPath::new(path.to_vec()).unwrap()),
            summary: "Wrote \"/home/u/\\xFF\"".into(),
            created_at: "2026-12-15 10:00:00".into(),
        }
    }

    #[test]
    fn messages_round_trip() {
        for msg in [
            hello(),
            HostMessage::Alert(alert(b"/home/u/\xff")),
            HostMessage::Heartbeat { health: None },
            HostMessage::Heartbeat {
                health: Some(Health::Partly),
            },
        ] {
            let bytes = encode_bounded(&msg, MAX_MESSAGE).unwrap();
            assert_eq!(decode_bounded::<HostMessage>(&bytes, MAX_MESSAGE).unwrap(), msg);
        }
        for msg in [HubMessage::Hello { version: 1 }, HubMessage::Stored { id: 7 }] {
            let bytes = encode_bounded(&msg, MAX_MESSAGE).unwrap();
            assert_eq!(decode_bounded::<HubMessage>(&bytes, MAX_MESSAGE).unwrap(), msg);
        }
    }

    /// If this test fails, the change it caught would stop every released host and hub from working out a version.
    #[test]
    fn the_messages_that_agree_on_a_version_never_change() {
        let bytes = |m: &HostMessage| encode_bounded(m, MAX_MESSAGE).unwrap();
        assert_eq!(bytes(&HostMessage::Hello { oldest: 2, newest: 300 }), [0, 2, 0xac, 2]);
        let bytes = |m: &HubMessage| encode_bounded(m, MAX_MESSAGE).unwrap();
        assert_eq!(bytes(&HubMessage::Hello { version: 300 }), [0, 0xac, 2]);
        assert_eq!(bytes(&HubMessage::Incompatible { oldest: 2, newest: 3 }), [1, 2, 3]);
    }

    #[test]
    fn two_ends_agree_on_the_newest_version_both_speak() {
        assert_eq!(agree((2, 2), (2, 2)), Some(2));
        assert_eq!(agree((2, 5), (3, 9)), Some(5), "a newer host");
        assert_eq!(agree((2, 5), (1, 3)), Some(3), "an older host");
        assert_eq!(agree((4, 5), (2, 3)), None);
        assert_eq!(agree((2, 3), (4, 5)), None);
    }

    #[test]
    fn a_kind_of_alert_this_build_does_not_know_still_decodes() {
        let new = ForwardedAlert {
            category: Label::new("posture").unwrap(),
            ..alert(b"/etc/x")
        };
        let bytes = encode_bounded(&HostMessage::Alert(new.clone()), MAX_MESSAGE).unwrap();
        assert_eq!(
            decode_bounded::<HostMessage>(&bytes, MAX_MESSAGE).unwrap(),
            HostMessage::Alert(new)
        );
    }

    #[test]
    fn every_category_and_source_is_a_label_and_nonsense_is_not() {
        for &c in Category::ALL {
            assert_eq!(Label::from(c).as_str(), c.as_str());
        }
        for &s in Source::ALL {
            assert_eq!(Label::from(s).as_str(), s.as_str());
        }
        for bad in ["", "Posture", "a b", "a\n", "\u{e9}", &"a".repeat(33)] {
            assert!(Label::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_relative_path_from_the_other_side_is_refused() {
        // RawPath checks its invariant when decoded; build the bytes of an alert whose path is relative.
        let bytes = encode_bounded(&HostMessage::Alert(alert(b"/etc/x")), MAX_MESSAGE).unwrap();
        let at = bytes.windows(6).position(|w| w == b"/etc/x").unwrap();
        let mut bad = bytes.clone();
        bad[at] = b'e';
        assert!(decode_bounded::<HostMessage>(&bad, MAX_MESSAGE).is_err());
    }

    #[test]
    fn the_longest_alert_a_hostile_name_can_make_fits() {
        // Every byte a control character, which the summary escapes to six; both ends of a rename quoted.
        let path = [b"/".to_vec(), vec![0x1b; 4094]].concat();
        let quoted = format!("{:?}", String::from_utf8(path.clone()).unwrap());
        let longest = ForwardedAlert {
            summary: format!("Renamed directory {quoted} to {quoted}"),
            ..alert(&path)
        };
        encode_bounded(&HostMessage::Alert(longest), MAX_MESSAGE).unwrap();
    }
}
