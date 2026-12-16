//! What an enrolled host's broker and the hub say to each other, inside mutual TLS (`docs/architecture.md`,
//! "vigilant-canine-hub"; decided 2026-12-15: postcard frames, as on the sensor link). Each side's first message is
//! `Hello` with its protocol version; a mismatch ends the connection.
//!
//! Store-and-forward: the broker sends each alert it has not yet seen stored, and the hub answers `Stored` once the
//! alert is committed to its own database. The hub keys alerts by the host and the host's own id, so an alert sent twice
//! — after a lost acknowledgement, say — is stored once. The hub sends nothing that changes the host's behaviour.

use serde::{Deserialize, Serialize};

use crate::alert::{Category, Severity, Source};
use crate::path::RawPath;

/// Bumped whenever either enum below changes shape; postcard is not self-describing, so both ends must agree.
pub const PROTOCOL_VERSION: u16 = 1;

/// The largest encoded message either side sends or accepts: an alert with a path of `PATH_MAX` and a summary that
/// quotes it, escaped, fits with room to spare.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// One alert as the host stored it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ForwardedAlert {
    /// The host's own id for the alert, increasing, never reused.
    pub id: i64,
    pub severity: Severity,
    pub category: Category,
    pub source: Source,
    pub path: Option<RawPath>,
    pub summary: String,
    /// When the host says it recorded the alert, as its store wrote it. The hub keeps its own time of receipt beside
    /// it and trusts neither more than it trusts the host.
    pub created_at: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum HostMessage {
    Hello {
        version: u16,
    },
    Alert(ForwardedAlert),
    /// Nothing to report, but still here: what the hub's silence detection waits for.
    Heartbeat,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum HubMessage {
    Hello {
        version: u16,
    },
    /// The alert with the host's id `id` is committed on the hub.
    Stored {
        id: i64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{decode_bounded, encode_bounded};

    #[test]
    fn messages_round_trip() {
        let alert = HostMessage::Alert(ForwardedAlert {
            id: 7,
            severity: Severity::Critical,
            category: Category::FileIntegrity,
            source: Source::Fanotify,
            path: Some(RawPath::new(b"/home/u/\xff".to_vec()).unwrap()),
            summary: "Wrote \"/home/u/\\xFF\"".into(),
            created_at: "2026-12-15 10:00:00".into(),
        });
        for msg in [HostMessage::Hello { version: 1 }, alert, HostMessage::Heartbeat] {
            let bytes = encode_bounded(&msg, MAX_MESSAGE).unwrap();
            assert_eq!(decode_bounded::<HostMessage>(&bytes, MAX_MESSAGE).unwrap(), msg);
        }
        for msg in [HubMessage::Hello { version: 1 }, HubMessage::Stored { id: 7 }] {
            let bytes = encode_bounded(&msg, MAX_MESSAGE).unwrap();
            assert_eq!(decode_bounded::<HubMessage>(&bytes, MAX_MESSAGE).unwrap(), msg);
        }
    }

    #[test]
    fn a_relative_path_from_the_other_side_is_refused() {
        // RawPath checks its invariant when decoded; build the bytes of an alert whose path is relative.
        let good = HostMessage::Alert(ForwardedAlert {
            id: 1,
            severity: Severity::Info,
            category: Category::FileIntegrity,
            source: Source::Fanotify,
            path: Some(RawPath::new(b"/etc/x".to_vec()).unwrap()),
            summary: String::new(),
            created_at: String::new(),
        });
        let bytes = encode_bounded(&good, MAX_MESSAGE).unwrap();
        let at = bytes.windows(6).position(|w| w == b"/etc/x").unwrap();
        let mut bad = bytes.clone();
        bad[at] = b'e';
        assert!(decode_bounded::<HostMessage>(&bad, MAX_MESSAGE).is_err());
    }
}
