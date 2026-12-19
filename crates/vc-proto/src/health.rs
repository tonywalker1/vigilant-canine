//! Whether a host is being watched at all. Without it "no alerts" could mean that nothing happened or that nobody was
//! looking, and those must never look the same (found in the review of 2026-12-18: a stopped sensor showed as "No
//! alerts need attention" in the app and as a healthy host on the hub).
//!
//! The sensor says which of its configured places it covers ([`Coverage`]); the broker turns that, and whether there is
//! a sensor at all, into [`Health`], which its D-Bus API and its reports to the hub carry.

use serde::{Deserialize, Serialize};

use crate::alert::named;
use crate::path::RawPath;

named! {
    Health {
        /// Every configured place is watched.
        Watching => "watching",
        /// Some are, some are not.
        Partly => "partly",
        /// None is, or there is no sensor.
        NotWatching => "not_watching",
    }
}

/// A configured place the sensor cannot watch, and why.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Gap {
    pub path: RawPath,
    /// For a person: the kernel's reason, or the sensor's own.
    pub reason: String,
}

/// What the sensor covers of what it was configured to watch.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Coverage {
    /// How many places are configured.
    pub places: u32,
    /// How many of them are not watched.
    pub unwatched: u32,
    /// Those places: all of them, unless they would not fit in one message. The sensor's log names every one.
    pub gaps: Vec<Gap>,
}

/// The room the gaps may take in a message, well inside `message::MAX_MESSAGE`.
const GAPS_WITHIN: usize = 12 * 1024;
const REASON_WITHIN: usize = 512;

impl Coverage {
    pub fn new(places: usize, gaps: Vec<Gap>) -> Self {
        let unwatched = gaps.len();
        let mut room = GAPS_WITHIN;
        let gaps = gaps
            .into_iter()
            .map(|g| Gap {
                reason: g.reason.chars().take(REASON_WITHIN / 4).collect(),
                ..g
            })
            .take_while(|g| {
                let size = g.path.as_path().as_os_str().len() + REASON_WITHIN;
                let fits = size <= room;
                room = room.saturating_sub(size);
                fits
            })
            .collect();
        let count = |n| u32::try_from(n).unwrap_or(u32::MAX);
        Coverage {
            places: count(places),
            unwatched: count(unwatched),
            gaps,
        }
    }

    pub fn health(&self) -> Health {
        match self.unwatched {
            0 => Health::Watching,
            n if n < self.places => Health::Partly,
            _ => Health::NotWatching,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{SensorMessage, encode};

    fn gap(path: &[u8], reason: &str) -> Gap {
        Gap {
            path: RawPath::new(path.to_vec()).unwrap(),
            reason: reason.to_owned(),
        }
    }

    #[test]
    fn health_follows_from_the_gaps() {
        assert_eq!(Coverage::new(2, vec![]).health(), Health::Watching);
        assert_eq!(Coverage::new(2, vec![gap(b"/a", "x")]).health(), Health::Partly);
        assert_eq!(
            Coverage::new(2, vec![gap(b"/a", "x"), gap(b"/b", "x")]).health(),
            Health::NotWatching
        );
    }

    #[test]
    fn any_number_of_gaps_fits_in_a_message_and_all_are_counted() {
        let long = [b"/".to_vec(), vec![b'x'; 4094]].concat();
        let many = Coverage::new(500, (0..400).map(|_| gap(&long, &"\u{1F415}".repeat(5000))).collect());
        assert_eq!((many.unwatched, many.health()), (400, Health::Partly));
        assert!(!many.gaps.is_empty() && many.gaps.len() < 400);
        encode(&SensorMessage::Coverage(many)).unwrap();
    }
}
