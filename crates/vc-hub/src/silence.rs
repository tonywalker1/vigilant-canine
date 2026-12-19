//! Silence detection (`docs/architecture.md`, "Silence detection"): a host that has not been heard from for longer
//! than its kind allows is itself an alert. It is what turns "root can stop the daemon" from invisible to visible.
//!
//! A host is heard from whenever it sends anything; the broker sends a heartbeat when it has nothing else to say. A
//! host never heard from since enrolment is measured from its enrolment. Each quiet spell is reported once, when it
//! passes the allowance, and its end once, when the host is next heard from.
//!
//! **A hub that was not listening says nothing yet.** Hosts could not report while the hub was off or suspended, and a
//! clock set right by NTP, as on a Raspberry Pi with no clock of its own, makes hours pass in a moment. After either,
//! every host would look silent ([`Vigil`]), so the hub first gives them [`GRACE`] to be heard from.
//!
//! Pure: the store thread supplies the hosts and the time.

use std::time::Duration;

use crate::store::{Host, Kind};

/// How long each kind of host may be quiet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Allowances {
    pub desktop: Duration,
    pub laptop: Duration,
    pub server: Duration,
}

impl Default for Allowances {
    /// A server should never be quiet; a desktop may be off overnight; a laptop may be away for a week. The
    /// administrator sets them in `[silence]`.
    fn default() -> Self {
        const HOUR: u64 = 60 * 60;
        Allowances {
            desktop: Duration::from_secs(16 * HOUR),
            laptop: Duration::from_secs(7 * 24 * HOUR),
            server: Duration::from_secs(2 * HOUR),
        }
    }
}

/// How long the hub listens before it calls any host silent. A broker that cannot reach the hub tries again at least
/// every five minutes.
pub const GRACE: Duration = Duration::from_secs(15 * 60);

/// How far the two clocks may drift apart between looks without one of them having been set.
const STEP: Duration = Duration::from_secs(60);

/// The time by both clocks: the wall's, in Unix seconds, which can be set and which goes on while the hub is
/// suspended or off; and one that only counts the time the hub has been running.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Moment {
    pub wall: i64,
    pub running: Duration,
}

/// Whether the hub has been listening, under a steady clock, for long enough to judge.
#[derive(Debug, Default)]
pub struct Vigil {
    /// When this spell of listening began, and the last look at the clocks.
    spell: Option<(Duration, Moment)>,
}

impl Vigil {
    /// Looks at the clocks; true if the hub may call a host silent now.
    pub fn look(&mut self, now: Moment) -> bool {
        let began = match self.spell {
            Some((began, last)) => {
                let ran = i64::try_from((now.running - last.running).as_secs()).unwrap_or(i64::MAX);
                match (now.wall - last.wall).abs_diff(ran) <= STEP.as_secs() {
                    true => began,
                    false => now.running,
                }
            }
            None => now.running,
        };
        self.spell = Some((began, now));
        now.running - began >= GRACE
    }
}

impl Allowances {
    pub fn of(&self, kind: Kind) -> Duration {
        match kind {
            Kind::Desktop => self.desktop,
            Kind::Laptop => self.laptop,
            Kind::Server => self.server,
        }
    }
}

/// The hosts that have newly gone quiet at `now` (Unix seconds), each with how long it has been quiet.
pub fn newly_silent<'a>(hosts: &'a [Host], now: i64, allow: &Allowances) -> Vec<(&'a Host, Duration)> {
    hosts
        .iter()
        .filter(|h| !h.silent)
        .filter_map(|h| {
            let since = h.last_seen.unwrap_or(h.enrolled_at);
            let quiet = Duration::from_secs(u64::try_from(now - since).unwrap_or(0));
            (quiet > allow.of(h.kind)).then_some((h, quiet))
        })
        .collect()
}

/// A duration as a person would say it: "3 hours", "2 days".
pub fn spoken(d: Duration) -> String {
    let secs = d.as_secs();
    let (n, unit) = match secs {
        s if s >= 2 * 86_400 => (s / 86_400, "days"),
        s if s >= 2 * 3_600 => (s / 3_600, "hours"),
        s if s >= 2 * 60 => (s / 60, "minutes"),
        s => (s, "seconds"),
    };
    format!("{n} {unit}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(id: i64, kind: Kind, enrolled_at: i64, last_seen: Option<i64>, silent: bool) -> Host {
        Host {
            id,
            name: format!("h{id}"),
            kind,
            enrolled_at,
            last_seen,
            silent,
            health: None,
        }
    }

    fn allow() -> Allowances {
        Allowances {
            desktop: Duration::from_secs(100),
            laptop: Duration::from_secs(1000),
            server: Duration::from_secs(10),
        }
    }

    #[test]
    fn a_host_past_its_kinds_allowance_is_silent_and_one_within_it_is_not() {
        let hosts = [
            host(1, Kind::Server, 0, Some(1000), false),
            host(2, Kind::Desktop, 0, Some(1000), false),
            host(3, Kind::Laptop, 0, Some(1000), false),
        ];
        // 50 seconds on: past the server's 10, within the desktop's 100 and the laptop's 1000.
        let silent: Vec<i64> = newly_silent(&hosts, 1050, &allow()).iter().map(|(h, _)| h.id).collect();
        assert_eq!(silent, vec![1]);
    }

    #[test]
    fn a_host_never_heard_from_counts_from_its_enrolment() {
        let hosts = [host(1, Kind::Server, 1000, None, false)];
        assert!(newly_silent(&hosts, 1005, &allow()).is_empty());
        let got = newly_silent(&hosts, 1020, &allow());
        assert_eq!(got[0].1, Duration::from_secs(20));
    }

    #[test]
    fn a_silence_already_reported_is_not_reported_again() {
        let hosts = [host(1, Kind::Server, 0, Some(0), true)];
        assert!(newly_silent(&hosts, 1_000_000, &allow()).is_empty());
    }

    #[test]
    fn a_clock_that_went_backwards_is_not_silence() {
        let hosts = [host(1, Kind::Server, 0, Some(5000), false)];
        assert!(newly_silent(&hosts, 1000, &allow()).is_empty());
    }

    #[test]
    fn durations_are_spoken_in_their_largest_whole_unit() {
        assert_eq!(spoken(Duration::from_secs(30)), "30 seconds");
        assert_eq!(spoken(Duration::from_secs(5 * 60)), "5 minutes");
        assert_eq!(spoken(Duration::from_secs(3 * 3600 + 59)), "3 hours");
        assert_eq!(spoken(Duration::from_secs(9 * 86_400)), "9 days");
    }

    #[test]
    fn the_hub_judges_only_after_listening_for_a_while_under_a_steady_clock() {
        let mut v = Vigil::default();
        let grace = GRACE.as_secs();
        let at = |wall: i64, running: u64| Moment {
            wall,
            running: Duration::from_secs(running),
        };
        assert!(!v.look(at(1_000_000, 50)), "just started");
        assert!(!v.look(at(1_000_060, 110)));
        assert!(
            v.look(at(1_000_000 + grace as i64, 50 + grace)),
            "it has listened for long enough"
        );
        // The clock is set three hours on, or the hub was suspended for them.
        let t = 60 + grace;
        assert!(!v.look(at(1_010_800 + t as i64, 50 + t)));
        assert!(!v.look(at(1_010_800 + (t + 60) as i64, 50 + t + 60)));
        assert!(v.look(at(1_010_800 + (t + grace) as i64, 50 + t + grace)));
        // And back, to a time before the hub began.
        assert!(!v.look(at(5, 50 + t + grace + 60)));
    }
}
