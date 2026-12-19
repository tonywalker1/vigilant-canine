//! Whether this host is being watched, as the broker knows it: whether there is a sensor, and what the sensor says it
//! covers. Pure: the store thread supplies the time.
//!
//! Two views of it. The **current** one changes at once and is what the app shows. The **settled** one changes only
//! when a state has lasted, and is what is reported: an alert, and the word sent to the hub. A sensor restarting for an
//! upgrade, or starting a little after the broker at boot, is not worth an alert; one that is gone for a minute is, and
//! so is one that keeps crashing, however briefly it comes back each time.

use std::time::{Duration, Instant};

use vc_proto::{Coverage, Health};

use crate::alert::{Alert, Category, Severity, Source};

/// How long a state lasts before it is reported.
pub const SETTLE: Duration = Duration::from_secs(60);

/// Who is watching, and what.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Watch {
    /// No sensor is connected.
    NoSensor,
    Sensor(Coverage),
}

impl Watch {
    pub fn health(&self) -> Health {
        match self {
            Watch::NoSensor => Health::NotWatching,
            Watch::Sensor(c) => c.health(),
        }
    }

    /// The alert that says so.
    pub fn alert(&self) -> Alert {
        let (severity, path, summary) = match self {
            Watch::NoSensor => (
                Severity::Warning,
                None,
                "Files on this computer are not being watched: the sensor is not running".to_owned(),
            ),
            Watch::Sensor(c) if c.unwatched == 0 => (
                Severity::Info,
                None,
                "Every place this computer is set to watch is being watched again".to_owned(),
            ),
            Watch::Sensor(c) => {
                let first = c.gaps.first();
                let example = first.map_or(String::new(), |g| format!(", {:?} among them: {}", g.path, g.reason));
                (
                    Severity::Warning,
                    first.map(|g| g.path.as_path().as_os_str().as_encoded_bytes().to_vec()),
                    format!("{} of {} places are not being watched{example}", c.unwatched, c.places),
                )
            }
        };
        Alert {
            severity,
            category: Category::Monitoring,
            source: Source::Broker,
            path,
            summary,
        }
    }
}

#[derive(Debug)]
pub struct Monitor {
    settle: Duration,
    current: Watch,
    /// When `current` began.
    since: Instant,
    settled: Option<Watch>,
    /// When `current` was first other than `settled`, forgotten only once it has been back for `settle`. A sensor that
    /// crashes and returns, over and over, has been away since the first time.
    away: Option<Instant>,
}

impl Monitor {
    /// Begins with no sensor, which is so until one connects.
    pub fn new(now: Instant, settle: Duration) -> Self {
        Monitor {
            settle,
            current: Watch::NoSensor,
            since: now,
            settled: None,
            away: Some(now),
        }
    }

    pub fn current(&self) -> &Watch {
        &self.current
    }

    pub fn settled(&self) -> Option<&Watch> {
        self.settled.as_ref()
    }

    /// Notes the state at `now`; true if it is a new one.
    pub fn set(&mut self, now: Instant, watch: Watch) -> bool {
        if watch == self.current {
            return false;
        }
        self.current = watch;
        self.since = now;
        self.away.get_or_insert(now);
        true
    }

    /// When `settle` will next have something to do.
    pub fn due(&self) -> Option<Instant> {
        let away = self.away?;
        let back = self.settled.as_ref() == Some(&self.current);
        // Good news, or a return to what was reported, must itself last; bad news counts from when things first changed.
        Some(match back || self.current.health() == Health::Watching {
            true => self.since + self.settle,
            false => away + self.settle,
        })
    }

    /// Settles what is due by `now`; returns the state newly settled, if one is.
    pub fn settle(&mut self, now: Instant) -> Option<&Watch> {
        if self.due()? > now {
            return None;
        }
        self.away = None;
        if self.settled.as_ref() == Some(&self.current) {
            return None;
        }
        self.settled = Some(self.current.clone());
        self.settled.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vc_proto::{Gap, RawPath};

    fn full() -> Watch {
        Watch::Sensor(Coverage::new(2, vec![]))
    }

    fn partly() -> Watch {
        Watch::Sensor(Coverage::new(
            2,
            vec![Gap {
                path: RawPath::new(b"/home".to_vec()).unwrap(),
                reason: "why".into(),
            }],
        ))
    }

    /// Plays `changes`, each at its second, and returns what settled and when, looking every second up to `until`.
    fn play(changes: &[(u64, Watch)], until: u64) -> Vec<(u64, Health)> {
        let start = Instant::now();
        let mut m = Monitor::new(start, Duration::from_secs(60));
        let mut settled = Vec::new();
        for t in 0..=until {
            let now = start + Duration::from_secs(t);
            for (_, w) in changes.iter().filter(|(at, _)| *at == t) {
                m.set(now, w.clone());
            }
            if let Some(w) = m.settle(now) {
                settled.push((t, w.health()));
            }
        }
        settled
    }

    #[test]
    fn no_sensor_is_reported_after_a_minute_and_once() {
        assert_eq!(play(&[], 600), [(60, Health::NotWatching)]);
    }

    #[test]
    fn a_sensor_slow_to_start_is_not_reported_missing() {
        assert_eq!(play(&[(59, full())], 600), [(119, Health::Watching)]);
    }

    #[test]
    fn a_restart_is_not_reported_and_a_stop_is() {
        let restart = [(1, full()), (200, Watch::NoSensor), (210, full())];
        assert_eq!(play(&restart, 600), [(61, Health::Watching)]);
        let stop = [(1, full()), (200, Watch::NoSensor)];
        assert_eq!(play(&stop, 600), [(61, Health::Watching), (260, Health::NotWatching)]);
    }

    #[test]
    fn a_return_is_reported_once_it_has_lasted() {
        let back = [(1, full()), (200, Watch::NoSensor), (400, full())];
        assert_eq!(
            play(&back, 900),
            [
                (61, Health::Watching),
                (260, Health::NotWatching),
                (460, Health::Watching)
            ]
        );
    }

    #[test]
    fn a_sensor_that_keeps_crashing_is_reported_though_never_gone_for_long() {
        let mut crashing = vec![(1, full())];
        for n in 0..10 {
            crashing.push((200 + 25 * n, Watch::NoSensor));
            crashing.push((205 + 25 * n, full()));
        }
        assert_eq!(
            play(&crashing, 440),
            [(61, Health::Watching), (275, Health::NotWatching)]
        );
    }

    #[test]
    fn a_restart_on_a_host_already_known_to_be_partly_watched_is_not_reported() {
        let restart = [(1, partly()), (500, Watch::NoSensor), (505, partly())];
        assert_eq!(play(&restart, 900), [(60, Health::Partly)]);
    }

    #[test]
    fn the_alert_says_what_is_wrong_and_quotes_the_path() {
        let a = partly().alert();
        assert_eq!(
            a.summary,
            "1 of 2 places are not being watched, \"/home\" among them: why"
        );
        assert_eq!(
            (a.severity, a.path.as_deref()),
            (Severity::Warning, Some(&b"/home"[..]))
        );
        assert_eq!(full().alert().severity, Severity::Info);
        assert!(Watch::NoSensor.alert().summary.contains("the sensor is not running"));
    }
}
