//! Which notifications to post, and when (decided 2026-12-14): alerts that arrive close together are shown as one
//! notification, updated in place, so that a burst of changes is one popup rather than hundreds.
//!
//! - An alert joins the notification on screen if it arrives within the window of the one before it, and is no more
//!   severe than the notification was when first shown. A more severe alert always gets a notification of its own: a
//!   critical alert is never folded into a warning, and a warning never into a notice. The notification server
//!   decides how prominently to show a notification from its urgency, which is fixed when the notification first
//!   appears, so a notification's severity never rises.
//! - The notification shows how many alerts it stands for, and the latest one at its own severity, so a less severe
//!   alert that joins it adds to the count without hiding what it first said.
//! - It is updated at most once a window, however fast alerts arrive.
//!
//! Pure: the caller supplies the time and posts what it is told to, so the rules are tested here without a bus or a
//! clock.

use std::time::{Duration, Instant};

use vc_api::Severity;

/// One alert as the notifier learned of it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Notice {
    pub severity: Severity,
    /// What the alert says, or `None` when the broker would not tell this user (polkit refused `GetAlert`).
    pub summary: Option<String>,
}

/// What one notification says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Shown {
    /// How many alerts it stands for.
    pub count: u32,
    /// The severity it was first shown at, which every alert it stands for is at or below.
    pub severity: Severity,
    /// The latest summary at that severity, or `None` if the user may not read it.
    pub summary: Option<String>,
}

/// What to do on the notification server.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Post {
    /// Show a new notification.
    New(Shown),
    /// Update the notification the last `New` showed.
    Replace(Shown),
}

#[derive(Debug)]
struct Open {
    shown: Shown,
    last_arrival: Instant,
    last_post: Instant,
    /// Whether `shown` has changed since it was last posted.
    dirty: bool,
}

#[derive(Debug)]
pub struct Batcher {
    window: Duration,
    open: Option<Open>,
}

impl Batcher {
    pub fn new(window: Duration) -> Self {
        Batcher { window, open: None }
    }

    /// An alert arrived at `now`.
    pub fn alert(&mut self, now: Instant, notice: Notice) -> Vec<Post> {
        let mut posts = Vec::new();
        if let Some(open) = &mut self.open {
            let close = now.saturating_duration_since(open.last_arrival) < self.window;
            if close && notice.severity <= open.shown.severity {
                open.shown.count += 1;
                if notice.severity == open.shown.severity {
                    open.shown.summary = notice.summary;
                }
                open.last_arrival = now;
                open.dirty = true;
                return posts;
            }
            if open.dirty {
                posts.push(Post::Replace(open.shown.clone()));
            }
        }
        let shown = Shown {
            count: 1,
            severity: notice.severity,
            summary: notice.summary,
        };
        posts.push(Post::New(shown.clone()));
        self.open = Some(Open {
            shown,
            last_arrival: now,
            last_post: now,
            dirty: false,
        });
        posts
    }

    /// When `tick` next has something to post, if ever.
    pub fn deadline(&self) -> Option<Instant> {
        self.open
            .as_ref()
            .filter(|o| o.dirty)
            .map(|o| o.last_post + self.window)
    }

    /// The time is `now`: the update that is due, if one is.
    pub fn tick(&mut self, now: Instant) -> Option<Post> {
        let window = self.window;
        let open = self.open.as_mut().filter(|o| o.dirty && now >= o.last_post + window)?;
        open.dirty = false;
        open.last_post = now;
        Some(Post::Replace(open.shown.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(2);

    fn notice(severity: Severity, summary: &str) -> Notice {
        Notice {
            severity,
            summary: Some(summary.into()),
        }
    }

    fn shown(count: u32, severity: Severity, summary: &str) -> Shown {
        Shown {
            count,
            severity,
            summary: Some(summary.into()),
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn the_first_alert_is_posted_at_once() {
        let mut b = Batcher::new(WINDOW);
        let t = Instant::now();
        assert_eq!(
            b.alert(t, notice(Severity::Warning, "a")),
            vec![Post::New(shown(1, Severity::Warning, "a"))]
        );
        assert_eq!(b.deadline(), None, "nothing waits to be posted");
    }

    #[test]
    fn a_burst_becomes_one_notification_updated_once_a_window() {
        let mut b = Batcher::new(WINDOW);
        let t = Instant::now();
        b.alert(t, notice(Severity::Warning, "a"));
        assert!(b.alert(t + ms(10), notice(Severity::Warning, "b")).is_empty());
        assert!(b.alert(t + ms(20), notice(Severity::Warning, "c")).is_empty());
        assert_eq!(b.deadline(), Some(t + WINDOW));
        assert_eq!(b.tick(t + ms(1999)), None, "not before the window has passed");
        assert_eq!(
            b.tick(t + WINDOW),
            Some(Post::Replace(shown(3, Severity::Warning, "c")))
        );
        assert_eq!(b.tick(t + WINDOW * 2), None, "nothing new since");
    }

    #[test]
    fn a_steady_trickle_keeps_one_notification() {
        let mut b = Batcher::new(WINDOW);
        let t = Instant::now();
        b.alert(t, notice(Severity::Warning, "0"));
        for i in 1..10u32 {
            // Each arrives within the window of the one before, though the whole run is far longer than a window.
            let at = t + ms(1500) * i;
            assert!(
                b.alert(at, notice(Severity::Warning, &i.to_string())).is_empty(),
                "alert {i}"
            );
        }
    }

    #[test]
    fn an_alert_after_a_quiet_window_starts_a_new_notification() {
        let mut b = Batcher::new(WINDOW);
        let t = Instant::now();
        b.alert(t, notice(Severity::Warning, "a"));
        assert_eq!(
            b.alert(t + WINDOW, notice(Severity::Warning, "b")),
            vec![Post::New(shown(1, Severity::Warning, "b"))]
        );
    }

    #[test]
    fn a_more_severe_alert_is_never_folded_into_a_lesser_notification() {
        let mut b = Batcher::new(WINDOW);
        let t = Instant::now();
        b.alert(t, notice(Severity::Info, "i"));
        assert_eq!(
            b.alert(t + ms(1), notice(Severity::Warning, "w")),
            vec![Post::New(shown(1, Severity::Warning, "w"))]
        );
        b.alert(t + ms(2), notice(Severity::Warning, "w2"));
        // The warning's pending update goes out before the critical alert's own notification.
        assert_eq!(
            b.alert(t + ms(3), notice(Severity::Critical, "c")),
            vec![
                Post::Replace(shown(2, Severity::Warning, "w2")),
                Post::New(shown(1, Severity::Critical, "c")),
            ]
        );
    }

    #[test]
    fn a_lesser_alert_adds_to_the_count_but_does_not_hide_the_severe_one() {
        let mut b = Batcher::new(WINDOW);
        let t = Instant::now();
        b.alert(t, notice(Severity::Critical, "c"));
        b.alert(t + ms(1), notice(Severity::Warning, "w"));
        b.alert(t + ms(2), notice(Severity::Info, "i"));
        assert_eq!(
            b.tick(t + WINDOW),
            Some(Post::Replace(shown(3, Severity::Critical, "c")))
        );
    }

    #[test]
    fn a_withheld_summary_stays_withheld() {
        let mut b = Batcher::new(WINDOW);
        let t = Instant::now();
        let withheld = Notice {
            severity: Severity::Warning,
            summary: None,
        };
        b.alert(t, withheld.clone());
        b.alert(t + ms(1), withheld);
        let Some(Post::Replace(s)) = b.tick(t + WINDOW) else {
            panic!("an update was due")
        };
        assert_eq!((s.count, s.summary), (2, None));
    }
}
