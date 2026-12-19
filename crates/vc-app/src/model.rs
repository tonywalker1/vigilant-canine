//! What the app says about the alerts, worked out apart from GTK, so that it is tested without a display.
//!
//! The text a broker sends — a summary, a path — is shown as it is, never as markup: the widgets that show it have
//! markup turned off, and nothing here builds markup from it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use gtk::glib;
use vc_api::{Health, LIST_LIMIT, Severity, WireAlert, WireGap, WireHealth};
use vc_proto::Category;

/// A severity as the app shows it. A name this build does not know, from a newer broker, is shown as it came and
/// ranked as a warning, so it is neither hidden nor made to look worse than the broker may mean.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Level {
    pub rank: Severity,
    pub label: String,
    pub icon: &'static str,
    /// A libadwaita style class, or none for information.
    pub class: Option<&'static str>,
}

pub fn level(severity: &str) -> Level {
    let (rank, label) = match Severity::parse(severity) {
        Some(s) => (s, None),
        None => (Severity::Warning, Some(severity.to_owned())),
    };
    let (default, icon, class) = match rank {
        Severity::Info => ("Information", "dialog-information-symbolic", None),
        Severity::Warning => ("Warning", "dialog-warning-symbolic", Some("warning")),
        Severity::Critical => ("Critical", "dialog-error-symbolic", Some("error")),
    };
    Level {
        rank,
        label: label.unwrap_or_else(|| default.to_owned()),
        icon,
        class,
    }
}

/// The alerts that still need attention, and the ones already acknowledged, each in the broker's order, newest first.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Split {
    pub attention: Vec<WireAlert>,
    pub earlier: Vec<WireAlert>,
}

pub fn split(alerts: Vec<WireAlert>) -> Split {
    let (earlier, attention) = alerts.into_iter().partition(|a| a.acknowledged);
    Split { attention, earlier }
}

/// The answer at the top of the window.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Headline {
    pub text: String,
    /// What the answer leaves unsaid, if anything.
    pub detail: Option<String>,
    pub icon: &'static str,
    pub class: &'static str,
}

/// Whether anything needs attention. Only a computer that is being watched can be said to have nothing that does: if
/// it is not, that is the answer, whatever the alerts.
pub fn headline(attention: &[WireAlert], health: &WireHealth) -> Headline {
    let worst = attention.iter().map(|a| level(&a.severity)).max_by_key(|l| l.rank);
    let count = match attention.len() {
        0 => "No alerts need attention".to_owned(),
        1 => "1 alert needs attention".to_owned(),
        // The broker sends no more than this, so there may be more.
        n if n >= LIST_LIMIT as usize => format!("{n} or more alerts need attention"),
        n => format!("{n} alerts need attention"),
    };
    match (Health::parse(&health.state), worst) {
        (Some(Health::Watching), None) => Headline {
            text: count,
            detail: None,
            icon: "security-high-symbolic",
            class: "success",
        },
        (Some(Health::Watching), Some(worst)) => Headline {
            text: count,
            detail: None,
            icon: worst.icon,
            class: worst.class.unwrap_or("accent"),
        },
        (Some(Health::Partly), None) => Headline {
            text: "Some places are not being watched".to_owned(),
            detail: Some("Changes there go unnoticed. No alerts from the others need attention.".to_owned()),
            icon: "dialog-warning-symbolic",
            class: "warning",
        },
        (Some(Health::Partly), Some(worst)) => Headline {
            text: count,
            detail: Some("Some places are not being watched, so changes there go unnoticed.".to_owned()),
            icon: worst.icon,
            class: worst.class.unwrap_or("warning"),
        },
        // A state this build does not know cannot be called well.
        (Some(Health::NotWatching) | None, _) => Headline {
            text: "Files are not being watched".to_owned(),
            detail: Some(match attention.is_empty() {
                true => "Changes to this computer's files go unnoticed until they are.".to_owned(),
                false => format!("Changes to this computer's files go unnoticed until they are. {count}."),
            }),
            icon: "dialog-error-symbolic",
            class: "error",
        },
    }
}

/// The places that are not watched, as a title and a line under it for each; with a last one for those the broker
/// could not name, and one for the sensor when it is not there to name any.
pub fn gaps(health: &WireHealth) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = health
        .gaps
        .iter()
        .map(|WireGap { path: p, reason }| (path(p).unwrap_or_default(), reason.clone()))
        .collect();
    let unnamed = (health.unwatched as usize).saturating_sub(rows.len());
    if unnamed > 0 {
        rows.push((format!("{unnamed} more"), "The sensor's log names them".to_owned()));
    }
    if rows.is_empty() && Health::parse(&health.state) != Some(Health::Watching) {
        rows.push((
            "Every place".to_owned(),
            "The part of Vigilant Canine that watches files is not running".to_owned(),
        ));
    }
    rows
}

/// When an alert was raised, in local time. The broker writes UTC in ISO 8601; anything else is shown as it came.
pub fn when(created_at: &str) -> String {
    glib::DateTime::from_iso8601(created_at, None)
        .and_then(|t| t.to_local())
        .and_then(|t| t.format("%-d %b %Y, %H:%M:%S"))
        .map(String::from)
        .unwrap_or_else(|_| created_at.to_owned())
}

/// The line under an alert's summary in the list.
pub fn subtitle(alert: &WireAlert) -> String {
    format!("{} · {}", level(&alert.severity).label, when(&alert.created_at))
}

/// The file an alert is about, or none if the broker could not locate it. A path that is not UTF-8, or that holds a
/// control character, is shown quoted and escaped, as the broker writes it in the summary; any other is shown as it is.
pub fn path(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    match std::str::from_utf8(bytes) {
        Ok(s) if !s.chars().any(char::is_control) => Some(s.to_owned()),
        _ => Some(format!("{:?}", OsStr::from_bytes(bytes))),
    }
}

/// What a person should do about an alert of this category, or none for a category this build does not know.
pub fn advice(category: &str) -> Option<&'static str> {
    match Category::parse(category)? {
        Category::FileIntegrity => Some(
            "If nobody installed or updated software, or changed this computer's settings, at about this time, ask \
             whoever looks after it to check this change before acknowledging it.",
        ),
        Category::Monitoring => Some(
            "If this computer was just updated or restarted, this may pass by itself. If it does not, or nobody did \
             either, ask whoever looks after it to find out why.",
        ),
    }
}

/// The host name as people say it: its first label.
pub fn short_host(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: i64, severity: &str, acknowledged: bool) -> WireAlert {
        WireAlert {
            id,
            severity: severity.into(),
            category: "file_integrity".into(),
            source: "fanotify".into(),
            path: b"/etc/passwd".to_vec(),
            summary: format!("alert {id}"),
            acknowledged,
            created_at: "2026-12-16T10:42:07.123Z".into(),
        }
    }

    #[test]
    fn acknowledged_alerts_go_below_and_order_is_kept() {
        let s = split(vec![
            alert(4, "info", false),
            alert(3, "warning", true),
            alert(2, "critical", false),
            alert(1, "info", true),
        ]);
        let ids = |v: &[WireAlert]| v.iter().map(|a| a.id).collect::<Vec<_>>();
        assert_eq!(ids(&s.attention), [4, 2]);
        assert_eq!(ids(&s.earlier), [3, 1]);
    }

    fn health(state: &str, gaps: &[(&str, &str)]) -> WireHealth {
        WireHealth {
            state: state.into(),
            unwatched: gaps.len().try_into().unwrap(),
            gaps: gaps
                .iter()
                .map(|(p, r)| WireGap {
                    path: p.as_bytes().to_vec(),
                    reason: (*r).into(),
                })
                .collect(),
        }
    }

    fn watched(attention: &[WireAlert]) -> Headline {
        headline(attention, &health("watching", &[]))
    }

    #[test]
    fn the_headline_counts_and_takes_the_worst_severity() {
        assert_eq!(watched(&[]).text, "No alerts need attention");
        assert_eq!((watched(&[]).class, watched(&[]).detail), ("success", None));
        let one = watched(&[alert(1, "info", false)]);
        assert_eq!((one.text.as_str(), one.class), ("1 alert needs attention", "accent"));
        let worst = watched(&[
            alert(1, "info", false),
            alert(2, "critical", false),
            alert(3, "warning", false),
        ]);
        assert_eq!(worst.text, "3 alerts need attention");
        assert_eq!((worst.icon, worst.class), ("dialog-error-symbolic", "error"));
    }

    #[test]
    fn nothing_is_called_well_unless_everything_is_watched() {
        let alerts = [alert(1, "info", false)];
        for state in ["partly", "not_watching", "something new"] {
            for attention in [&[][..], &alerts] {
                let h = headline(attention, &health(state, &[]));
                assert!(h.class != "success" && h.detail.is_some(), "{state}: {h:?}");
                assert_ne!(h.text, "No alerts need attention", "{state}");
            }
        }
        let h = headline(&alerts, &health("not_watching", &[]));
        assert_eq!(h.text, "Files are not being watched");
        assert!(h.detail.unwrap().contains("1 alert needs attention"));
    }

    #[test]
    fn a_full_list_is_not_given_as_the_whole_count() {
        let many: Vec<_> = (0..i64::from(LIST_LIMIT)).map(|i| alert(i, "info", false)).collect();
        assert_eq!(watched(&many).text, "1000 or more alerts need attention");
    }

    #[test]
    fn every_unwatched_place_is_accounted_for() {
        assert_eq!(gaps(&health("watching", &[])), []);
        let mut some = health("partly", &[("/home", "why")]);
        assert_eq!(gaps(&some), [("/home".into(), "why".into())]);
        some.unwatched = 4;
        assert_eq!(gaps(&some)[1].0, "3 more");
        assert_eq!(gaps(&health("not_watching", &[]))[0].0, "Every place");
    }

    #[test]
    fn an_unknown_severity_is_shown_by_name_and_ranked_a_warning() {
        let l = level("catastrophic");
        assert_eq!(
            (l.rank, l.label.as_str(), l.class),
            (Severity::Warning, "catastrophic", Some("warning"))
        );
        let h = watched(&[alert(1, "info", false), alert(2, "catastrophic", false)]);
        assert_eq!(h.class, "warning");
    }

    #[test]
    fn times_are_shown_in_local_time_and_bad_ones_as_they_came() {
        let t = glib::DateTime::from_iso8601("2026-12-16T10:42:07.123Z", None).unwrap();
        let local = t.to_local().unwrap().format("%-d %b %Y, %H:%M:%S").unwrap();
        assert_eq!(when("2026-12-16T10:42:07.123Z"), local.as_str());
        assert!(when("2026-12-16T10:42:07.123Z").contains("2026"));
        assert_eq!(when("yesterday"), "yesterday");
    }

    #[test]
    fn paths_are_shown_plainly_unless_they_need_escaping() {
        assert_eq!(path(b""), None);
        assert_eq!(path(b"/etc/passwd").as_deref(), Some("/etc/passwd"));
        assert_eq!(path("/home/é <b>&".as_bytes()).as_deref(), Some("/home/é <b>&"));
        assert_eq!(path(b"/tmp/a\nb").as_deref(), Some(r#""/tmp/a\nb""#));
        assert_eq!(path(b"/tmp/\xff").as_deref(), Some(r#""/tmp/\xFF""#));
    }

    #[test]
    fn every_category_has_advice() {
        for c in Category::ALL {
            assert!(advice(c.as_str()).is_some(), "{c:?}");
        }
        assert_eq!(advice("something new"), None);
    }

    #[test]
    fn hosts_are_named_by_their_first_label() {
        assert_eq!(short_host("dev-sys.example.arpa"), "dev-sys");
        assert_eq!(short_host("pi"), "pi");
    }
}
