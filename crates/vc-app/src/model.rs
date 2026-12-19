//! What the app says about the alerts, worked out apart from GTK, so that it is tested without a display.
//!
//! The text a broker sends — a summary, a path — is shown as it is, never as markup: the widgets that show it have
//! markup turned off, and nothing here builds markup from it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use gtk::glib;
use vc_api::{Severity, WireAlert};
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
    pub icon: &'static str,
    pub class: &'static str,
}

pub fn headline(attention: &[WireAlert]) -> Headline {
    let Some(worst) = attention.iter().map(|a| level(&a.severity)).max_by_key(|l| l.rank) else {
        return Headline {
            text: "No alerts need attention".to_owned(),
            icon: "security-high-symbolic",
            class: "success",
        };
    };
    let text = match attention.len() {
        1 => "1 alert needs attention".to_owned(),
        n => format!("{n} alerts need attention"),
    };
    Headline {
        text,
        icon: worst.icon,
        class: worst.class.unwrap_or("accent"),
    }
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

    #[test]
    fn the_headline_counts_and_takes_the_worst_severity() {
        assert_eq!(headline(&[]).text, "No alerts need attention");
        assert_eq!(headline(&[]).class, "success");
        let one = headline(&[alert(1, "info", false)]);
        assert_eq!((one.text.as_str(), one.class), ("1 alert needs attention", "accent"));
        let worst = headline(&[
            alert(1, "info", false),
            alert(2, "critical", false),
            alert(3, "warning", false),
        ]);
        assert_eq!(worst.text, "3 alerts need attention");
        assert_eq!((worst.icon, worst.class), ("dialog-error-symbolic", "error"));
    }

    #[test]
    fn an_unknown_severity_is_shown_by_name_and_ranked_a_warning() {
        let l = level("catastrophic");
        assert_eq!(
            (l.rank, l.label.as_str(), l.class),
            (Severity::Warning, "catastrophic", Some("warning"))
        );
        let h = headline(&[alert(1, "info", false), alert(2, "catastrophic", false)]);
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
