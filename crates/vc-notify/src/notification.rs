//! What a notification says, and the freedesktop notification server it is posted to.
//!
//! A notification has no actions (decided 2026-12-14): an alert is acknowledged in the app, where its whole context is
//! shown, never from a popup, where dismissing without reading becomes a habit. Clicking it opens the app, which the
//! notification names in its `desktop-entry` hint.

use std::collections::HashMap;

use vc_api::Severity;
use zbus::{Variant, proxy};

use crate::batch::Shown;

#[proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
pub trait Notifications {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: &HashMap<&str, Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    fn get_capabilities(&self) -> zbus::Result<Vec<String>>;
}

pub const APP_NAME: &str = "Vigilant Canine";

/// A notification ready to post.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Text {
    pub title: String,
    pub body: String,
    pub icon: &'static str,
    /// The specification's urgency: 0 low, 1 normal, 2 critical.
    pub urgency: u8,
}

/// The notification for `shown`. With `markup`, the server reads the body as markup, so the summary, which can hold
/// any file name, is escaped; without it, the server shows the body as it is.
pub fn render(shown: &Shown, markup: bool) -> Text {
    let (heading, icon, urgency) = match shown.severity {
        Severity::Info => ("Security notice", "dialog-information", 0),
        Severity::Warning => ("Security warning", "dialog-warning", 1),
        Severity::Critical => ("Critical security alert", "dialog-error", 2),
    };
    let title = match shown.count {
        1 => heading.to_owned(),
        n => format!("{heading} ({n} alerts)"),
    };
    let body = match (&shown.summary, shown.count) {
        (Some(summary), _) if markup => escape(summary),
        (Some(summary), _) => summary.clone(),
        (None, 1) => "An administrator can see what it was.".to_owned(),
        (None, _) => "An administrator can see what they were.".to_owned(),
    };
    Text {
        title,
        body,
        icon,
        urgency,
    }
}

/// Escapes text for the specification's body markup, a subset of XML, as `g_markup_escape_text` does.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(count: u32, severity: Severity, summary: Option<&str>) -> Shown {
        Shown {
            count,
            severity,
            summary: summary.map(str::to_owned),
        }
    }

    #[test]
    fn a_file_name_cannot_inject_markup() {
        let s = shown(1, Severity::Warning, Some(r#"Wrote "/home/u/<a href='x'>&.desktop""#));
        assert_eq!(
            render(&s, true).body,
            "Wrote &quot;/home/u/&lt;a href=&apos;x&apos;&gt;&amp;.desktop&quot;"
        );
        assert_eq!(render(&s, false).body, r#"Wrote "/home/u/<a href='x'>&.desktop""#);
    }

    #[test]
    fn severity_sets_the_heading_and_urgency() {
        let t = |sev| {
            let t = render(&shown(1, sev, Some("x")), true);
            (t.title, t.urgency)
        };
        assert_eq!(t(Severity::Info), ("Security notice".into(), 0));
        assert_eq!(t(Severity::Warning), ("Security warning".into(), 1));
        assert_eq!(t(Severity::Critical), ("Critical security alert".into(), 2));
    }

    #[test]
    fn a_batch_says_how_many() {
        let t = render(&shown(4, Severity::Warning, Some("Wrote x")), true);
        assert_eq!(
            (t.title.as_str(), t.body.as_str()),
            ("Security warning (4 alerts)", "Wrote x")
        );
    }

    #[test]
    fn a_withheld_alert_says_only_that_there_is_one() {
        assert_eq!(
            render(&shown(1, Severity::Warning, None), true).body,
            "An administrator can see what it was."
        );
        assert_eq!(
            render(&shown(3, Severity::Critical, None), true).body,
            "An administrator can see what they were."
        );
    }
}
