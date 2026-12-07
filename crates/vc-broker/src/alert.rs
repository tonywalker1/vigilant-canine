//! What the broker records and reports. In this first slice every change the sensor sends becomes one alert; rules,
//! deduplication and severity by path come with the rules engine (`docs/architecture.md`, "Order of work", step 2).

use std::path::Path;

use vc_proto::{EntryChange, EventPath, FileChange, Object, SensorMessage};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    FileIntegrity,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::FileIntegrity => "file_integrity",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Category::FileIntegrity].into_iter().find(|v| v.as_str() == s)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Fanotify,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Fanotify => "fanotify",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Source::Fanotify].into_iter().find(|v| v.as_str() == s)
    }
}

/// An alert before it is stored.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Alert {
    pub severity: Severity,
    pub category: Category,
    pub source: Source,
    /// The path as the kernel gave it: bytes, not necessarily UTF-8. `None` when the change could not be located.
    pub path: Option<Vec<u8>>,
    /// One line for a person to read. File names are chosen by whoever creates the file, so every path in it is
    /// quoted and escaped (`{:?}`): no control character or invalid UTF-8 reaches a terminal or a notification.
    pub summary: String,
}

impl Alert {
    /// The alert for a message from the sensor; `None` for one that is not an observation (`Hello`).
    pub fn from_sensor(msg: &SensorMessage) -> Option<Self> {
        let (path, summary) = match msg {
            SensorMessage::Hello { .. } => return None,
            SensorMessage::Overflow => (
                None,
                "The kernel dropped file events; every watched file needs checking".to_owned(),
            ),
            SensorMessage::Change(FileChange::Entry { change, object, path }) => {
                let (bytes, place) = describe(path);
                (bytes, format!("{}{} {place}", verb(*change), noun(*object)))
            }
            SensorMessage::Change(FileChange::Renamed { object, from, to }) => {
                let (bytes, from) = describe(from);
                let (_, to) = describe(to);
                (bytes, format!("Renamed{} {from} to {to}", noun(*object)))
            }
        };
        Some(Alert {
            severity: Severity::Warning,
            category: Category::FileIntegrity,
            source: Source::Fanotify,
            path,
            summary,
        })
    }
}

fn verb(change: EntryChange) -> &'static str {
    match change {
        EntryChange::Created => "Created",
        EntryChange::Modified => "Modified",
        EntryChange::Written => "Wrote",
        EntryChange::AttributesChanged => "Changed attributes of",
        EntryChange::Deleted => "Deleted",
    }
}

fn noun(object: Object) -> &'static str {
    match object {
        Object::File => "",
        Object::Directory => " directory",
    }
}

fn describe(path: &EventPath) -> (Option<Vec<u8>>, String) {
    match path {
        EventPath::Resolved(p) => (
            Some(p.as_path().as_os_str().as_encoded_bytes().to_vec()),
            format!("{:?}", p.as_path()),
        ),
        EventPath::Unresolved { name } => (
            None,
            format!("{:?} in a directory since removed", Path::new(name.as_os_str())),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vc_proto::{Component, RawPath};

    fn resolved(p: &[u8]) -> EventPath {
        EventPath::Resolved(RawPath::new(p.to_vec()).unwrap())
    }

    #[test]
    fn a_change_is_an_alert_with_its_path() {
        let a = Alert::from_sensor(&SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Written,
            object: Object::File,
            path: resolved(b"/etc/passwd"),
        }))
        .unwrap();
        assert_eq!(a.path.as_deref(), Some(&b"/etc/passwd"[..]));
        assert_eq!(a.summary, "Wrote \"/etc/passwd\"");
        assert_eq!(a.severity, Severity::Warning);
    }

    #[test]
    fn hostile_names_are_escaped_in_the_summary_and_kept_whole_in_the_path() {
        let raw = b"/home/u/.config/autostart/\x1b[2Jx\n\xff".to_vec();
        let a = Alert::from_sensor(&SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Created,
            object: Object::File,
            path: resolved(&raw),
        }))
        .unwrap();
        assert_eq!(a.path, Some(raw));
        assert!(!a.summary.chars().any(char::is_control), "{:?}", a.summary);
        assert!(a.summary.contains(r"\u{1b}[2Jx\n\xFF"), "{}", a.summary);
    }

    #[test]
    fn a_rename_and_an_unlocated_change_read_sensibly() {
        let a = Alert::from_sensor(&SensorMessage::Change(FileChange::Renamed {
            object: Object::Directory,
            from: resolved(b"/etc/a"),
            to: resolved(b"/tmp/a"),
        }))
        .unwrap();
        assert_eq!(a.summary, "Renamed directory \"/etc/a\" to \"/tmp/a\"");
        assert_eq!(a.path.as_deref(), Some(&b"/etc/a"[..]));
        let b = Alert::from_sensor(&SensorMessage::Change(FileChange::Entry {
            change: EntryChange::Deleted,
            object: Object::File,
            path: EventPath::Unresolved {
                name: Component::new(b"f".to_vec()).unwrap(),
            },
        }))
        .unwrap();
        assert_eq!(
            (b.path, b.summary.as_str()),
            (None, "Deleted \"f\" in a directory since removed")
        );
    }

    #[test]
    fn hello_is_not_an_alert() {
        assert_eq!(Alert::from_sensor(&SensorMessage::Hello { version: 1 }), None);
    }

    #[test]
    fn names_round_trip() {
        for s in [Severity::Info, Severity::Warning, Severity::Critical] {
            assert_eq!(Severity::parse(s.as_str()), Some(s));
        }
        assert_eq!(Category::parse("file_integrity"), Some(Category::FileIntegrity));
        assert_eq!(Source::parse("fanotify"), Some(Source::Fanotify));
        assert_eq!(Severity::parse("bogus"), None);
    }
}
