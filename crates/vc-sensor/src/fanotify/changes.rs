//! What a parsed event means to the sensor: a closed set of changes to directory entries.
//!
//! One kernel event can carry several bits (the kernel merges queued events on the same object, and did so
//! differently from run to run in the step 0 measurement), so one event becomes zero or more changes, in a fixed order:
//! created, modified, written, attributes, deleted. A rename arrives as one `FAN_RENAME` event with both ends.

use super::parse::{DirEntry, EntryRole, Event, EventMask, Info};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Object {
    File,
    Directory,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChangeKind {
    Created,
    /// `FAN_MODIFY`: content was written.
    Modified,
    /// `FAN_CLOSE_WRITE`: a file opened for writing was closed; the point at which its content is worth checking.
    Written,
    AttributesChanged,
    Deleted,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Change {
    Entry {
        kind: ChangeKind,
        object: Object,
        entry: DirEntry,
    },
    Renamed {
        object: Object,
        from: DirEntry,
        to: DirEntry,
    },
    /// The kernel's queue overflowed and events were lost: everything watched must be re-verified.
    Overflow,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ChangeError {
    /// The event has bits that need an entry record and carries none.
    MissingEntry { mask: u64 },
    /// A rename without both its old and its new entry.
    IncompleteRename,
}

/// The bits the sensor asks for and acts on, in the order their changes are emitted.
const ENTRY_KINDS: [(u64, ChangeKind); 5] = [
    (EventMask::CREATE, ChangeKind::Created),
    (EventMask::MODIFY, ChangeKind::Modified),
    (EventMask::CLOSE_WRITE, ChangeKind::Written),
    (EventMask::ATTRIB, ChangeKind::AttributesChanged),
    (EventMask::DELETE, ChangeKind::Deleted),
];

pub fn changes(event: &Event) -> Result<Vec<Change>, ChangeError> {
    let mask = event.mask;
    if mask.has(EventMask::Q_OVERFLOW) {
        return Ok(vec![Change::Overflow]);
    }
    let object = if mask.has(EventMask::ONDIR) {
        Object::Directory
    } else {
        Object::File
    };
    let entry = |want: EntryRole| {
        event.infos.iter().find_map(|i| match i {
            Info::Entry { role, entry } if *role == want => Some(entry.clone()),
            _ => None,
        })
    };

    let mut out = Vec::new();
    let kinds: Vec<ChangeKind> = ENTRY_KINDS
        .iter()
        .filter(|(bit, _)| mask.has(*bit))
        .map(|(_, k)| *k)
        .collect();
    if !kinds.is_empty() {
        let subject = entry(EntryRole::Subject).ok_or(ChangeError::MissingEntry { mask: mask.bits() })?;
        out.extend(kinds.into_iter().map(|kind| Change::Entry {
            kind,
            object,
            entry: subject.clone(),
        }));
    }
    if mask.has(EventMask::RENAME) {
        let (from, to) = entry(EntryRole::RenamedFrom)
            .zip(entry(EntryRole::RenamedTo))
            .ok_or(ChangeError::IncompleteRename)?;
        out.push(Change::Renamed { object, from, to });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::parse::build::{event, fid_record};
    use super::super::parse::events;
    use super::*;

    fn one(buf: &[u8]) -> Event {
        events(buf).next().unwrap().unwrap()
    }

    fn kinds(changes: &[Change]) -> Vec<(ChangeKind, Object)> {
        changes
            .iter()
            .map(|c| match c {
                Change::Entry { kind, object, .. } => (*kind, *object),
                other => panic!("unexpected {other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_merged_event_becomes_its_changes_in_order() {
        let buf = event(
            EventMask::CLOSE_WRITE | EventMask::MODIFY | EventMask::CREATE,
            1,
            &[fid_record(2, [0, 0], b"H", Some(b"f"))],
        );
        let got = changes(&one(&buf)).unwrap();
        assert_eq!(
            kinds(&got),
            vec![
                (ChangeKind::Created, Object::File),
                (ChangeKind::Modified, Object::File),
                (ChangeKind::Written, Object::File)
            ]
        );
    }

    #[test]
    fn ondir_marks_a_directory() {
        let buf = event(
            EventMask::DELETE | EventMask::ONDIR,
            1,
            &[fid_record(2, [0, 0], b"H", Some(b"d"))],
        );
        assert_eq!(
            kinds(&changes(&one(&buf)).unwrap()),
            vec![(ChangeKind::Deleted, Object::Directory)]
        );
    }

    #[test]
    fn a_rename_needs_both_ends() {
        let both = event(
            EventMask::RENAME,
            1,
            &[
                fid_record(10, [0, 0], b"A", Some(b"old")),
                fid_record(12, [0, 0], b"B", Some(b"new")),
            ],
        );
        assert!(matches!(
            changes(&one(&both)).unwrap()[..],
            [Change::Renamed {
                object: Object::File,
                ..
            }]
        ));

        let half = event(EventMask::RENAME, 1, &[fid_record(10, [0, 0], b"A", Some(b"old"))]);
        assert_eq!(changes(&one(&half)), Err(ChangeError::IncompleteRename));
    }

    #[test]
    fn an_entry_event_without_its_entry_is_an_error() {
        let buf = event(EventMask::CREATE, 1, &[fid_record(3, [0, 0], b"H", None)]);
        assert_eq!(
            changes(&one(&buf)),
            Err(ChangeError::MissingEntry {
                mask: EventMask::CREATE
            })
        );
    }

    #[test]
    fn overflow_is_its_own_change() {
        let buf = event(EventMask::Q_OVERFLOW, 0, &[]);
        assert_eq!(changes(&one(&buf)).unwrap(), vec![Change::Overflow]);
    }
}
