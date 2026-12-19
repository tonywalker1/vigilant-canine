//! Turning the kernel's changes into the messages the broker receives, and dropping those outside the watched paths
//! (decided 2026-12-07: filter in the sensor). The filesystem mark sees a whole filesystem; only the paths in the
//! configuration leave this process.
//!
//! When a change cannot be located, because its directory was removed before the sensor resolved it and was never
//! resolved earlier, the sensor cannot tell whether it was watched. It forwards it with the entry's name only: a
//! spurious change costs the broker a lookup, a missed one costs a detection.

use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;

use vc_proto::{Component, EntryChange, EventPath, FileChange, RawPath, SensorMessage};

use crate::dirs::{DirPaths, Located, Resolve};
use crate::fanotify::{Change, ChangeKind, DirEntry, Fsid, Object};
use crate::watch::WatchSet;

/// How many directory paths are remembered for locating changes in directories since removed.
const REMEMBERED_DIRS: usize = 65_536;

#[derive(Debug)]
pub struct Filter<R> {
    watch: WatchSet,
    /// One per marked filesystem, keyed by the fsid its events carry.
    resolvers: HashMap<Fsid, R>,
    dirs: DirPaths,
}

/// Whether a located end of a change is under a watched path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Coverage {
    Watched,
    Unwatched,
    /// Not located, so not known.
    Unknown,
}

/// The entry's name as the wire carries it. `EntryName` holds exactly `Component`'s invariant (non-empty, no `/` or
/// NUL), so the conversion cannot fail.
fn component(entry: &DirEntry) -> Component {
    Component::new(entry.name.as_os_str().as_bytes()).expect("an EntryName is a valid Component")
}

impl<R> Default for Filter<R> {
    /// Watches nothing until told what to.
    fn default() -> Self {
        Filter {
            watch: WatchSet::default(),
            resolvers: HashMap::new(),
            dirs: DirPaths::new(REMEMBERED_DIRS),
        }
    }
}

impl<R: Resolve> Filter<R> {
    /// Replaces the paths watched.
    pub fn watch(&mut self, watch: WatchSet) {
        self.watch = watch;
    }

    /// Whether directories on the filesystem `fsid` can be located.
    pub fn resolves(&self, fsid: Fsid) -> bool {
        self.resolvers.contains_key(&fsid)
    }

    pub fn resolve_with(&mut self, fsid: Fsid, resolver: R) {
        self.resolvers.insert(fsid, resolver);
    }

    /// The message for a change, or `None` if nothing about it is watched. A rename is sent if either end is, with
    /// both ends, so the broker sees where a watched file went or came from.
    pub fn message(&mut self, change: &Change) -> Option<SensorMessage> {
        let change = match change {
            Change::Overflow => return Some(SensorMessage::Overflow),
            Change::Entry { kind, object, entry } => {
                let (path, coverage) = self.locate(entry);
                if coverage == Coverage::Unwatched {
                    return None;
                }
                FileChange::Entry {
                    change: entry_change(*kind),
                    object: object_of(*object),
                    path,
                }
            }
            Change::Renamed { object, from, to } => {
                let ((from, f), (to, t)) = (self.locate(from), self.locate(to));
                if f == Coverage::Unwatched && t == Coverage::Unwatched {
                    return None;
                }
                FileChange::Renamed {
                    object: object_of(*object),
                    from,
                    to,
                }
            }
        };
        Some(SensorMessage::Change(change))
    }

    fn locate(&mut self, entry: &DirEntry) -> (EventPath, Coverage) {
        // A filesystem the sensor holds no resolver for is treated like a removed directory. Every marked filesystem
        // gets one, so this is not expected; nor is a resolved path at PATH_MAX, which `RawPath` refuses.
        let located = self.resolvers.get(&entry.fsid).map(|r| self.dirs.locate(r, entry));
        match located {
            Some(Located::Path(p)) => match RawPath::new(p.as_os_str().as_bytes()) {
                Ok(raw) => {
                    let coverage = if self.watch.covers(&p) {
                        Coverage::Watched
                    } else {
                        Coverage::Unwatched
                    };
                    (EventPath::Resolved(raw), coverage)
                }
                Err(_) => (EventPath::Unresolved { name: component(entry) }, Coverage::Unknown),
            },
            Some(Located::Gone) | None => (EventPath::Unresolved { name: component(entry) }, Coverage::Unknown),
        }
    }
}

fn entry_change(kind: ChangeKind) -> EntryChange {
    match kind {
        ChangeKind::Created => EntryChange::Created,
        ChangeKind::Modified => EntryChange::Modified,
        ChangeKind::Written => EntryChange::Written,
        ChangeKind::AttributesChanged => EntryChange::AttributesChanged,
        ChangeKind::Deleted => EntryChange::Deleted,
    }
}

fn object_of(object: Object) -> vc_proto::Object {
    match object {
        Object::File => vc_proto::Object::File,
        Object::Directory => vc_proto::Object::Directory,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fanotify::{EntryName, FileHandle};
    use crate::watch::ConfiguredPath;
    use std::cell::RefCell;
    use std::io;
    use std::path::{Path, PathBuf};

    const FS: Fsid = Fsid([1, 2]);

    /// Resolves the directories it is told about, until told they are gone.
    #[derive(Default)]
    struct Kernel(RefCell<HashMap<FileHandle, PathBuf>>);

    impl Resolve for Kernel {
        fn resolve(&self, handle: &FileHandle) -> io::Result<PathBuf> {
            self.0
                .borrow()
                .get(handle)
                .cloned()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
        }
    }

    /// A filter watching `/w/watched`, on one filesystem whose directories are `/w/watched`, `/w/watched/d`,
    /// `/w/watched-not` and `/w/other`, with handles named for their last component.
    fn filter() -> Filter<Kernel> {
        let kernel = Kernel::default();
        for dir in ["/w/watched", "/w/watched/d", "/w/watched-not", "/w/other"] {
            let name = Path::new(dir).file_name().unwrap().as_bytes();
            kernel.0.borrow_mut().insert(handle(name), PathBuf::from(dir));
        }
        watching(kernel)
    }

    fn watching(kernel: Kernel) -> Filter<Kernel> {
        let watched = ConfiguredPath::new(Path::new("/w/watched")).unwrap().locate().unwrap();
        let mut f = Filter::default();
        f.watch(WatchSet::new([watched]));
        f.resolve_with(FS, kernel);
        f
    }

    fn handle(dir: &[u8]) -> FileHandle {
        FileHandle::new(1, dir).unwrap()
    }

    fn entry(dir: &str, name: &str) -> DirEntry {
        DirEntry {
            fsid: FS,
            dir: handle(dir.as_bytes()),
            name: EntryName::new(name.as_bytes()).unwrap(),
        }
    }

    fn created(entry: DirEntry) -> Change {
        Change::Entry {
            kind: ChangeKind::Created,
            object: Object::File,
            entry,
        }
    }

    fn resolved(p: &str) -> EventPath {
        EventPath::Resolved(RawPath::new(p.as_bytes()).unwrap())
    }

    fn unresolved(name: &str) -> EventPath {
        EventPath::Unresolved {
            name: Component::new(name.as_bytes()).unwrap(),
        }
    }

    fn sent_path(msg: Option<SensorMessage>) -> Option<EventPath> {
        match msg? {
            SensorMessage::Change(FileChange::Entry { path, .. }) => Some(path),
            other => panic!("not an entry change: {other:?}"),
        }
    }

    #[test]
    fn a_change_under_a_watched_path_is_sent() {
        let mut f = filter();
        assert_eq!(
            sent_path(f.message(&created(entry("watched", "f")))),
            Some(resolved("/w/watched/f"))
        );
        assert_eq!(
            sent_path(f.message(&created(entry("d", "f")))),
            Some(resolved("/w/watched/d/f"))
        );
    }

    #[test]
    fn a_change_elsewhere_on_the_filesystem_is_dropped() {
        let mut f = filter();
        assert_eq!(f.message(&created(entry("other", "f"))), None);
        assert_eq!(
            f.message(&created(entry("watched-not", "f"))),
            None,
            "coverage is by component"
        );
    }

    #[test]
    fn the_watched_directory_itself_is_watched() {
        let kernel = Kernel::default();
        kernel.0.borrow_mut().insert(handle(b"w"), PathBuf::from("/w"));
        let mut f = watching(kernel);
        assert_eq!(
            sent_path(f.message(&created(entry("w", "watched")))),
            Some(resolved("/w/watched"))
        );
    }

    #[test]
    fn a_change_that_cannot_be_located_is_sent_by_name() {
        let mut f = filter();
        assert_eq!(
            sent_path(f.message(&created(entry("gone", "f")))),
            Some(unresolved("f"))
        );
        let elsewhere = DirEntry {
            fsid: Fsid([9, 9]),
            ..entry("watched", "f")
        };
        assert_eq!(
            sent_path(f.message(&created(elsewhere))),
            Some(unresolved("f")),
            "an unknown filesystem"
        );
    }

    #[test]
    fn a_rename_is_sent_if_either_end_is_watched() {
        let mut f = filter();
        let rename = |from, to| Change::Renamed {
            object: Object::File,
            from,
            to,
        };
        let out = FileChange::Renamed {
            object: vc_proto::Object::File,
            from: resolved("/w/watched/f"),
            to: resolved("/w/other/f"),
        };
        assert_eq!(
            f.message(&rename(entry("watched", "f"), entry("other", "f"))),
            Some(SensorMessage::Change(out))
        );
        let into = FileChange::Renamed {
            object: vc_proto::Object::File,
            from: resolved("/w/other/g"),
            to: resolved("/w/watched/g"),
        };
        assert_eq!(
            f.message(&rename(entry("other", "g"), entry("watched", "g"))),
            Some(SensorMessage::Change(into))
        );
        assert_eq!(f.message(&rename(entry("other", "h"), entry("watched-not", "h"))), None);
        assert!(
            f.message(&rename(entry("other", "i"), entry("gone", "i"))).is_some(),
            "one end unknown"
        );
    }

    #[test]
    fn an_overflow_is_always_sent() {
        assert_eq!(filter().message(&Change::Overflow), Some(SensorMessage::Overflow));
    }
}
