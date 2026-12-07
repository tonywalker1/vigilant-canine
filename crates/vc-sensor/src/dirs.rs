//! Locating a directory entry from its directory's handle. A handle resolves only while its directory exists
//! (`ESTALE` after; measured, and held there by `tests/fanotify_vm.rs`), so every path resolved is remembered, and a
//! handle that no longer resolves is located from memory if it can be.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;

use crate::fanotify::{DirEntry, FileHandle, Resolver};

/// What resolves handles: the kernel in the sensor, a stand-in in tests.
pub trait Resolve {
    fn resolve(&self, handle: &FileHandle) -> io::Result<PathBuf>;
}

impl Resolve for Resolver {
    fn resolve(&self, handle: &FileHandle) -> io::Result<PathBuf> {
        Resolver::resolve(self, handle)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Located {
    /// Resolved now, or remembered from when the directory still existed.
    Path(PathBuf),
    /// The directory is gone and was never resolved while it existed.
    Gone,
}

/// Directory paths, by handle. Bounded: when full it is cleared rather than evicted piecemeal, which costs only a
/// later fallback for directories deleted meanwhile.
#[derive(Debug)]
pub struct DirPaths {
    known: HashMap<FileHandle, PathBuf>,
    capacity: usize,
}

impl DirPaths {
    pub fn new(capacity: usize) -> Self {
        DirPaths {
            known: HashMap::new(),
            capacity,
        }
    }

    /// The entry's full path. A live resolution wins over memory, because a directory may have been renamed since.
    pub fn locate(&mut self, resolver: &impl Resolve, entry: &DirEntry) -> Located {
        let dir = match resolver.resolve(&entry.dir) {
            Ok(dir) => {
                if self.known.len() >= self.capacity && !self.known.contains_key(&entry.dir) {
                    self.known.clear();
                }
                self.known.insert(entry.dir.clone(), dir.clone());
                dir
            }
            Err(_) => match self.known.get(&entry.dir) {
                Some(dir) => dir.clone(),
                None => return Located::Gone,
            },
        };
        Located::Path(dir.join(entry.name.as_os_str()))
    }

    pub fn len(&self) -> usize {
        self.known.len()
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fanotify::{EntryName, Fsid};
    use std::cell::RefCell;

    /// Resolves the handles it is told about, until told they are gone.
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

    fn entry(handle: &[u8], name: &[u8]) -> DirEntry {
        DirEntry {
            fsid: Fsid([0, 0]),
            dir: FileHandle::new(1, handle).unwrap(),
            name: EntryName::new(name).unwrap(),
        }
    }

    #[test]
    fn a_live_directory_resolves() {
        let k = Kernel(RefCell::new(HashMap::from([(
            FileHandle::new(1, b"D").unwrap(),
            PathBuf::from("/etc"),
        )])));
        let mut dirs = DirPaths::new(8);
        assert_eq!(
            dirs.locate(&k, &entry(b"D", b"passwd")),
            Located::Path("/etc/passwd".into())
        );
    }

    #[test]
    fn a_deleted_directory_is_located_from_memory() {
        let k = Kernel(RefCell::new(HashMap::from([(
            FileHandle::new(1, b"D").unwrap(),
            PathBuf::from("/w/d"),
        )])));
        let mut dirs = DirPaths::new(8);
        dirs.locate(&k, &entry(b"D", b"f"));
        k.0.borrow_mut().clear();
        assert_eq!(dirs.locate(&k, &entry(b"D", b"g")), Located::Path("/w/d/g".into()));
    }

    #[test]
    fn a_directory_never_seen_alive_is_gone() {
        let k = Kernel(RefCell::new(HashMap::new()));
        assert_eq!(DirPaths::new(8).locate(&k, &entry(b"D", b"f")), Located::Gone);
    }

    #[test]
    fn a_renamed_directory_is_located_where_it_is_now() {
        let h = FileHandle::new(1, b"D").unwrap();
        let k = Kernel(RefCell::new(HashMap::from([(h.clone(), PathBuf::from("/w/old"))])));
        let mut dirs = DirPaths::new(8);
        dirs.locate(&k, &entry(b"D", b"f"));
        k.0.borrow_mut().insert(h, PathBuf::from("/w/new"));
        assert_eq!(dirs.locate(&k, &entry(b"D", b"f")), Located::Path("/w/new/f".into()));
    }

    #[test]
    fn memory_is_bounded() {
        let k = Kernel(RefCell::new(
            (0..10u8)
                .map(|i| (FileHandle::new(1, &[i]).unwrap(), PathBuf::from("/x")))
                .collect(),
        ));
        let mut dirs = DirPaths::new(4);
        for i in 0..10u8 {
            dirs.locate(&k, &entry(&[i], b"f"));
            assert!(dirs.len() <= 4);
        }
    }
}
