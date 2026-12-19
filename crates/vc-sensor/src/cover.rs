//! Watching what the configuration names, as far as it can be watched now, and saying plainly what cannot.
//!
//! One place that cannot be watched leaves the others watched: refusing to start over it, as the first sensor did, left
//! the host with nothing. And a place can come to be somewhere else while the sensor runs -- a home directory mounted
//! at login, a disk mounted late -- so [`cover`] is run again whenever the mounts change; a mark made once, at the start,
//! stayed on the empty directory underneath (both found in the review of 2026-12-18).

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use vc_proto::{Coverage, Gap};

use crate::fanotify::{Group, Resolver, fsid_of};
use crate::filter::Filter;
use crate::watch::{ConfiguredPath, WatchSet, WatchedPath};

/// Marks the filesystem of every place in `configured`, points `filter` at where each leads now, and returns what is
/// covered. Marking again what is already marked changes nothing.
pub fn cover(group: &Group, filter: &mut Filter<Resolver>, configured: &[ConfiguredPath]) -> Coverage {
    let mut watched = Vec::new();
    let mut gaps = Vec::new();
    for place in configured {
        let at = match place.locate() {
            Ok(at) => at,
            Err(e) => {
                gaps.push(gap(place, e.to_string()));
                continue;
            }
        };
        if let Err(reason) = mark(group, filter, &at) {
            gaps.push(gap(place, reason));
        }
        // Filtered for even when its filesystem took no mark: it may share one with a place that did.
        watched.push(at);
    }
    filter.watch(WatchSet::new(watched));
    Coverage::new(configured.len(), gaps)
}

fn gap(place: &ConfiguredPath, reason: String) -> Gap {
    Gap {
        path: place.raw().clone(),
        reason,
    }
}

fn mark(group: &Group, filter: &mut Filter<Resolver>, at: &WatchedPath) -> Result<(), String> {
    let existing = at.existing();
    group
        .mark_filesystem(existing)
        .map_err(|e| match e.error.raw_os_error() {
            // docs/architecture.md, "File integrity": the sensor is to mount the top level itself, and does not yet.
            Some(libc::EXDEV) => "it is in a btrfs subvolume, which cannot be watched yet".to_owned(),
            _ => format!("the kernel will not watch its filesystem: {}", e.error),
        })?;
    let fsid = fsid_of(existing).map_err(|e| format!("its filesystem cannot be identified: {e}"))?;
    if !filter.resolves(fsid) {
        // A watched path may be a file; the resolver needs a directory on the same filesystem.
        let dir = match existing.is_dir() {
            true => existing,
            false => existing.parent().unwrap_or(existing),
        };
        let resolver = Resolver::open(dir).map_err(|e| format!("{} cannot be opened: {e}", dir.display()))?;
        filter.resolve_with(fsid, resolver);
    }
    Ok(())
}

/// Wakes `poll` with `POLLPRI` when anything is mounted or unmounted in the sensor's mount namespace, to which the
/// host's mounts propagate (`proc_pid_mountinfo(5)`).
#[derive(Debug)]
pub struct Mounts(File);

impl Mounts {
    pub fn open() -> io::Result<Self> {
        File::open(Path::new("/proc/self/mountinfo")).map(Mounts)
    }
}

impl AsFd for Mounts {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
