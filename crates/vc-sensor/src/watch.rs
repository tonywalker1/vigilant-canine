//! The paths whose changes leave the sensor (decided 2026-12-07: filter in the sensor). Everything else on a marked
//! filesystem is dropped here, so a busy `/home` does not flood the broker, and the list comes from root-owned
//! configuration, so filtering parses nothing an attacker writes.

use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub enum WatchError {
    NotAbsolute(PathBuf),
    /// `..` would make the prefix test meaningless: `/etc/../home` is not under `/etc`.
    ParentComponent(PathBuf),
    Io(PathBuf, io::Error),
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WatchError::NotAbsolute(p) => write!(f, "watched path {} is not absolute", p.display()),
            WatchError::ParentComponent(p) => write!(f, "watched path {} contains '..'", p.display()),
            WatchError::Io(p, e) => write!(f, "watched path {}: {e}", p.display()),
        }
    }
}

impl std::error::Error for WatchError {}

/// One watched path: absolute, normalised, and canonical as far as it exists. The kernel reports real paths, so a
/// path configured through a symlink (on merged-/usr Debian, `/bin` is one) would otherwise never match. The part that
/// does not exist yet is kept as written, so a persistence directory created later still matches.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WatchedPath {
    path: PathBuf,
    /// The longest part of `path` that existed when it was configured: the filesystem to mark.
    existing: PathBuf,
}

impl WatchedPath {
    pub fn new(configured: &Path) -> Result<Self, WatchError> {
        if !configured.is_absolute() {
            return Err(WatchError::NotAbsolute(configured.to_owned()));
        }
        let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
        for c in configured.components() {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(s) => parts.push(s),
                Component::ParentDir => return Err(WatchError::ParentComponent(configured.to_owned())),
                Component::Prefix(_) => unreachable!("no path prefixes on Unix"),
            }
        }
        // Canonicalise the longest prefix that exists, and keep the rest as written.
        for split in (0..=parts.len()).rev() {
            let head: PathBuf = std::iter::once(std::ffi::OsStr::new("/"))
                .chain(parts[..split].iter().copied())
                .collect();
            match std::fs::canonicalize(&head) {
                Ok(real) => {
                    let path = parts[split..].iter().fold(real.clone(), |p, s| p.join(s));
                    return Ok(WatchedPath { path, existing: real });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(WatchError::Io(head, e)),
            }
        }
        unreachable!("/ always exists")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn existing(&self) -> &Path {
        &self.existing
    }

    /// Component-wise: `/etc` covers `/etc` and `/etc/x`, not `/etcx`.
    pub fn covers(&self, p: &Path) -> bool {
        p.starts_with(&self.path)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct WatchSet(Vec<WatchedPath>);

impl WatchSet {
    pub fn new<P: AsRef<Path>>(configured: impl IntoIterator<Item = P>) -> Result<Self, WatchError> {
        let mut set = Vec::new();
        for p in configured {
            let w = WatchedPath::new(p.as_ref())?;
            if !set.contains(&w) {
                set.push(w);
            }
        }
        Ok(WatchSet(set))
    }

    pub fn covers(&self, p: &Path) -> bool {
        self.0.iter().any(|w| w.covers(p))
    }

    pub fn iter(&self) -> impl Iterator<Item = &WatchedPath> {
        self.0.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(test: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vc-watch-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(d).unwrap()
    }

    #[test]
    fn coverage_is_by_component() {
        let w = WatchSet::new(["/etc"]).unwrap();
        assert!(w.covers(Path::new("/etc")));
        assert!(w.covers(Path::new("/etc/passwd")));
        assert!(!w.covers(Path::new("/etcx/passwd")));
        assert!(!w.covers(Path::new("/var/etc")));
        assert!(WatchSet::new(["/"]).unwrap().covers(Path::new("/anything/at/all")));
    }

    #[test]
    fn configured_paths_are_normalised() {
        let w = WatchedPath::new(Path::new("/etc//./ssh/")).unwrap();
        assert_eq!(w.path(), Path::new("/etc/ssh"));
    }

    #[test]
    fn relative_and_parent_paths_are_refused() {
        assert!(matches!(
            WatchedPath::new(Path::new("etc")),
            Err(WatchError::NotAbsolute(_))
        ));
        assert!(matches!(
            WatchedPath::new(Path::new("/etc/../home")),
            Err(WatchError::ParentComponent(_))
        ));
    }

    #[test]
    fn a_symlinked_prefix_is_watched_where_it_leads() {
        let d = temp("symlink");
        std::fs::create_dir(d.join("real")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        let w = WatchedPath::new(&d.join("link")).unwrap();
        assert_eq!(w.path(), d.join("real"));
        assert!(w.covers(&d.join("real/f")), "the kernel reports the real path");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_path_that_does_not_exist_yet_keeps_its_tail() {
        let d = temp("missing");
        std::fs::create_dir(d.join("real")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        let w = WatchedPath::new(&d.join("link/autostart/later")).unwrap();
        assert_eq!(w.existing(), d.join("real"));
        assert_eq!(w.path(), d.join("real/autostart/later"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn duplicates_collapse() {
        let w = WatchSet::new(["/etc", "/etc/", "/etc/."]).unwrap();
        assert_eq!(w.iter().count(), 1);
    }
}
