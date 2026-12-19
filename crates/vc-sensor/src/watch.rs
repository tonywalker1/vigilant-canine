//! The paths whose changes leave the sensor (decided 2026-12-07: filter in the sensor). Everything else on a marked
//! filesystem is dropped here, so a busy `/home` does not flood the broker, and the list comes from root-owned
//! configuration, so filtering parses nothing an attacker writes.

use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use vc_proto::{PathError, RawPath};

#[derive(Debug)]
pub enum WatchError {
    NotAbsolute(PathBuf),
    /// `..` would make the prefix test meaningless: `/etc/../home` is not under `/etc`.
    ParentComponent(PathBuf),
    NotAPath(PathBuf, PathError),
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WatchError::NotAbsolute(p) => write!(f, "watched path {} is not absolute", p.display()),
            WatchError::ParentComponent(p) => write!(f, "watched path {} contains '..'", p.display()),
            WatchError::NotAPath(p, e) => write!(f, "watched path {} cannot be one: {e}", p.display()),
        }
    }
}

impl std::error::Error for WatchError {}

/// A path as the configuration names it: absolute and normalised, whether or not anything is there.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfiguredPath(RawPath);

impl ConfiguredPath {
    pub fn new(configured: &Path) -> Result<Self, WatchError> {
        if !configured.is_absolute() {
            return Err(WatchError::NotAbsolute(configured.to_owned()));
        }
        let mut path = PathBuf::from("/");
        for c in configured.components() {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(s) => path.push(s),
                Component::ParentDir => return Err(WatchError::ParentComponent(configured.to_owned())),
                Component::Prefix(_) => unreachable!("no path prefixes on Unix"),
            }
        }
        RawPath::new(path.as_os_str().as_bytes())
            .map(ConfiguredPath)
            .map_err(|e| WatchError::NotAPath(configured.to_owned(), e))
    }

    pub fn raw(&self) -> &RawPath {
        &self.0
    }

    /// Where the path leads now. The answer changes as filesystems are mounted and symlinks made, so the sensor asks
    /// again whenever it may have.
    pub fn locate(&self) -> io::Result<WatchedPath> {
        // Canonicalise the longest prefix that exists, and keep the rest as written.
        let mut head = self.0.as_path();
        let mut tail = Vec::new();
        loop {
            match std::fs::canonicalize(head) {
                Ok(real) => {
                    let path = tail.iter().rev().fold(real.clone(), |p: PathBuf, s| p.join(s));
                    return Ok(WatchedPath { path, existing: real });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let (Some(parent), Some(name)) = (head.parent(), head.file_name()) else {
                        return Err(e);
                    };
                    tail.push(name);
                    head = parent;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// One watched path: absolute, normalised, and canonical as far as it exists. The kernel reports real paths, so a
/// path configured through a symlink (on merged-/usr Debian, `/bin` is one) would otherwise never match. The part that
/// does not exist yet is kept as written, so a persistence directory created later still matches.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WatchedPath {
    path: PathBuf,
    /// The longest part of `path` that existed when it was located: the filesystem to mark.
    existing: PathBuf,
}

impl WatchedPath {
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
    pub fn new(located: impl IntoIterator<Item = WatchedPath>) -> Self {
        let mut set = Vec::new();
        for w in located {
            if !set.contains(&w) {
                set.push(w);
            }
        }
        WatchSet(set)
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

    fn at(p: impl AsRef<Path>) -> WatchedPath {
        ConfiguredPath::new(p.as_ref()).unwrap().locate().unwrap()
    }

    fn set(paths: &[&str]) -> WatchSet {
        WatchSet::new(paths.iter().map(at))
    }

    fn temp(test: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vc-watch-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(d).unwrap()
    }

    #[test]
    fn coverage_is_by_component() {
        let w = set(&["/etc"]);
        assert!(w.covers(Path::new("/etc")));
        assert!(w.covers(Path::new("/etc/passwd")));
        assert!(!w.covers(Path::new("/etcx/passwd")));
        assert!(!w.covers(Path::new("/var/etc")));
        assert!(set(&["/"]).covers(Path::new("/anything/at/all")));
    }

    #[test]
    fn configured_paths_are_normalised() {
        let w = ConfiguredPath::new(Path::new("/etc//./ssh/")).unwrap();
        assert_eq!(w.raw().as_path(), Path::new("/etc/ssh"));
    }

    #[test]
    fn relative_and_parent_paths_are_refused() {
        assert!(matches!(
            ConfiguredPath::new(Path::new("etc")),
            Err(WatchError::NotAbsolute(_))
        ));
        assert!(matches!(
            ConfiguredPath::new(Path::new("/etc/../home")),
            Err(WatchError::ParentComponent(_))
        ));
    }

    #[test]
    fn a_symlinked_prefix_is_watched_where_it_leads() {
        let d = temp("symlink");
        std::fs::create_dir(d.join("real")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        let w = at(d.join("link"));
        assert_eq!(w.path(), d.join("real"));
        assert!(w.covers(&d.join("real/f")), "the kernel reports the real path");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_path_that_does_not_exist_yet_keeps_its_tail() {
        let d = temp("missing");
        std::fs::create_dir(d.join("real")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        let w = at(d.join("link/autostart/later"));
        assert_eq!(w.existing(), d.join("real"));
        assert_eq!(w.path(), d.join("real/autostart/later"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn duplicates_collapse() {
        let w = set(&["/etc", "/etc/", "/etc/."]);
        assert_eq!(w.iter().count(), 1);
    }

    #[test]
    fn where_a_path_leads_is_asked_anew_each_time() {
        let d = temp("again");
        let configured = ConfiguredPath::new(&d.join("config/autostart")).unwrap();
        assert_eq!(configured.locate().unwrap().existing(), d);
        std::fs::create_dir_all(d.join("elsewhere/autostart")).unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("config")).unwrap();
        assert_eq!(configured.locate().unwrap().path(), d.join("elsewhere/autostart"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_path_that_leads_nowhere_is_an_error_not_a_guess() {
        let d = temp("loop");
        std::os::unix::fs::symlink(d.join("loop"), d.join("loop")).unwrap();
        assert!(ConfiguredPath::new(&d.join("loop/x")).unwrap().locate().is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
