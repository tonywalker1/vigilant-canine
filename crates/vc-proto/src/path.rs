//! Paths and path components as Linux has them: bytes, not necessarily UTF-8.

use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// `PATH_MAX`, including the terminating NUL the kernel counts.
const PATH_MAX: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathError {
    Empty,
    NotAbsolute,
    Nul,
    TooLong(usize),
    /// A component holding `/`.
    Slash,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for PathError {}

/// An absolute path without NUL, shorter than `PATH_MAX`. Checked whenever one is made, decoding included.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct RawPath(Vec<u8>);

impl RawPath {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, PathError> {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return Err(PathError::Empty);
        }
        if bytes[0] != b'/' {
            return Err(PathError::NotAbsolute);
        }
        if bytes.contains(&0) {
            return Err(PathError::Nul);
        }
        if bytes.len() >= PATH_MAX {
            return Err(PathError::TooLong(bytes.len()));
        }
        Ok(RawPath(bytes))
    }

    pub fn as_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.0))
    }
}

impl TryFrom<Vec<u8>> for RawPath {
    type Error = PathError;
    fn try_from(bytes: Vec<u8>) -> Result<Self, PathError> {
        RawPath::new(bytes)
    }
}

impl From<RawPath> for Vec<u8> {
    fn from(p: RawPath) -> Vec<u8> {
        p.0
    }
}

impl fmt::Debug for RawPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_path())
    }
}

/// One path component: non-empty, without `/` or NUL.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct Component(Vec<u8>);

impl Component {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, PathError> {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return Err(PathError::Empty);
        }
        if bytes.contains(&0) {
            return Err(PathError::Nul);
        }
        if bytes.contains(&b'/') {
            return Err(PathError::Slash);
        }
        Ok(Component(bytes))
    }

    pub fn as_os_str(&self) -> &OsStr {
        OsStr::from_bytes(&self.0)
    }
}

impl TryFrom<Vec<u8>> for Component {
    type Error = PathError;
    fn try_from(bytes: Vec<u8>) -> Result<Self, PathError> {
        Component::new(bytes)
    }
}

impl From<Component> for Vec<u8> {
    fn from(c: Component) -> Vec<u8> {
        c.0
    }
}

impl fmt::Debug for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_os_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_raw_path_is_absolute_without_nul_and_bounded() {
        assert!(RawPath::new(b"/etc/passwd".to_vec()).is_ok());
        assert!(RawPath::new(vec![b'/', 0xff, 0xfe]).is_ok(), "bytes, not UTF-8");
        assert_eq!(RawPath::new(b"".to_vec()), Err(PathError::Empty));
        assert_eq!(RawPath::new(b"etc".to_vec()), Err(PathError::NotAbsolute));
        assert_eq!(RawPath::new(b"/a\0b".to_vec()), Err(PathError::Nul));
        let mut long = vec![b'/'];
        long.resize(PATH_MAX, b'a');
        assert_eq!(RawPath::new(long), Err(PathError::TooLong(PATH_MAX)));
    }

    #[test]
    fn a_component_is_one_name() {
        assert!(Component::new(b"f".to_vec()).is_ok());
        assert_eq!(Component::new(b"".to_vec()), Err(PathError::Empty));
        assert_eq!(Component::new(b"a/b".to_vec()), Err(PathError::Slash));
        assert_eq!(Component::new(b"a\0".to_vec()), Err(PathError::Nul));
    }
}
