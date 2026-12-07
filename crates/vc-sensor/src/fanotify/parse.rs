//! Parsing of what read(2) returns from a fanotify group created with `FAN_REPORT_DFID_NAME`.
//!
//! Pure and safe: every field is read with bounds-checked byte slices, so a malformed buffer is an error, never a
//! panic or an out-of-bounds read, and the parser is tested on buffers built by hand. Nothing here touches the kernel.
//!
//! Layout, from `include/uapi/linux/fanotify.h`:
//!
//! ```text
//! struct fanotify_event_metadata { u32 event_len; u8 vers; u8 reserved; u16 metadata_len;
//!                                  u64 mask; s32 fd; s32 pid; }                         24 bytes
//! struct fanotify_event_info_header { u8 info_type; u8 pad; u16 len; }                  4 bytes
//! struct fanotify_event_info_fid { header; __kernel_fsid_t fsid;                         s32[2]
//!                                  struct file_handle { u32 handle_bytes; s32 handle_type; u8 f_handle[]; }
//!                                  then, for the *_DFID_NAME types, a NUL-terminated name, padded to len }
//! ```

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;

const METADATA_LEN: usize = 24;
/// `FANOTIFY_METADATA_VERSION`, unchanged since Linux 4.20.
const METADATA_VERSION: u8 = 3;
const INFO_HEADER_LEN: usize = 4;
/// Header, fsid, then `handle_bytes` and `handle_type`.
const FID_FIXED_LEN: usize = INFO_HEADER_LEN + 8 + 8;
/// `MAX_HANDLE_SZ` in `include/linux/exportfs.h`.
pub const MAX_HANDLE_BYTES: usize = 128;

const INFO_TYPE_FID: u8 = 1;
const INFO_TYPE_DFID_NAME: u8 = 2;
const INFO_TYPE_DFID: u8 = 3;
const INFO_TYPE_OLD_DFID_NAME: u8 = 10;
const INFO_TYPE_NEW_DFID_NAME: u8 = 12;

/// The kernel's event bits, as delivered. Which of them the sensor acts on is decided in `changes`, not here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EventMask(u64);

impl EventMask {
    pub const MODIFY: u64 = 0x0000_0002;
    pub const ATTRIB: u64 = 0x0000_0004;
    pub const CLOSE_WRITE: u64 = 0x0000_0008;
    pub const CREATE: u64 = 0x0000_0100;
    pub const DELETE: u64 = 0x0000_0200;
    pub const Q_OVERFLOW: u64 = 0x0000_4000;
    pub const RENAME: u64 = 0x1000_0000;
    pub const ONDIR: u64 = 0x4000_0000;

    pub fn bits(self) -> u64 {
        self.0
    }

    pub fn has(self, bit: u64) -> bool {
        self.0 & bit != 0
    }
}

impl fmt::Debug for EventMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EventMask(0x{:x})", self.0)
    }
}

/// The filesystem id the kernel reports with each record (`__kernel_fsid_t`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Fsid(pub [i32; 2]);

/// An opaque file handle, as `name_to_handle_at` produces and `open_by_handle_at` consumes. Non-empty and no longer
/// than `MAX_HANDLE_SZ`, checked once here.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct FileHandle {
    handle_type: i32,
    bytes: Box<[u8]>,
}

impl FileHandle {
    pub fn new(handle_type: i32, bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.is_empty() || bytes.len() > MAX_HANDLE_BYTES {
            return Err(ParseError::HandleLength(bytes.len()));
        }
        Ok(FileHandle {
            handle_type,
            bytes: bytes.into(),
        })
    }

    pub fn handle_type(&self) -> i32 {
        self.handle_type
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// One component of a path, as the kernel names a directory entry: non-empty, without `/` or NUL. The kernel reports
/// `.` for an event on a directory itself.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct EntryName(Box<[u8]>);

impl EntryName {
    pub fn new(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.is_empty() || bytes.contains(&b'/') || bytes.contains(&0) {
            return Err(ParseError::BadName);
        }
        Ok(EntryName(bytes.into()))
    }

    pub fn as_os_str(&self) -> &OsStr {
        OsStr::from_bytes(&self.0)
    }
}

impl fmt::Debug for EntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_os_str())
    }
}

/// Which `*_DFID_NAME` record a directory entry came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryRole {
    /// `FAN_EVENT_INFO_TYPE_DFID_NAME`: the entry the event is about.
    Subject,
    /// `FAN_EVENT_INFO_TYPE_OLD_DFID_NAME`: where a renamed entry was.
    RenamedFrom,
    /// `FAN_EVENT_INFO_TYPE_NEW_DFID_NAME`: where a renamed entry is now.
    RenamedTo,
}

/// A directory, by handle, and the name of an entry in it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DirEntry {
    pub fsid: Fsid,
    pub dir: FileHandle,
    pub name: EntryName,
}

/// One information record of an event.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Info {
    Entry {
        role: EntryRole,
        entry: DirEntry,
    },
    /// `FAN_EVENT_INFO_TYPE_DFID` or `_FID`: an object by handle, without a name.
    Object {
        fsid: Fsid,
        handle: FileHandle,
    },
}

/// One event, structurally valid.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Event {
    pub mask: EventMask,
    pub pid: i32,
    pub infos: Vec<Info>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ParseError {
    /// Fewer bytes remain than a header or record says it needs. Ends iteration: nothing after it can be trusted.
    Truncated { need: usize, have: usize },
    /// `event_len` smaller than the metadata, or `metadata_len` outside it. Ends iteration.
    BadLength { event_len: usize, metadata_len: usize },
    /// A metadata version this parser does not know. Ends iteration.
    Version(u8),
    /// An info record whose length is shorter than its own fixed part, or runs past its event.
    InfoLength(usize),
    /// An info record of a type the group did not ask for.
    UnexpectedInfo(u8),
    /// A file handle that is empty, too long, or runs past its record.
    HandleLength(usize),
    /// A name record with no NUL terminator, or a name that is empty or holds `/`.
    BadName,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for ParseError {}

/// Iterates over the events in one read(2) buffer. A malformed event yields its error and iteration continues with the
/// next; a malformed framing (length or version) yields its error and ends iteration.
#[derive(Debug)]
pub struct Events<'a> {
    buf: &'a [u8],
    done: bool,
}

pub fn events(buf: &[u8]) -> Events<'_> {
    Events { buf, done: false }
}

impl Iterator for Events<'_> {
    type Item = Result<Event, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.buf.is_empty() {
            return None;
        }
        match frame(self.buf) {
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
            Ok((event_len, result)) => {
                self.buf = &self.buf[event_len..];
                Some(result)
            }
        }
    }
}

/// Splits one event off the front of `buf`: its total length, and the event or the error inside it.
fn frame(buf: &[u8]) -> Result<(usize, Result<Event, ParseError>), ParseError> {
    if buf.len() < METADATA_LEN {
        return Err(ParseError::Truncated {
            need: METADATA_LEN,
            have: buf.len(),
        });
    }
    let event_len = u32_at(buf, 0) as usize;
    let version = buf[4];
    let metadata_len = u16::from_ne_bytes([buf[6], buf[7]]) as usize;
    if version != METADATA_VERSION {
        return Err(ParseError::Version(version));
    }
    if event_len < METADATA_LEN || metadata_len < METADATA_LEN || metadata_len > event_len {
        return Err(ParseError::BadLength {
            event_len,
            metadata_len,
        });
    }
    if event_len > buf.len() {
        return Err(ParseError::Truncated {
            need: event_len,
            have: buf.len(),
        });
    }
    let mask = EventMask(u64::from_ne_bytes(buf[8..16].try_into().expect("8 bytes")));
    let pid = i32::from_ne_bytes(buf[20..24].try_into().expect("4 bytes"));
    let infos = parse_infos(&buf[metadata_len..event_len]);
    Ok((event_len, infos.map(|infos| Event { mask, pid, infos })))
}

fn parse_infos(mut buf: &[u8]) -> Result<Vec<Info>, ParseError> {
    let mut infos = Vec::new();
    while !buf.is_empty() {
        if buf.len() < INFO_HEADER_LEN {
            return Err(ParseError::InfoLength(buf.len()));
        }
        let info_type = buf[0];
        let len = u16::from_ne_bytes([buf[2], buf[3]]) as usize;
        if len < FID_FIXED_LEN || len > buf.len() {
            return Err(ParseError::InfoLength(len));
        }
        infos.push(parse_fid_record(info_type, &buf[..len])?);
        buf = &buf[len..];
    }
    Ok(infos)
}

fn parse_fid_record(info_type: u8, rec: &[u8]) -> Result<Info, ParseError> {
    let role = match info_type {
        INFO_TYPE_DFID_NAME => Some(EntryRole::Subject),
        INFO_TYPE_OLD_DFID_NAME => Some(EntryRole::RenamedFrom),
        INFO_TYPE_NEW_DFID_NAME => Some(EntryRole::RenamedTo),
        INFO_TYPE_DFID | INFO_TYPE_FID => None,
        other => return Err(ParseError::UnexpectedInfo(other)),
    };
    let fsid = Fsid([i32_at(rec, 4), i32_at(rec, 8)]);
    let handle_bytes = u32_at(rec, 12) as usize;
    let handle_type = i32_at(rec, 16);
    let handle_end = FID_FIXED_LEN
        .checked_add(handle_bytes)
        .ok_or(ParseError::HandleLength(handle_bytes))?;
    if handle_end > rec.len() {
        return Err(ParseError::HandleLength(handle_bytes));
    }
    let handle = FileHandle::new(handle_type, &rec[FID_FIXED_LEN..handle_end])?;
    match role {
        None => Ok(Info::Object { fsid, handle }),
        Some(role) => {
            let tail = &rec[handle_end..];
            let nul = tail.iter().position(|&b| b == 0).ok_or(ParseError::BadName)?;
            let name = EntryName::new(&tail[..nul])?;
            Ok(Info::Entry {
                role,
                entry: DirEntry {
                    fsid,
                    dir: handle,
                    name,
                },
            })
        }
    }
}

// Callers have checked the length: every offset below is within a slice already known to be long enough.
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn i32_at(b: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

#[cfg(test)]
pub(crate) mod build {
    //! Builds event buffers byte by byte, in the kernel's layout, for the tests.

    use super::*;

    pub fn fid_record(info_type: u8, fsid: [i32; 2], handle: &[u8], name: Option<&[u8]>) -> Vec<u8> {
        let mut r = vec![info_type, 0, 0, 0];
        r.extend_from_slice(&fsid[0].to_ne_bytes());
        r.extend_from_slice(&fsid[1].to_ne_bytes());
        r.extend_from_slice(&(handle.len() as u32).to_ne_bytes());
        r.extend_from_slice(&1i32.to_ne_bytes());
        r.extend_from_slice(handle);
        if let Some(name) = name {
            r.extend_from_slice(name);
            r.push(0);
        }
        while r.len() % 4 != 0 {
            r.push(0);
        }
        let len = r.len() as u16;
        r[2..4].copy_from_slice(&len.to_ne_bytes());
        r
    }

    pub fn event(mask: u64, pid: i32, records: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = records.concat();
        let mut e = Vec::new();
        e.extend_from_slice(&((METADATA_LEN + body.len()) as u32).to_ne_bytes());
        e.push(METADATA_VERSION);
        e.push(0);
        e.extend_from_slice(&(METADATA_LEN as u16).to_ne_bytes());
        e.extend_from_slice(&mask.to_ne_bytes());
        e.extend_from_slice(&(-1i32).to_ne_bytes());
        e.extend_from_slice(&pid.to_ne_bytes());
        e.extend_from_slice(&body);
        e
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    const FSID: [i32; 2] = [0x1234, 0x5678];

    #[test]
    fn parses_a_create_with_its_directory_and_name() {
        let buf = event(
            EventMask::CREATE,
            42,
            &[fid_record(INFO_TYPE_DFID_NAME, FSID, b"HANDLE01", Some(b"f"))],
        );
        let got: Vec<_> = events(&buf).collect();
        assert_eq!(
            got,
            vec![Ok(Event {
                mask: EventMask(EventMask::CREATE),
                pid: 42,
                infos: vec![Info::Entry {
                    role: EntryRole::Subject,
                    entry: DirEntry {
                        fsid: Fsid(FSID),
                        dir: FileHandle::new(1, b"HANDLE01").unwrap(),
                        name: EntryName::new(b"f").unwrap(),
                    },
                }],
            })]
        );
    }

    #[test]
    fn parses_a_rename_with_both_ends() {
        let buf = event(
            EventMask::RENAME,
            7,
            &[
                fid_record(INFO_TYPE_OLD_DFID_NAME, FSID, b"DIR-A", Some(b"old")),
                fid_record(INFO_TYPE_NEW_DFID_NAME, FSID, b"DIR-B", Some(b"new")),
            ],
        );
        let event = events(&buf).next().unwrap().unwrap();
        let roles: Vec<_> = event
            .infos
            .iter()
            .map(|i| match i {
                Info::Entry { role, entry } => (*role, entry.name.as_os_str().to_owned()),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(
            roles,
            vec![
                (EntryRole::RenamedFrom, "old".into()),
                (EntryRole::RenamedTo, "new".into())
            ]
        );
    }

    #[test]
    fn walks_several_events_in_one_buffer() {
        let mut buf = event(
            EventMask::CREATE,
            1,
            &[fid_record(INFO_TYPE_DFID_NAME, FSID, b"H", Some(b"a"))],
        );
        buf.extend(event(
            EventMask::DELETE,
            2,
            &[fid_record(INFO_TYPE_DFID_NAME, FSID, b"H", Some(b"b"))],
        ));
        buf.extend(event(EventMask::Q_OVERFLOW, 0, &[]));
        let pids: Vec<_> = events(&buf).map(|e| e.unwrap().pid).collect();
        assert_eq!(pids, vec![1, 2, 0]);
    }

    #[test]
    fn a_bad_record_spoils_its_event_only() {
        let mut buf = event(EventMask::CREATE, 1, &[fid_record(99, FSID, b"H", Some(b"a"))]);
        buf.extend(event(
            EventMask::CREATE,
            2,
            &[fid_record(INFO_TYPE_DFID_NAME, FSID, b"H", Some(b"b"))],
        ));
        let got: Vec<_> = events(&buf).map(|e| e.map(|e| e.pid)).collect();
        assert_eq!(got, vec![Err(ParseError::UnexpectedInfo(99)), Ok(2)]);
    }

    #[test]
    fn a_truncated_buffer_ends_iteration_without_panicking() {
        let full = event(
            EventMask::CREATE,
            1,
            &[fid_record(INFO_TYPE_DFID_NAME, FSID, b"HANDLE", Some(b"a"))],
        );
        for cut in 1..full.len() {
            let got: Vec<_> = events(&full[..cut]).collect();
            assert_eq!(got.len(), 1, "cut at {cut}");
            assert!(got[0].is_err(), "cut at {cut} parsed: {:?}", got[0]);
        }
    }

    #[test]
    fn framing_errors_are_reported() {
        let mut bad_version = event(EventMask::CREATE, 1, &[]);
        bad_version[4] = 2;
        assert_eq!(events(&bad_version).next(), Some(Err(ParseError::Version(2))));

        let mut short_len = event(EventMask::CREATE, 1, &[]);
        short_len[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert!(matches!(
            events(&short_len).next(),
            Some(Err(ParseError::BadLength { .. }))
        ));
    }

    #[test]
    fn a_handle_running_past_its_record_is_refused() {
        let mut rec = fid_record(INFO_TYPE_DFID_NAME, FSID, b"HANDLE", Some(b"a"));
        rec[12..16].copy_from_slice(&200u32.to_ne_bytes());
        let buf = event(EventMask::CREATE, 1, &[rec]);
        assert_eq!(events(&buf).next(), Some(Err(ParseError::HandleLength(200))));
    }

    #[test]
    fn names_must_be_one_path_component() {
        assert_eq!(EntryName::new(b""), Err(ParseError::BadName));
        assert_eq!(EntryName::new(b"a/b"), Err(ParseError::BadName));
        assert_eq!(EntryName::new(b"a\0b"), Err(ParseError::BadName));
        assert!(EntryName::new(b".").is_ok());
        assert!(EntryName::new(&[0xff, 0xfe]).is_ok(), "names are bytes, not UTF-8");
    }

    #[test]
    fn handles_are_bounded() {
        assert_eq!(FileHandle::new(1, b""), Err(ParseError::HandleLength(0)));
        assert_eq!(
            FileHandle::new(1, &[0; MAX_HANDLE_BYTES + 1]),
            Err(ParseError::HandleLength(129))
        );
        assert!(FileHandle::new(1, &[0; MAX_HANDLE_BYTES]).is_ok());
    }
}
