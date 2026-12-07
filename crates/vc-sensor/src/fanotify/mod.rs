//! fanotify, as the sensor uses it: one notification group reporting directory handle and entry name
//! (`FAN_REPORT_DFID_NAME`), filesystem-wide marks, and handles resolved back to paths. `docs/architecture.md`, "File
//! integrity", has the measurements behind each choice.

mod changes;
mod parse;

pub use changes::{Change, ChangeError, ChangeKind, Object, changes};
pub use parse::{DirEntry, EntryName, EntryRole, Event, EventMask, Events, FileHandle, Fsid, Info, ParseError, events};

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const FAN_CLASS_NOTIF: u32 = 0x0;
const FAN_CLOEXEC: u32 = 0x1;
const FAN_NONBLOCK: u32 = 0x2;
const FAN_REPORT_DIR_FID: u32 = 0x400;
const FAN_REPORT_NAME: u32 = 0x800;
const FAN_MARK_ADD: u32 = 0x1;
const FAN_MARK_FILESYSTEM: u32 = 0x100;

/// What a filesystem mark asks for. `FAN_RENAME` replaces the `MOVED_FROM`/`MOVED_TO` pair: one event with both ends.
const MARK_MASK: u64 = EventMask::CREATE
    | EventMask::MODIFY
    | EventMask::CLOSE_WRITE
    | EventMask::ATTRIB
    | EventMask::DELETE
    | EventMask::RENAME
    | EventMask::ONDIR;

/// A fanotify notification group. Reading it needs no privilege; creating it and marking filesystems need
/// `CAP_SYS_ADMIN`.
#[derive(Debug)]
pub struct Group {
    fd: OwnedFd,
}

/// A refused mark, with the path and the kernel's reason. On btrfs, `EXDEV` means the path is in a subvolume; mark the
/// top level instead.
#[derive(Debug)]
pub struct MarkError {
    pub path: PathBuf,
    pub error: io::Error,
}

impl std::fmt::Display for MarkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fanotify mark on {}: {}", self.path.display(), self.error)
    }
}

impl std::error::Error for MarkError {}

impl Group {
    pub fn new() -> io::Result<Self> {
        let flags = FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DIR_FID | FAN_REPORT_NAME;
        // SAFETY: fanotify_init takes two integers and returns a new descriptor or -1; no memory is shared.
        let fd = unsafe { libc::fanotify_init(flags, (libc::O_RDONLY | libc::O_LARGEFILE) as u32) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by fanotify_init, is valid, and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Group { fd })
    }

    /// Marks the whole filesystem that `path` is on, whichever mount or namespace a write later comes through.
    pub fn mark_filesystem(&self, path: &Path) -> Result<(), MarkError> {
        let err = |error| MarkError {
            path: path.to_owned(),
            error,
        };
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| err(io::Error::new(io::ErrorKind::InvalidInput, e)))?;
        // SAFETY: the group descriptor is owned by self, and c is a NUL-terminated string that outlives the call.
        let rc = unsafe {
            libc::fanotify_mark(
                self.fd.as_raw_fd(),
                FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                MARK_MASK,
                libc::AT_FDCWD,
                c.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(err(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Waits up to `timeout` for events; true if there are some to read.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: pfd is a valid pollfd for the duration of the call, and the count passed is 1.
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(rc > 0)
    }

    /// Reads whatever events are queued into `buf` and returns them for parsing. An empty result means none were.
    pub fn read<'b>(&self, buf: &'b mut EventBuffer) -> io::Result<Events<'b>> {
        let bytes = buf.as_mut_bytes();
        // SAFETY: bytes is a valid, writable region of bytes.len() bytes for the duration of the call.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock {
                Ok(events(&[]))
            } else {
                Err(e)
            };
        }
        Ok(events(&buf.as_mut_bytes()[..n as usize]))
    }
}

impl AsFd for Group {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// The fsid that events from the filesystem holding `path` carry: `statfs`'s `f_fsid`, which is what fanotify reports.
pub fn fsid_of(path: &Path) -> io::Result<Fsid> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: c is a NUL-terminated string and st a writable statfs, both outliving the call.
    if unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs returned 0, so it filled st.
    let st = unsafe { st.assume_init() };
    // SAFETY: fsid_t is `#[repr(C)] struct { int __val[2]; }`, whose field the libc crate keeps private; transmute
    // checks the sizes match, and every bit pattern is a valid [i32; 2].
    Ok(Fsid(unsafe {
        std::mem::transmute::<libc::fsid_t, [i32; 2]>(st.f_fsid)
    }))
}

/// A read buffer aligned for `struct fanotify_event_metadata`, sized well above the kernel's minimum.
#[derive(Debug)]
pub struct EventBuffer(Box<[u64]>);

impl Default for EventBuffer {
    fn default() -> Self {
        EventBuffer(vec![0u64; 64 * 1024 / 8].into_boxed_slice())
    }
}

impl EventBuffer {
    fn as_mut_bytes(&mut self) -> &mut [u8] {
        let len = self.0.len() * 8;
        // SAFETY: a [u64] of n elements is n * 8 initialised bytes; u8 has no alignment or validity requirement, and
        // the returned slice borrows self mutably, so nothing else can observe the u64s meanwhile.
        unsafe { std::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast(), len) }
    }
}

/// Turns file handles on one filesystem back into paths. Owns the descriptor `open_by_handle_at` uses to name the
/// filesystem, so the descriptor lives as long as anything can resolve through it. Two failures from the step 0 probe
/// shaped it: the descriptor must not be `O_PATH` (the kernel looks it up with `fdget()`, which ignores `O_PATH`
/// files, so every resolution fails with `EBADF`), and it must not be a raw number whose owner has gone.
#[derive(Debug)]
pub struct Resolver {
    mount: OwnedFd,
}

impl Resolver {
    /// Opens `path`, any directory on the filesystem whose handles will be resolved. Resolution needs
    /// `CAP_DAC_READ_SEARCH`.
    pub fn open(path: &Path) -> io::Result<Self> {
        let c =
            CString::new(path.as_os_str().as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: c is a NUL-terminated string that outlives the call.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by open, is valid, and nothing else owns it.
        let mount = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Resolver { mount })
    }

    /// The path a handle currently names, as seen from this process's mount namespace. A handle to a directory that
    /// has since been deleted does not resolve (`ESTALE`).
    pub fn resolve(&self, handle: &FileHandle) -> io::Result<PathBuf> {
        // struct file_handle { u32 handle_bytes; s32 handle_type; u8 f_handle[]; }, built in an aligned buffer.
        let bytes = handle.bytes();
        let mut raw = vec![0u64; 1 + bytes.len().div_ceil(8)];
        {
            // SAFETY: raw holds (1 + ceil(len / 8)) * 8 >= 8 + len initialised bytes, viewed as u8 while borrowed here.
            let view: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(raw.as_mut_ptr().cast(), raw.len() * 8) };
            view[0..4].copy_from_slice(&(bytes.len() as u32).to_ne_bytes());
            view[4..8].copy_from_slice(&handle.handle_type().to_ne_bytes());
            view[8..8 + bytes.len()].copy_from_slice(bytes);
        }
        // SAFETY: the mount descriptor is owned by self, and raw is a complete struct file_handle that outlives the
        // call; the kernel only reads it.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                self.mount.as_raw_fd(),
                raw.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by open_by_handle_at, is valid, and nothing else owns it.
        let opened = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        std::fs::read_link(format!("/proc/self/fd/{}", opened.as_raw_fd()))
    }
}
