//! Step 0 measurement for the sensor (docs/architecture.md, "Order of work").
//!
//! Places fanotify marks with FAN_REPORT_DFID_NAME, prints whether each mark was accepted and with what errno, then
//! prints every event that arrives until the deadline: its mask, the reporting process, the fsid in the event, and
//! the directory handle resolved back to a path with open_by_handle_at. Must run as root (CAP_SYS_ADMIN for
//! filesystem and mount marks, CAP_DAC_READ_SEARCH for open_by_handle_at); `measure.sh` runs it inside a virtme-ng VM.
//!
//! Usage: fanotify-fid-probe [--seconds N] [--content-only] (--filesystem PATH | --mount PATH)...
//!
//! --content-only asks for MODIFY and CLOSE_WRITE alone, the mask the C++ daemon used with its mount marks. A mount
//! mark refuses every inode event (directory entries, ATTRIB, DELETE_SELF, MOVE_SELF) with EINVAL.

use std::ffi::{CStr, CString};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

// From /usr/include/linux/fanotify.h (Debian 13, linux-libc-dev for 6.12), checked by hand.
const FAN_CLASS_NOTIF: u32 = 0x0;
const FAN_CLOEXEC: u32 = 0x1;
const FAN_NONBLOCK: u32 = 0x2;
const FAN_REPORT_DIR_FID: u32 = 0x400;
const FAN_REPORT_NAME: u32 = 0x800;

const FAN_MARK_ADD: u32 = 0x1;
const FAN_MARK_MOUNT: u32 = 0x10;
const FAN_MARK_FILESYSTEM: u32 = 0x100;

const MASK_NAMES: &[(u64, &str)] = &[
    (0x0000_0002, "MODIFY"),
    (0x0000_0004, "ATTRIB"),
    (0x0000_0008, "CLOSE_WRITE"),
    (0x0000_0040, "MOVED_FROM"),
    (0x0000_0080, "MOVED_TO"),
    (0x0000_0100, "CREATE"),
    (0x0000_0200, "DELETE"),
    (0x0000_0400, "DELETE_SELF"),
    (0x0000_0800, "MOVE_SELF"),
    (0x0000_4000, "Q_OVERFLOW"),
    (0x1000_0000, "RENAME"),
    (0x4000_0000, "ONDIR"),
];
const FAN_MODIFY: u64 = 0x2;
const FAN_ATTRIB: u64 = 0x4;
const FAN_CLOSE_WRITE: u64 = 0x8;
const DIRENT_EVENTS: u64 = 0x40 | 0x80 | 0x100 | 0x200 | 0x1000_0000;
const FAN_ONDIR: u64 = 0x4000_0000;
/// FANOTIFY_INODE_EVENTS in fs/notify/fanotify/fanotify.h: what a mount mark rejects. DELETE_SELF is 0x400 and
/// MOVE_SELF 0x800; the probe never asks for either.
#[cfg(test)]
const INODE_EVENTS: u64 = DIRENT_EVENTS | FAN_ATTRIB | 0x400 | 0x800;

/// Which events to ask for: a closed set, so a mask is always one the probe means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Events {
    /// Content, metadata and directory-entry events: what the sensor wants from a filesystem mark.
    All,
    /// MODIFY and CLOSE_WRITE only: what the C++ daemon asked of its mount marks.
    ContentOnly,
}

impl Events {
    fn mask(self) -> u64 {
        match self {
            Events::All => FAN_MODIFY | FAN_ATTRIB | FAN_CLOSE_WRITE | DIRENT_EVENTS | FAN_ONDIR,
            Events::ContentOnly => FAN_MODIFY | FAN_CLOSE_WRITE,
        }
    }
}

const INFO_DFID_NAME: u8 = 2;
const INFO_DFID: u8 = 3;
const INFO_OLD_DFID_NAME: u8 = 10;
const INFO_NEW_DFID_NAME: u8 = 12;

/// struct fanotify_event_metadata
#[repr(C)]
#[derive(Clone, Copy)]
struct EventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

struct Mark {
    kind: &'static str,
    flag: u32,
    path: String,
}

fn errno_name(e: i32) -> String {
    let name = match e {
        libc::EXDEV => "EXDEV",
        libc::EINVAL => "EINVAL",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        libc::ENODEV => "ENODEV",
        libc::EPERM => "EPERM",
        libc::ESTALE => "ESTALE",
        libc::ENOENT => "ENOENT",
        libc::EBADF => "EBADF",
        _ => "",
    };
    format!("{name}({e})")
}

fn mask_names(mask: u64) -> String {
    let names: Vec<&str> = MASK_NAMES.iter().filter(|(bit, _)| mask & bit != 0).map(|(_, n)| *n).collect();
    let rest = mask & !MASK_NAMES.iter().fold(0, |acc, (bit, _)| acc | bit);
    let mut s = names.join("|");
    if rest != 0 {
        s.push_str(&format!("|0x{rest:x}"));
    }
    s
}

fn statfs_fsid(path: &str) -> io::Result<(i32, i32)> {
    let c = CString::new(path).unwrap();
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // __kernel_fsid_t is two ints; libc exposes it opaquely, so read it as such.
    let raw: [i32; 2] = unsafe { std::mem::transmute(st.f_fsid) };
    Ok((raw[0], raw[1]))
}

/// Turns file handles on one filesystem back into paths. It owns the descriptor open_by_handle_at needs to name the
/// filesystem, so the descriptor lives exactly as long as anything can resolve through it. Two bugs went before this
/// type, both measured by the first runs of measure.sh, both ending in EBADF for every event:
///
/// - The descriptor was opened O_PATH. The kernel looks it up with fdget(), which treats an O_PATH file as no file.
/// - main() kept a raw fd from `mount_fd.expect(..).as_raw_fd()`, whose OwnedFd was a temporary and closed it at the
///   end of that statement. A bare i32 admits a closed descriptor; this type does not.
struct Resolver {
    mount: OwnedFd,
}

impl Resolver {
    fn open(path: &CStr) -> io::Result<Self> {
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Resolver { mount: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    /// Resolves a struct file_handle, as it sits in the event buffer, to a path.
    fn resolve(&self, handle: &[u8]) -> String {
        // open_by_handle_at wants a pointer to a struct file_handle; the buffer is not aligned for it, so copy.
        let mut aligned = vec![0u64; handle.len().div_ceil(8)];
        unsafe { std::ptr::copy_nonoverlapping(handle.as_ptr(), aligned.as_mut_ptr() as *mut u8, handle.len()) };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                self.mount.as_raw_fd(),
                aligned.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC,
            )
        } as i32;
        if fd < 0 {
            return format!("<unresolved {}>", errno_name(io::Error::last_os_error().raw_os_error().unwrap_or(0)));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        match std::fs::read_link(format!("/proc/self/fd/{}", owned.as_raw_fd())) {
            Ok(p) => p.display().to_string(),
            Err(e) => format!("<readlink {e}>"),
        }
    }
}

fn describe_info(resolver: &Resolver, buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= buf.len() {
        let info_type = buf[off];
        let len = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]) as usize;
        if len < 4 || off + len > buf.len() {
            out.push(format!("info-malformed(len={len})"));
            break;
        }
        let rec = &buf[off..off + len];
        let label = match info_type {
            INFO_DFID_NAME => "dfid_name",
            INFO_DFID => "dfid",
            INFO_OLD_DFID_NAME => "old",
            INFO_NEW_DFID_NAME => "new",
            1 => "fid",
            other => {
                out.push(format!("info-type-{other}"));
                off += len;
                continue;
            }
        };
        // header(4) + fsid(8) + struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[] } + name
        let fsid = (
            i32::from_ne_bytes(rec[4..8].try_into().unwrap()),
            i32::from_ne_bytes(rec[8..12].try_into().unwrap()),
        );
        let handle_bytes = u32::from_ne_bytes(rec[12..16].try_into().unwrap()) as usize;
        let handle_end = 12 + 8 + handle_bytes;
        let dir = resolver.resolve(&rec[12..handle_end]);
        let name = if matches!(info_type, INFO_DFID_NAME | INFO_OLD_DFID_NAME | INFO_NEW_DFID_NAME) {
            CStr::from_bytes_until_nul(&rec[handle_end..]).map(|c| c.to_string_lossy().into_owned()).unwrap_or_default()
        } else {
            String::new()
        };
        out.push(format!("{label}: fsid={:08x}:{:08x} dir={dir} name={name:?}", fsid.0 as u32, fsid.1 as u32));
        off += len;
    }
    out
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut seconds = 3u64;
    let mut events = Events::All;
    let mut marks = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--seconds" => seconds = args.next().and_then(|s| s.parse().ok()).expect("--seconds N"),
            "--content-only" => events = Events::ContentOnly,
            "--filesystem" => {
                marks.push(Mark { kind: "filesystem", flag: FAN_MARK_FILESYSTEM, path: args.next().expect("path") })
            }
            "--mount" => marks.push(Mark { kind: "mount", flag: FAN_MARK_MOUNT, path: args.next().expect("path") }),
            other => panic!("unknown argument {other}"),
        }
    }
    assert!(!marks.is_empty(), "at least one --filesystem or --mount PATH");

    let init_flags = FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DIR_FID | FAN_REPORT_NAME;
    let fan = unsafe { libc::fanotify_init(init_flags, (libc::O_RDONLY | libc::O_LARGEFILE) as u32) };
    if fan < 0 {
        println!("INIT failed {}", errno_name(io::Error::last_os_error().raw_os_error().unwrap_or(0)));
        std::process::exit(1);
    }
    let fan = unsafe { OwnedFd::from_raw_fd(fan) };

    let mask = events.mask();
    let mut resolver: Option<Resolver> = None;
    let mut accepted = 0;
    for m in &marks {
        let fsid = statfs_fsid(&m.path).map(|f| format!("{:08x}:{:08x}", f.0 as u32, f.1 as u32));
        let c = CString::new(m.path.as_str()).unwrap();
        let rc = unsafe { libc::fanotify_mark(fan.as_raw_fd(), FAN_MARK_ADD | m.flag, mask, libc::AT_FDCWD, c.as_ptr()) };
        let result = if rc == 0 {
            accepted += 1;
            "ok".to_string()
        } else {
            errno_name(io::Error::last_os_error().raw_os_error().unwrap_or(0))
        };
        println!(
            "MARK {} {} mask={} statfs_fsid={} -> {result}",
            m.kind,
            m.path,
            mask_names(mask),
            fsid.unwrap_or_else(|e| format!("<{e}>"))
        );
        if resolver.is_none() {
            resolver = Some(Resolver::open(&c).expect("open the marked path"));
        }
    }
    if accepted == 0 {
        println!("NO MARKS");
        return;
    }
    let resolver = resolver.expect("a mark was accepted, so its path was opened");
    println!("READY");
    io::stdout().flush().unwrap();

    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut buf = vec![0u64; 8192]; // 64 KiB, aligned for the metadata struct
    while Instant::now() < deadline {
        let mut pfd = libc::pollfd { fd: fan.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let left = deadline.saturating_duration_since(Instant::now()).as_millis() as i32;
        if unsafe { libc::poll(&mut pfd, 1, left.max(1)) } <= 0 {
            continue;
        }
        let n = unsafe { libc::read(fan.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len() * 8) };
        if n <= 0 {
            continue;
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n as usize) };
        let mut off = 0;
        while off + std::mem::size_of::<EventMetadata>() <= bytes.len() {
            let md: EventMetadata = unsafe { std::ptr::read_unaligned(bytes[off..].as_ptr() as *const EventMetadata) };
            let len = md.event_len as usize;
            let comm = std::fs::read_to_string(format!("/proc/{}/comm", md.pid))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "?".into());
            println!("EVENT {} pid={}({comm}) fd={}", mask_names(md.mask), md.pid, md.fd);
            for line in describe_info(&resolver, &bytes[off + md.metadata_len as usize..off + len]) {
                println!("    {line}");
            }
            off += len;
        }
        io::stdout().flush().unwrap();
    }
    println!("DONE");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first run's mount-mark case was refused with EINVAL because its "no directory events" mask still held
    /// ATTRIB, so it measured nothing. A mount mark must be asked for no inode event at all.
    #[test]
    fn content_only_asks_a_mount_mark_for_no_inode_event() {
        assert_eq!(Events::ContentOnly.mask() & INODE_EVENTS, 0);
        assert_eq!(Events::ContentOnly.mask(), FAN_MODIFY | FAN_CLOSE_WRITE);
    }

    #[test]
    fn all_asks_for_every_event_the_sensor_needs() {
        let mask = Events::All.mask();
        for bit in [FAN_MODIFY, FAN_ATTRIB, FAN_CLOSE_WRITE, DIRENT_EVENTS, FAN_ONDIR] {
            assert_eq!(mask & bit, bit, "missing 0x{bit:x}");
        }
    }

    /// Needs CAP_DAC_READ_SEARCH for open_by_handle_at, so run.sh runs it as root inside the VM, on the directory
    /// named by VC_TEST_DIR (a mounted test filesystem there). Exercises the Resolver main() uses; see its comment.
    #[test]
    #[ignore = "needs root: run.sh runs it inside the VM"]
    fn resolves_a_directory_handle_back_to_its_path() {
        let dir = std::path::PathBuf::from(std::env::var("VC_TEST_DIR").expect("VC_TEST_DIR")).join("resolve-test");
        std::fs::create_dir_all(&dir).unwrap();
        let c = CString::new(dir.to_str().unwrap()).unwrap();

        // struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[MAX_HANDLE_SZ = 128] }
        let mut buf = vec![0u64; (8 + 128) / 8];
        unsafe { *(buf.as_mut_ptr() as *mut u32) = 128 };
        let mut mount_id = 0i32;
        let rc = unsafe {
            libc::syscall(libc::SYS_name_to_handle_at, libc::AT_FDCWD, c.as_ptr(), buf.as_mut_ptr(), &mut mount_id, 0)
        };
        assert_eq!(rc, 0, "name_to_handle_at: {}", io::Error::last_os_error());
        let handle_bytes = unsafe { *(buf.as_ptr() as *const u32) } as usize;
        let handle = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, 8 + handle_bytes) };

        let resolver = Resolver::open(&c).unwrap();
        assert_eq!(resolver.resolve(handle), dir.display().to_string());
        std::fs::remove_dir(&dir).unwrap();
    }
}
