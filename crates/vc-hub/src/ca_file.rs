//! The household CA on disk: one file, `ca` in the hub's state directory, readable by the hub's user alone, holding
//! the CA's private key and its certificate. Whoever reads it can enrol a host (`docs/architecture.md`, "Privilege
//! model"), so it is refused if anyone else could read it.
//!
//! The first process that needs it creates it: the daemon at its first start, or `enrol` if that comes first. Both may
//! start at once, so the file is written under a private name and linked into place, which fails if it exists; the
//! loser reads the winner's. One file, not a key and a certificate, so no reader can see one without the other.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use vc_link::pki::Ca;

const NAME: &str = "ca";
const MAGIC: &[u8; 8] = b"VC-CA-1\n";

fn encode(ca: &Ca) -> Vec<u8> {
    let key = ca.key_pkcs8();
    let cert = ca.cert().to_vec();
    let mut out = MAGIC.to_vec();
    for part in [&key, &cert] {
        out.extend_from_slice(&u32::try_from(part.len()).expect("small").to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// One length-prefixed part, and what follows it.
fn take(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let body = b.get(4..4usize.checked_add(len)?)?;
    Some((body, &b[4 + len..]))
}

fn decode(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (key, rest) = take(rest)?;
    let (cert, rest) = take(rest)?;
    rest.is_empty().then_some((key, cert))
}

/// The CA in `dir`, created there if there is none yet.
pub fn load_or_create(dir: &Path) -> io::Result<Ca> {
    let path = dir.join(NAME);
    match load(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        other => return other,
    }
    let ca = Ca::create().map_err(io::Error::other)?;
    // Unique to this attempt, threads of one process included, so only the link below can collide.
    static ATTEMPT: AtomicU64 = AtomicU64::new(0);
    let staging = dir.join(format!(
        ".{NAME}.{}.{}",
        std::process::id(),
        ATTEMPT.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        f.write_all(&encode(&ca))?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&staging);
        return Err(e);
    }
    let linked = fs::hard_link(&staging, &path);
    let _ = fs::remove_file(&staging);
    match linked {
        Ok(()) => {
            fs::File::open(dir)?.sync_all()?;
            Ok(ca)
        }
        // Another process made one first: use that one.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => load(&path),
        Err(e) => Err(e),
    }
}

fn load(path: &Path) -> io::Result<Ca> {
    let bytes = fs::read(path)?;
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is readable by others (mode {:o}); it holds the CA's key, so the hub will not use it until it is \
                 mode 600",
                path.display(),
                mode & 0o777
            ),
        ));
    }
    let (key, cert) = decode(&bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a CA file", path.display()),
        )
    })?;
    Ca::load(key, cert).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vc-hub-ca-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_ca_is_created_once_and_read_back_after() {
        let d = dir("once");
        let first = load_or_create(&d).unwrap();
        let again = load_or_create(&d).unwrap();
        assert_eq!(first.cert(), again.cert());
        assert_eq!(fs::metadata(d.join(NAME)).unwrap().permissions().mode() & 0o777, 0o600);
        let leftovers: Vec<_> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(
            leftovers,
            vec![std::ffi::OsString::from(NAME)],
            "no staging file is left behind"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn processes_racing_to_create_it_end_with_one_ca() {
        let d = dir("race");
        let certs: Vec<_> = (0..8)
            .map(|_| {
                let d = d.clone();
                std::thread::spawn(move || load_or_create(&d).unwrap().cert().clone())
            })
            .map(|t| t.join().unwrap())
            .collect();
        assert!(certs.windows(2).all(|w| w[0] == w[1]), "every racer uses the same CA");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_ca_file_its_group_or_others_can_reach_is_refused() {
        let d = dir("mode");
        load_or_create(&d).unwrap();
        for mode in [0o640, 0o620, 0o604, 0o602] {
            fs::set_permissions(d.join(NAME), fs::Permissions::from_mode(mode)).unwrap();
            let err = load_or_create(&d).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{mode:o}: {err}");
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_damaged_file_is_refused_not_replaced() {
        let d = dir("damaged");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(d.join(NAME))
            .unwrap();
        f.write_all(b"VC-CA-1\n\0\0\0\x05ab").unwrap();
        assert_eq!(load_or_create(&d).unwrap_err().kind(), io::ErrorKind::InvalidData);
        fs::remove_dir_all(&d).unwrap();
    }
}
