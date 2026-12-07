//! The fanotify layer against the real kernel. Each test needs root and the fixture filesystems, so each is
//! `#[ignore]`d and `scripts/vm-test.sh` runs them inside a virtme-ng VM, one at a time.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vc_sensor::fanotify::{Change, ChangeKind, EventBuffer, Group, Object, Resolver, changes};

fn fixture(var: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(var).unwrap_or_else(|| panic!("{var} is set by scripts/vm-guest.sh")))
}

/// A fresh, empty directory for one test, so tests sharing a filesystem never see each other's entries.
fn scratch(fs_root: &Path, test: &str) -> PathBuf {
    let dir = fs_root.join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    dir
}

/// One change, with its directory resolved, in a form whose test failures read clearly.
fn describe(change: &Change, resolver: &Resolver) -> String {
    let path = |e: &vc_sensor::fanotify::DirEntry| -> String {
        match resolver.resolve(&e.dir) {
            Ok(dir) => dir.join(e.name.as_os_str()).display().to_string(),
            Err(err) => format!("<unresolved {err}>/{}", e.name.as_os_str().display()),
        }
    };
    let what = |object: &Object| if *object == Object::Directory { " dir" } else { "" };
    match change {
        Change::Entry { kind, object, entry } => format!("{kind:?}{} {}", what(object), path(entry)),
        Change::Renamed { object, from, to } => format!("Renamed{} {} -> {}", what(object), path(from), path(to)),
        Change::Overflow => "Overflow".into(),
    }
}

/// Reads changes until `want` of them have arrived or two seconds pass, resolving each as it arrives.
fn collect(group: &Group, resolver: &Resolver, want: usize) -> Vec<String> {
    let mut buf = EventBuffer::default();
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while out.len() < want && Instant::now() < deadline {
        if !group.wait(Duration::from_millis(100)).unwrap() {
            continue;
        }
        for event in group.read(&mut buf).unwrap() {
            for change in changes(&event.unwrap()).unwrap() {
                out.push(describe(&change, resolver));
            }
        }
    }
    out
}

fn expect_changes_from(fs_root: &Path, writer_root: &Path, test: &str) {
    let dir = scratch(fs_root, test);
    let writer_dir = writer_root.join(test);
    let group = Group::new().unwrap();
    group.mark_filesystem(fs_root).unwrap();
    let resolver = Resolver::open(fs_root).unwrap();

    fs::create_dir(writer_dir.join("d")).unwrap();
    fs::write(writer_dir.join("d/f"), b"hi").unwrap();
    fs::set_permissions(writer_dir.join("d/f"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(writer_dir.join("d/f"), writer_dir.join("d/g")).unwrap();
    fs::remove_file(writer_dir.join("d/g")).unwrap();
    let d = dir.join("d").display().to_string();
    let first = collect(&group, &resolver, 7);
    // The directory still exists, so every handle above resolves. Removing it comes after, on its own: a handle to a
    // deleted directory does not resolve (see the ESTALE test below).
    fs::remove_dir(writer_dir.join("d")).unwrap();
    let second = collect(&group, &resolver, 1);

    let root = dir.display();
    assert_eq!(
        first,
        vec![
            format!("Created dir {d}"),
            format!("Created {d}/f"),
            format!("Modified {d}/f"),
            format!("Written {d}/f"),
            format!("AttributesChanged {d}/f"),
            format!("Renamed {d}/f -> {d}/g"),
            format!("Deleted {d}/g"),
        ]
    );
    assert_eq!(second, vec![format!("Deleted dir {root}/d")]);
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn filesystem_mark_reports_each_change_on_ext4() {
    let ext4 = fixture("VC_VM_EXT4");
    expect_changes_from(&ext4, &ext4, "each-change");
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn filesystem_mark_reports_each_change_on_xfs() {
    let xfs = fixture("VC_VM_XFS");
    expect_changes_from(&xfs, &xfs, "each-change");
}

#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn filesystem_mark_reports_each_change_on_the_btrfs_top_level() {
    let top = fixture("VC_VM_BTRFS_TOP");
    expect_changes_from(&top, &top, "each-change");
}

/// The property the C++ daemon's mount marks lacked: writes through another mount of the filesystem are seen, and
/// resolve to paths under the mount the sensor holds.
#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn filesystem_mark_sees_writes_through_another_mount() {
    expect_changes_from(&fixture("VC_VM_EXT4"), &fixture("VC_VM_EXT4_BIND"), "other-mount");
}

/// Why the sensor will mount each btrfs top level itself (decided 2026-12-07): no mark goes on a subvolume.
#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn btrfs_refuses_a_filesystem_mark_on_a_subvolume() {
    let group = Group::new().unwrap();
    let err = group.mark_filesystem(&fixture("VC_VM_BTRFS_SUB")).unwrap_err();
    assert_eq!(err.error.raw_os_error(), Some(libc::EXDEV), "{err}");
}

/// The constraint the resolver's callers live with: once a directory is gone, its handle names nothing, so a change
/// inside it must be resolved before the directory is removed, or remembered from earlier.
#[test]
#[ignore = "needs root and the VM fixtures: scripts/vm-test.sh"]
fn a_deleted_directory_handle_does_not_resolve() {
    let ext4 = fixture("VC_VM_EXT4");
    let dir = scratch(&ext4, "estale");
    let group = Group::new().unwrap();
    group.mark_filesystem(&ext4).unwrap();
    let resolver = Resolver::open(&ext4).unwrap();

    fs::create_dir(dir.join("d")).unwrap();
    fs::write(dir.join("d/f"), b"x").unwrap();
    fs::remove_file(dir.join("d/f")).unwrap();
    fs::remove_dir(dir.join("d")).unwrap();

    let mut buf = EventBuffer::default();
    assert!(group.wait(Duration::from_secs(2)).unwrap());
    let inside_d = group
        .read(&mut buf)
        .unwrap()
        .flat_map(|e| changes(&e.unwrap()).unwrap())
        .find_map(|c| match c {
            Change::Entry {
                kind: ChangeKind::Created,
                object: Object::File,
                entry,
            } => Some(entry),
            _ => None,
        })
        .expect("the create of d/f");
    assert_eq!(inside_d.name.as_os_str(), OsString::from("f"));
    let err: io::Error = resolver.resolve(&inside_d.dir).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ESTALE), "{err}");
}
