#!/bin/bash
# Runs inside the virtme-ng VM as root (run.sh starts it). Builds throwaway ext4, xfs and btrfs filesystems on loop
# devices and runs the probe against each case below, printing the probe's output under a header per case.
#
# The cases answer four questions for the sensor (docs/architecture.md, "File integrity — fanotify"):
#   1. Is a filesystem mark with FAN_REPORT_DFID_NAME accepted on ext4, xfs and btrfs, and do handles resolve?
#   2. Does it see writes made through another mount of the same filesystem, and from another mount namespace,
#      including when the watcher itself sits in a private read-only namespace as systemd's ProtectSystem= gives it?
#      The mount-mark case beside it is what the C++ daemon did.
#   3. On btrfs, can a filesystem mark go on a mounted subvolume (the Fedora layout: subvolumes, not the top level,
#      mounted at / and /home)? If not, does a mark on the top level see writes made through a subvolume's own mount?
#   4. What fsid does an event carry for a write in a subvolume, compared with statfs on the paths involved?
#   5. The decided approach (2026-12-07), on a Fedora-style layout where only subvolumes are mounted: does a watcher
#      that mounts the top level read-only in its own namespace, and marks that, see writes through the host's
#      read-write subvolume mount?
set -u
probe=$1
tests=$2  # the probe's test binary, for the tests that need root
work=$(mktemp -d /tmp/vc-measure.XXXXXX)
m=$work/mnt  # the VM's root filesystem is the host's, read-only; /tmp is writable

ops() {  # the same six operations in a fresh directory under $1
    mkdir "$1/d"
    echo hi > "$1/d/f"
    chmod 600 "$1/d/f"
    mv "$1/d/f" "$1/d/g"
    rm "$1/d/g"
    rmdir "$1/d"
}

# run_case TITLE PROBE_PREFIX PROBE_ARGS WRITER
#   PROBE_PREFIX wraps the probe (e.g. in a private namespace); WRITER is a command run once the probe is READY.
run_case() {
    local title=$1 prefix=$2 args=$3 writer=$4 out="$work/out"
    echo
    echo "=== $title"
    echo "    probe: $prefix fanotify-fid-probe $args"
    echo "    writer: $writer"
    : > "$out"
    bash -c "$prefix \"$probe\" --seconds 3 $args" > "$out" 2>&1 &
    local pid=$!
    for _ in $(seq 50); do
        grep -qE '^(READY|NO MARKS|INIT)' "$out" && break
        sleep 0.05
    done
    grep -q '^READY' "$out" && bash -c "$(declare -f ops); $writer"
    wait "$pid"
    sed 's/^/    /' "$out"
}

echo "kernel: $(uname -r)"
set -e  # setup: stop at the first failure
modprobe -q loop; modprobe -q xfs; modprobe -q btrfs
for fs in ext4 xfs btrfs fedora; do
    truncate -s 512M "$work/$fs.img"
    mkdir -p "$m/$fs"
done
mkfs.ext4 -q -F "$work/ext4.img"
mkfs.xfs -q "$work/xfs.img"
mkfs.btrfs -q "$work/btrfs.img"
mkfs.btrfs -q "$work/fedora.img"
mount -o loop "$work/ext4.img" $m/ext4
mount -o loop "$work/xfs.img" $m/xfs
mount -o loop "$work/btrfs.img" $m/btrfs
btrfs -q subvolume create $m/btrfs/sub
mkdir -p $m/sub $m/ext4-bind
mount -o subvol=sub "$(findmnt -no SOURCE $m/btrfs)" $m/sub
mount --bind $m/ext4 $m/ext4-bind
# Fedora's layout: subvolumes root and home, the top level never mounted. Build it through a mount that is then removed.
fedora=$(losetup -f --show "$work/fedora.img")
mount "$fedora" $m/fedora && btrfs -q subvolume create $m/fedora/root && btrfs -q subvolume create $m/fedora/home
umount $m/fedora
mkdir -p $m/fhome && mount -o subvol=home "$fedora" $m/fhome
echo "statfs fsid: ext4 $(stat -f -c %i $m/ext4)  xfs $(stat -f -c %i $m/xfs)" \
     " btrfs-top $(stat -f -c %i $m/btrfs)  btrfs-sub $(stat -f -c %i $m/sub)"

set +e  # cases: a refused mark is a result, not a failure

# The probe's own root-only test first: if directory handles do not resolve here, nothing below can be read.
for dir in $m/ext4 $m/xfs $m/btrfs $m/btrfs/sub $m/sub; do
    printf 'test: resolve a directory handle on %s: ' "${dir#$m/}"
    VC_TEST_DIR=$dir "$tests" --ignored --quiet --test-threads=1 2>&1 | grep -E '^test result|panicked|left:|right:' |
        tr '\n' ' '
    echo
done

# 1. The plain case on each filesystem.
run_case "ext4: filesystem mark, writes through the marked mount" "" "--filesystem $m/ext4" "ops $m/ext4"
run_case "xfs: filesystem mark, writes through the marked mount" "" "--filesystem $m/xfs" "ops $m/xfs"
run_case "btrfs: filesystem mark on the top level, writes in the top level" "" "--filesystem $m/btrfs" \
    "ops $m/btrfs"

# 2. Other mounts and namespaces. The private namespace imitates ProtectSystem=strict: the watcher's view of the
#    filesystem is a read-only bind of its own, while the writer uses the host's mount.
private="unshare -m --propagation private sh -c 'mount -o remount,bind,ro $m/ext4 && exec \"\$0\" \"\$@\"'"
run_case "ext4: filesystem mark, writes through a bind mount" "" "--filesystem $m/ext4" "ops $m/ext4-bind"
run_case "ext4: filesystem mark, writes from another mount namespace" "" "--filesystem $m/ext4" \
    "unshare -m bash -c '$(declare -f ops); ops $m/ext4'"
run_case "ext4: filesystem mark, watcher in a private read-only namespace" "$private" "--filesystem $m/ext4" \
    "ops $m/ext4"
run_case "ext4: mount mark (the C++ design), watcher in the host namespace (control)" "" \
    "--content-only --mount $m/ext4" "ops $m/ext4"
run_case "ext4: mount mark (the C++ design), watcher in a private read-only namespace" "$private" \
    "--content-only --mount $m/ext4" "ops $m/ext4"

# 3 and 4. btrfs subvolumes.
run_case "btrfs: filesystem mark on the top level, writes in a subvolume through the top-level mount" "" \
    "--filesystem $m/btrfs" "ops $m/btrfs/sub"
run_case "btrfs: filesystem mark on the top level, writes through the subvolume's own mount" "" \
    "--filesystem $m/btrfs" "ops $m/sub"
run_case "btrfs: filesystem mark on the subvolume's own mount" "" "--filesystem $m/sub" "ops $m/sub"
run_case "btrfs: filesystem mark on a subvolume path under the top-level mount" "" "--filesystem $m/btrfs/sub" \
    "ops $m/btrfs/sub"
run_case "btrfs: mount mark with every event on the subvolume's own mount" "" "--mount $m/sub" \
    "ops $m/sub"
run_case "btrfs: mount mark, MODIFY and CLOSE_WRITE only, on the subvolume's own mount" "" \
    "--content-only --mount $m/sub" "ops $m/sub"

# 5. The decided approach.
toplevel="unshare -m --propagation private sh -c 'mkdir -p $work/top && mount -o ro,subvolid=5 $fedora $work/top \
    && findmnt -no TARGET,OPTIONS $work/top && exec \"\$0\" \"\$@\"'"
run_case "btrfs, Fedora layout: watcher mounts the top level read-only in its own namespace, writes through home" \
    "$toplevel" "--filesystem $work/top" "ops $m/fhome"
