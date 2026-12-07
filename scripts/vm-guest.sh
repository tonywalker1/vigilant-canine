#!/bin/bash
# Inside the VM, as root (vm-test.sh starts it, with the file listing the test binaries): makes the fixture
# filesystems, then runs each test binary's ignored tests one at a time, so no two tests share a filesystem's event
# stream. The last line is the verdict vm-test.sh reads.
#
# Fixtures, exported to the tests:
#   VC_VM_EXT4, VC_VM_XFS     an empty filesystem, mounted
#   VC_VM_EXT4_BIND           a bind mount of VC_VM_EXT4
#   VC_VM_BTRFS_TOP           a btrfs top level (subvolid 5), with a subvolume `sub`
#   VC_VM_BTRFS_SUB           that subvolume, mounted on its own
set -uo pipefail
work=$(mktemp -d /tmp/vc-vm.XXXXXX)  # the VM's root is the host's, read-only; /tmp is writable
m=$work/mnt

setup() {
    set -e
    modprobe -q loop; modprobe -q xfs; modprobe -q btrfs
    for fs in ext4 xfs btrfs; do
        truncate -s 512M "$work/$fs.img"
        mkdir -p "$m/$fs"
    done
    mkfs.ext4 -q -F "$work/ext4.img"; mkfs.xfs -q "$work/xfs.img"; mkfs.btrfs -q "$work/btrfs.img"
    mount -o loop "$work/ext4.img" "$m/ext4"
    mount -o loop "$work/xfs.img" "$m/xfs"
    mount -o loop "$work/btrfs.img" "$m/btrfs"
    btrfs -q subvolume create "$m/btrfs/sub"
    mkdir -p "$m/sub" "$m/ext4-bind"
    mount -o subvol=sub "$(findmnt -no SOURCE "$m/btrfs")" "$m/sub"
    mount --bind "$m/ext4" "$m/ext4-bind"
    set +e
}

# Not `if ! (setup)`: bash ignores set -e inside a command whose status is tested, even a subshell that sets it itself,
# so a failing mkfs would carry on. A plain command with its status read afterwards keeps set -e in force.
(setup)
if [[ $? -ne 0 ]]; then
    echo "VM TESTS: FAIL (fixture setup)"
    exit 1
fi
export VC_VM_EXT4=$m/ext4 VC_VM_XFS=$m/xfs VC_VM_EXT4_BIND=$m/ext4-bind VC_VM_BTRFS_TOP=$m/btrfs VC_VM_BTRFS_SUB=$m/sub
echo "kernel $(uname -r)"

# $1 is a file listing the test binaries, one per line. Not the binaries themselves: vng passes the command on the
# kernel command line, base64-encoded, and x86 cuts that line at 2048 bytes, so a long list left the guest with a
# truncated command and the run hung without a word.
mapfile -t tests < "$1"
verdict=PASS
[[ ${#tests[@]} -gt 0 ]] || verdict="FAIL (no test binaries)"
for t in "${tests[@]}"; do
    echo "== $(basename "$t")"
    "$t" --ignored --test-threads=1 || verdict=FAIL
done
echo "VM TESTS: $verdict"
