#!/bin/bash
# Runs the workspace's root-only tests -- every #[ignore] test, by this workspace's convention -- as root inside a
# virtme-ng VM that boots this host's own kernel. Needs nothing from the host but /dev/kvm: the VM sees the host's
# filesystem read-only, and vm-guest.sh gives the tests throwaway ext4, xfs and btrfs filesystems to work on.
#
#     scripts/vm-test.sh            # exits non-zero if any test fails
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)

# virtme-ng builds its initramfs around a statically linked busybox. Debian's busybox-static conflicts with busybox,
# which initramfs-tools copies into every initramfs, so installing it changes the boot chain for the sake of a test
# tool. Take the binary out of the package instead; `apt-get download` checks it against the signed archive index.
cache=${XDG_CACHE_HOME:-$HOME/.cache}/vigilant-canine/busybox-static
if [[ ! -x $cache/usr/bin/busybox ]]; then
    mkdir -p "$cache"
    (cd "$cache" && apt-get download -q busybox-static >/dev/null && dpkg-deb -x busybox-static_*.deb . && rm -f ./*.deb)
fi

mapfile -t tests < <(cargo test --workspace --quiet --no-run --message-format=json --manifest-path "$root/Cargo.toml" |
    python3 -c 'import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
        print(m["executable"])')

# The guest reads the list from the host's filesystem, which it sees read-only; see vm-guest.sh for why not argv.
list=$root/target/vm-tests.list
printf '%s\n' "${tests[@]}" > "$list"
# A guest that never reaches its script (as when the test list overflowed the kernel command line) waits for ever;
# bound it, with --foreground so vng keeps the terminal it insists on.
# --disable-microvm: on Debian's 6.12.121 kernel the guest stops at "ACPI: Core revision" on qemu's microvm machine
# and never reaches its script; on the standard machine it boots in seconds (measured 2026-12-14; 6.12.118 booted on
# microvm). The cost is a second or two of boot.
vng=(timeout --foreground 900 vng --run --disable-microvm --user root --memory 2G --busybox "$cache/usr/bin/busybox"
     --exec "$root/scripts/vm-guest.sh $list")
export PATH=$PATH:/usr/sbin:/sbin  # mkfs.* live in /usr/sbin, not on a user's PATH on Debian; the VM inherits it
log=$(mktemp)
trap 'rm -f "$log"' EXIT
if [[ -t 0 ]]; then
    "${vng[@]}" | tee "$log"
else
    # vng refuses to start without a terminal ("not a valid pts"); script(1) gives it one in a Claude session or CI.
    # sed -u, not tr: tr buffers into a pipe, so a run killed by the timeout left nothing in the log.
    script -qefc "$(printf '%q ' "${vng[@]}")" /dev/null | sed -u 's/\r$//' | tee "$log"
fi
# vng's own exit status does not carry the guest's, so the guest's last line does.
tail -n 1 "$log" | grep -qx 'VM TESTS: PASS'
