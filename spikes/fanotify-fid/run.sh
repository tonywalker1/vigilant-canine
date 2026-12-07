#!/bin/bash
# Builds the probe and runs measure.sh as root inside a virtme-ng VM that boots this host's own kernel. Needs nothing
# from the host but /dev/kvm; the VM sees the host's filesystem read-only and its loop filesystems are thrown away.
#
#     spikes/fanotify-fid/run.sh | tee spikes/fanotify-fid/results-$(uname -r).txt
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

# virtme-ng builds its initramfs around a statically linked busybox. Debian's busybox-static package conflicts with
# busybox, and installing it removes busybox, which initramfs-tools copies into every initramfs: on a host with a signed
# UKI that is a boot-chain change for the sake of a test tool. So take the binary out of the package without
# installing it. `apt-get download` checks the .deb against the signed archive index, as an install would.
cache=${XDG_CACHE_HOME:-$HOME/.cache}/vigilant-canine/busybox-static
if [[ ! -x $cache/usr/bin/busybox ]]; then
    mkdir -p "$cache"
    (cd "$cache" && apt-get download -q busybox-static >/dev/null && dpkg-deb -x busybox-static_*.deb . && rm -f ./*.deb)
fi

cargo build --release --quiet --manifest-path "$here/Cargo.toml"
# The tests that need root run inside the VM too, so build their binary and find it.
tests=$(cargo test --release --quiet --no-run --message-format=json --manifest-path "$here/Cargo.toml" |
        python3 -c 'import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
        print(m["executable"])')
# mkfs.* live in /usr/sbin, which is not on a user's PATH on Debian; the VM inherits this environment.
vng=(vng --run --user root --memory 2G --busybox "$cache/usr/bin/busybox"
     --exec "$here/measure.sh $here/target/release/fanotify-fid-probe $tests")
export PATH=$PATH:/usr/sbin:/sbin
if [[ -t 0 ]]; then
    "${vng[@]}"
else
    # vng refuses to start without a terminal ("not a valid pts"), which a Claude session or CI runner lacks; script(1)
    # gives it one, and the carriage returns the pty adds are taken back out.
    script -qefc "$(printf '%q ' "${vng[@]}")" /dev/null | tr -d '\r'
fi
