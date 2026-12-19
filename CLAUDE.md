# CLAUDE.md

Notes for Claude Code sessions in this repository. Collaboration style and formatting live in the global
`~/CLAUDE.md` and are not repeated here.

## Read first

`docs/architecture.md` is the authority. Each choice in it is marked **decided** (with a date) or **proposed**. A
decided choice records what was rejected and why; reopen one only with new evidence, and say what the evidence is.
Proposed choices are open to challenge.

## State of the work

The Rust rewrite has its decisions, one measurement (`spikes/fanotify-fid/`, step 0), every component of step 1 and the
protocol and hub work of step 2: the sensor
in `crates/vc-sensor` (`vigilant-canined`: fanotify, filtering to the configured paths, and its end of the broker link),
the broker in `crates/vc-broker` (the sensor link, the SQLite alert store and its D-Bus API, guarded by polkit, and its
hub link), the notifier in `crates/vc-notify`, the messages and alert types the processes share in `crates/vc-proto`,
the D-Bus contract shared by the broker and its clients in `crates/vc-api`, the broker↔hub link (TLS policy,
certificates, enrolment) in `crates/vc-link`, the hub in `crates/vc-hub` (receiver, store, silence detection,
enrolment), the SQLite opening and migration both stores share in `crates/vc-sqlite`, and the app's first window in
`crates/vc-app`. The C++ tree was removed in
one commit and is at the tag `cpp-final` (`git show cpp-final:<path>`); it never ran against a real system, so it is a
source of ideas, not a parity target.
`carried-over/` holds the data worth keeping from it, with the defects each file has; absorb a file, or the part of one
a crate now uses, into that crate, fix its defects on the way, and remove what was absorbed in the same commit.

Work follows "Order of work" in the architecture doc; the verification scan is next. Flaws known and not yet fixed are
tests in `crates/vc-broker/tests/known_flaws.rs` and `crates/vc-sensor/tests/known_flaws_vm.rs`, marked `should_panic`:
a fix takes the mark off and moves the test to where it belongs.

## Coding principles

Production code follows the coding principles of `better-ai-code`, a submodule at `external/better-ai-code`. It is
pinned like a toolchain: moving it to a newer commit is a change of its own, and so is adopting each rule, skill or
prompt that repository grows. If the import below is empty, run `git submodule update --init`.

@external/better-ai-code/CODING_PRINCIPLES.md

In Rust a newtype costs nothing at run time, so the principles' cost question nearly always comes out "narrow the
type". Here that means, for example, a resolved path type rather than a `String`, an owned descriptor rather than a raw
`i32` (the probe's third bug was exactly that), and enums for every closed set of choices. `spikes/` is the
principles' prototype exception, with one limit: a bug found there still gets a test.

## Rules that come from how the C++ tree failed

- **A kernel-facing feature is not done without a test that provokes the real kernel event** and asserts on what
  arrives, run as root inside a `virtme-ng` VM. A mock of the kernel interface is not such a test.
- **A bug that is found gets a test, whenever one can be written**: one that fails on the code with the bug and
  passes on the fix, checked both ways. If it needs root it runs in the VM like any kernel-facing test.
- **Do not describe intended behaviour as achieved.** The C++ README listed every phase as complete for code that
  could not work. State what was run, where, and what it showed.
- **Parse attacker-influenced input outside root.** Journal text, configuration strings and network input belong to
  the broker and the hub, never the sensor.
- **Journal rules match identity on trusted fields only** (`_COMM`, `_EXE`, `_SYSTEMD_UNIT`, `_UID`);
  `SYSLOG_IDENTIFIER` and `MESSAGE` are written by the client. `carried-over/README.md` has the detail.

## Where to test

Kernel-facing tests run as root inside a `virtme-ng` VM booting the host's kernel: `scripts/vm-test.sh` runs every
`#[ignore]` test in the workspace there, against fixture filesystems `scripts/vm-guest.sh` makes, and needs nothing on
the host but `/dev/kvm`. In this workspace `#[ignore]` means exactly that; do not use it for anything else. Details of a
particular machine or network used for testing belong in `CLAUDE.local.md`, which is not committed.
