# CLAUDE.md

Notes for Claude Code sessions in this repository. Collaboration style and formatting live in the global
`~/CLAUDE.md` and are not repeated here.

## Read first

`docs/architecture.md` is the authority. Each choice in it is marked **decided** (with a date) or **proposed**. A
decided choice records what was rejected and why; reopen one only with new evidence, and say what the evidence is.
Proposed choices are open to challenge.

## State of the work

The Rust rewrite has decisions and no code yet. The C++ tree was removed in one commit and is at the tag `cpp-final`
(`git show cpp-final:<path>`); it never ran against a real system, so it is a source of ideas, not a parity target.
`carried-over/` holds the data worth keeping from it, with the defects each file has; absorb a file into the crate that
owns it, fix its defects on the way, and delete it in the same commit.

Work follows "Order of work" in the architecture doc: measure fanotify first, then one event end to end through every
component, then deepen.

## Rules that come from how the C++ tree failed

- **A kernel-facing feature is not done without a test that provokes the real kernel event** and asserts on what
  arrives, run as root inside a `virtme-ng` VM. A mock of the kernel interface is not such a test.
- **Do not describe intended behaviour as achieved.** The C++ README listed every phase as complete for code that
  could not work. State what was run, where, and what it showed.
- **Parse attacker-influenced input outside root.** Journal text, configuration strings and network input belong to
  the broker and the hub, never the sensor.
- **Journal rules match identity on trusted fields only** (`_COMM`, `_EXE`, `_SYSTEMD_UNIT`, `_UID`);
  `SYSLOG_IDENTIFIER` and `MESSAGE` are written by the client. `carried-over/README.md` has the detail.

## Where to test

dev-sys (Debian 13, kernel 6.12) has ext4, xfs and btrfs mounted and the BPF LSM active, and can run libvirt guests
for hub tests. Anything needing root on dev-sys goes through the home-network repository's Ansible, not `sudo` typed
by the user.
