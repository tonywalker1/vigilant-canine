# Carried over from the C++ tree

What the C++ implementation got right enough to keep, removed from its code and parked here as data until the Rust crate
that owns it absorbs it. Each file, or each part of one (a table of `schema.sql`), is removed in the commit that absorbs
it; when this directory is empty, it goes too. The C++ tree itself is at the tag `cpp-final`; `git show
cpp-final:<path>` reads any file from it.

| File                                  | Goes to        | Known defects to fix on the way in                         |
|---------------------------------------|----------------|------------------------------------------------------------|
| `journal-rules.toml`                  | broker         | Most rules match forgeable fields; see below               |
| `schema.sql`                          | broker         | `audit_events` goes; paths as BLOB (`alerts` has moved)    |
| `config/*.toml.example`               | broker, sensor | Describe C++ options, the `[audit]` section included       |
| `systemd/vigilant-canined.service.in` | sensor         | See below                                                  |
| `systemd/tmpfiles.conf`               | sensor, broker | Directories owned by root; the broker runs as its own user |

## The journal rules can be forged

`systemd.journal-fields(7)`: "Fields prefixed with an underscore are trusted fields, i.e. fields that are implicitly
added by the journal and cannot be altered by client code." `SYSLOG_IDENTIFIER` and `MESSAGE` have no underscore, so
any local user can write an entry carrying both — `logger -t sshd 'Failed password for root'` produces one that every
`ssh_*` rule here accepts. Only `pkexec_command`, which matches `_COMM`, is keyed on a trusted field. The rewrite must
match on trusted fields (`_COMM`, `_EXE`, `_SYSTEMD_UNIT`, `_UID`, `_TRANSPORT`) and treat the untrusted ones as content
to search, never as identity.

Two rules are also noisy on any desktop: `polkit_auth` fires on every graphical login, since each session registers an
authentication agent, and `service_failed` matches "Failed to start" in any message from anyone.

## The unit file

Its hardening is the starting point for the sensor's unit, but it was written for a daemon that does not exist any
more:

- `ProtectHome=yes` hides every home directory from a daemon meant to watch the persistence paths in them.
- `Documentation=` points at `github.com/tony/vigilant-canine`, not this repository.
- `CAP_AUDIT_READ` and `Wants=auditd.service` belong to the audit monitor, which is gone. The sensor needs `CAP_BPF`
  and `CAP_PERFMON` instead (see `docs/architecture.md`).
- `SystemCallFilter=~@privileged` denies `bpf`, `fanotify_init`, `fanotify_mark` and `open_by_handle_at` (measured with
  `systemd-analyze syscall-filter @privileged`, systemd 257). The unit adds back only the two fanotify calls, so
  file-handle resolution would fail; `bpf` and `perf_event_open` must be allowed as well, and `@mount`, since the sensor
  mounts each btrfs top level itself (`docs/architecture.md`, "File integrity").

Not carried over, and readable at `cpp-final` if wanted: the retention policy and NOCOW reasoning
(`docs/plans/database-retention.md`, `docs/plans/cow-friendly-databases.md`), battery-aware scan pacing
(`src/power/`), and distribution and package-manager detection (`src/distro/`, `src/package/`).
