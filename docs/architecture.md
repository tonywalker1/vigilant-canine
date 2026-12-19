# Vigilant Canine — Architecture

This is the design for the Rust rewrite. The C++ implementation it replaces, with the
`README.md` and `docs/plans/` that described it, is at the tag `cpp-final`; where they disagree with this file, this
file wins.

Each design choice below is marked **decided** (by Tony, with the date) or **proposed** (written down for review, not
yet agreed). The open decisions are collected at the end.

## Purpose and audience

Vigilant Canine watches a household's Linux machines — a few desktops and laptops, perhaps a small server — and says
so, plainly, when something on one of them changes in a way it should not. **Decided (2026-12-06):** the unit is the
home network, not a single machine. The household has one person who installs and looks after things and others who
just use them. Neither is a security professional, and it is not enterprise software, so it does not compete with
OSSEC, Wazuh, Falco or Tetragon.

The design principles carried over from the original are still the ones that matter:

- **Simple enough to be used.** Security that is correct but unused protects nothing. Every feature has to be
  explainable to the person who installs it, and every alert has to be actionable by the person who receives it.
- **Low resource use.** It runs on laptops on battery. Nothing polls in a tight loop, and full scans are paced.
- **Privilege separation.** The smallest possible amount of code runs as root, and none of it talks to the network or
  parses input that another user controls.
- **Distribution-shippable.** Sane defaults, no mandatory UI, systemd-managed, packaged as .deb first and .rpm second.

## Threat model, and its honest limits

What it is for:

- Tampering with system files and configuration: binaries under `/usr`, files under `/etc` that should not change.
- **Persistence** in places a user's session executes from: `~/.config/autostart`, `~/.config/systemd/user`,
  `~/.local/bin`, shell rc files, `~/.ssh/authorized_keys`. These are the high-value paths on a desktop, and the ones
  nothing on a stock distribution watches.
- Authentication abuse: repeated failures, logins from unexpected places, privilege escalation.
- Programs executed from places programs should not run from (`/tmp`, `/dev/shm`, a browser's download directory),
  kernel modules loaded at runtime.
- Posture that has drifted: Secure Boot turned off, a disk that no longer unlocks from the TPM, a firewall that is not
  running, security updates left unapplied.
- **A machine that goes quiet.**

What it cannot do: an attacker with root on a host can stop that host's daemon, make its local records say anything,
and, with the broker's key, go on sending the hub heartbeats that say all is well. So silence and reported health catch
a machine that is off, broken or carelessly attacked, not a careful attacker with root. What the hub does guarantee is
narrower and still worth having: **an alert already sent cannot be recalled**. The attack has to be noticed, and sent,
before root is complete, which is why the sensor sends at once and why the high-value paths are the ones an attacker
needs on the way to root. Once built, off-host baselines add a second such record.

For the same reason **acknowledging an alert never hides it on the hub**. Whoever administers a host, or has taken it
over, can acknowledge its alerts there; that is a note on the host's own copy, and the hub's is unaffected.

It detects; it does not prevent. Prevention is a possible future (see eBPF below), not a goal of this design.

## Components

```
 ┌──────────────── each host ─────────────────────────────────────────┐
 │                                                                    │
 │  vigilant-canined          root, reduced capabilities, no network  │
 │   fanotify · eBPF · posture checks · paced verification scans      │
 │          │  narrow message stream over a Unix socket               │
 │          ▼                                                         │
 │  vigilant-canine-broker    unprivileged system user                │
 │   journal reader · rules and correlation · SQLite store            │
 │   D-Bus API on the system bus, authorised by polkit                │
 │   hub client: store-and-forward ────────────────────────┐          │
 │          │ system D-Bus                                 │          │
 │          ▼                                              │          │
 │  vigilant-canine-notify (per user session)              │          │
 │  vigilant-canine        (GTK app)                       │          │
 └─────────────────────────────────────────────────────────│──────────┘
                                                           │ mutual TLS
 ┌──────────────── one host in the household ──────────────▼──────────┐
 │  vigilant-canine-hub       unprivileged, listens on the LAN        │
 │   enrolment · network-wide store · off-host baselines              │
 │   silence detection · outbound mail and daily digest               │
 └────────────────────────────────────────────────────────────────────┘
```

Four processes, with the local API on the system D-Bus and polkit (decided, 2026-12-06). Rejected: one root daemon, as
in C++, because journal text, which any local user can write, would be parsed as root; and varlink in place of D-Bus,
because it has no broadcast signals for the notifier and polkit is reached over D-Bus regardless.

### vigilant-canined — the sensor (decided, 2026-12-06)

The only process that runs as root, with its capability set bounded to what the kernel interfaces need
(`CAP_SYS_ADMIN` for filesystem-wide fanotify marks, `CAP_DAC_READ_SEARCH` for `open_by_handle_at`, `CAP_BPF` and
`CAP_PERFMON` for eBPF). It collects and does nothing else: no rule evaluation beyond the in-kernel filtering eBPF
already does, no database, no D-Bus methods, no network (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`). It writes a
stream of typed events to the broker over a Unix socket and accepts back a handful of commands — rescan, reload —
whose schema is fixed and small.

Keeping rules out of the sensor is the main change from the C++ daemon, which ran rules, correlation, storage and
notification as root. Rules are where configuration and attacker-influenced strings meet; they belong in the
unprivileged process.

**The sensor–broker channel** (decided, 2026-12-07) is a Unix `SOCK_SEQPACKET` socket at
`/run/vigilant-canine/sensor.sock`, on which the sensor listens. The kernel keeps each message's boundaries, so root
parses no framing. Messages are `postcard`-encoded versioned enums from `vc-proto`, with paths carried as bytes, since a
Linux file name need not be UTF-8. The sensor accepts a connection only from the broker's user, checked with
`SO_PEERCRED`, and what it parses from the broker is a handful of command variants. Rejected: JSON lines (root would run
a general parser on the broker's input, and non-UTF-8 paths need escaping) and D-Bus (a bus library and daemon on root's
input path for no gain).

**Filtering** (decided, 2026-12-07) happens in the sensor. A filesystem mark reports every change on the
filesystem, and on a desktop most of them are in caches and browser profiles; only changes under the paths in the
`[sensor]` table of `/etc/vigilant-canine/config.toml` leave the sensor. A rename is sent, with both ends, if either
end is watched, so the broker sees where a watched file went. A change the sensor cannot place (its directory was
removed before it was resolved, and never resolved earlier) is sent with its name alone: a spurious change costs the
broker a lookup, a missed one a detection. The list is root's configuration, so filtering parses nothing an attacker
writes, and it keeps the channel's volume to what the broker will act on. Rejected: filtering in the broker, which
would carry every write on the filesystem across the socket to be discarded there. Watched paths are canonicalised
when read, as far as they exist, because the kernel reports real paths and `/bin` is a symlink on a merged-`/usr`
system; the part that does not exist yet is kept as written, so a directory created later is watched.

While no broker is connected the sensor reads and discards changes. The verification scan (below, "File integrity") is
to make that safe, by running each time a broker connects; **it is not built, so today such a change goes unreported**,
as does one lost when the kernel's queue overflows. A broker that does not read for five seconds is dropped, so it
cannot stall root. Not yet: `Rescan` and `Reload` are accepted and logged but do nothing, and each filesystem's handles
are resolved through the first watched directory on it, which gives wrong paths for a watched directory that is a bind
mount of a subtree (unmeasured). The resolver keeps that directory open, so a filesystem the sensor watches cannot be
unmounted except lazily, or by stopping the sensor.

**Coverage** (built 2026-12-18). The sensor says which configured places it watches and, for each it cannot, why. It
says so when the broker connects, when it changes, and every minute, and a broker that hears nothing for three minutes
takes the sensor to have hung and reconnects. One place that cannot be watched, such as a btrfs subvolume, is a reported
gap; before, the sensor refused to start and the host had nothing. The sensor looks again whenever the host's mounts
change, so a home directory mounted at login is marked then, where the first sensor stayed on the empty directory
underneath. A place that does not exist yet is no gap: the filesystem it will appear on is watched.

### vigilant-canine-broker — the local service (decided, 2026-12-06)

Runs as a dedicated system user with a `StateDirectory` and membership in `systemd-journal`. It owns:

- **The journal reader.** Log lines are text any local user can write (`logger`), which makes the journal the most
  attacker-controlled input this program parses. It needs only journal read access, not root, so it lives here.
- **Rules and correlation**: the journal rule set, threshold and time-window aggregation, deduplication.
- **The local store**: SQLite, with the retention and NOCOW handling the C++ version already had.
- **The local API**: a D-Bus interface on the system bus, `io.github.tonywalker1.VigilantCanine1`. Reading alerts
  and acknowledging them are polkit actions, so access follows the distribution's own admin policy rather than socket
  file modes. This replaces the HTTP-over-Unix-socket API: no browser can reach a Unix socket, and D-Bus with polkit
  is how firewalld, fwupd and NetworkManager present themselves to their user interfaces.
- **The hub client**: forwards alerts and periodic summaries, queueing on disk while the hub is unreachable, so a laptop
  that was asleep or away catches up when it returns. Built for alerts (`crates/vc-broker/src/hub_link.rs`): each alert
  carries a `forwarded` mark, set only once the hub answers `Stored` for it, so the store is the queue and an alert
  interrupted in flight is sent again and stored once. A hub that speaks no version this broker does is logged and
  retried, and the alerts wait. Alerts from before enrolment are forwarded too, so a host enrolled late gives the hub
  its history. With nothing to send, the link says `Heartbeat` every five minutes, with the host's settled health, and
  at once when that changes; a failed connection is retried after 5 seconds, doubling to 5 minutes. A host is enrolled
  from a terminal, as the broker's user, with the code the hub shows: `sudo -u vigilant-canine vigilant-canine-broker
  enrol HUB CODE`. The result is one 0600 file in the state directory (the hub's name, the CA, the host's certificate
  and key), which the running broker looks for once a minute, so enrolling needs no restart.

**Its inputs run on threads** (decided, 2026-12-07): one per input — the sensor link now, D-Bus, the journal and the hub
client as they arrive — each passing what it receives over a channel to the one thread that owns the SQLite connection.
The libraries have blocking interfaces (`rusqlite`, `rustls` over a `TcpStream`, `sd-journal`), except zbus, whose 6.x
API is async only; its thread stays inside `zbus::block_on`, which runs zbus's own small runtime on that thread, and a
method's round trip to the store thread runs on that runtime's blocking pool. So the broker has no general async
runtime, and a stack read under `gdb` or `strace` says what each thread is waiting on. Rejected: `tokio` (a large
dependency tree in a security daemon, with the synchronous parts bridged into it regardless) and `smol` (the same shape
with less around it for TLS and timers).

The broker connects to the sensor and believes the socket only if `SO_PEERCRED` says root holds it. A sensor that has
not started, or has restarted, is waited for with a backoff from half a second to thirty. In this first slice each
change the sensor sends is stored as one alert; rules and deduplication come later ("Order of work").

**This host's health** (built 2026-12-18) is whether there is a sensor and what it covers: `watching`, `partly` or
`not_watching`. Before this, a stopped sensor left the broker, its heartbeats and the app all saying that everything
was well. The broker keeps two views of it. The current one changes at once and is what the app shows. The settled one
changes only when a state has lasted a minute, and is what raises an alert (category `monitoring`, source `broker`) and
goes to the hub, so a sensor restarted by an upgrade is not reported, and one that keeps crashing is, however briefly it
returns each time. Trouble already reported is not reported again because the broker restarted.

**The local API** (built 2026-12-14): `ListAlerts(u limit)`, which returns the unacknowledged first so that no number of
others can hide one, `GetAlert(x id)` and `Acknowledge(x id)`, and since 2026-12-18 `GetHealth()`, on
`/io/github/tonywalker1/VigilantCanine1`, each guarded by a polkit action (`...VigilantCanine1.read`, `...acknowledge`),
and the signals `AlertRaised(x id, s severity)` and `HealthChanged()`, which is a cue to ask. An alert crosses the bus
as `(xsssaysbs)`, its path as bytes, since a D-Bus string must be UTF-8. polkit is asked with the caller's unique bus
name as the subject, may prompt only if the caller's message allows interactive authorisation, and a broker that cannot
reach polkit refuses. Two decisions (2026-12-14):

- **Administrators read and acknowledge without a prompt; everyone else is asked for an administrator's password.**
  A polkit rule grants the groups that hold sudo (`sudo`, `wheel`) in a local, active session; the actions' defaults
  are `auth_admin_keep`. An alert can name a file in any user's home, so reading alerts is not every user's business,
  and a prompt on every read would make the notifier useless. Rejected: any active user (every person at the console
  sees every alert) and always prompting (every notification a password dialog). The cost: a household member who is
  not an administrator sees no alert text without an administrator's password.
- **`AlertRaised` carries the id and severity only.** A signal reaches every listener the bus policy admits before
  polkit is asked anything, so what an alert says is fetched with `GetAlert`. Rejected: the summary in the signal,
  which would hand every local user every alert's text, paths included.

### vigilant-canine-hub — the household view (separate process decided, 2026-12-06; receiver and silence built 2026-12-15)

One machine in the household — whichever is always on — also runs the hub. A separate process and unit, so the other
hosts open no listening port at all, and the code that parses network input is not present on them.

- **Enrolment** (decided, 2026-12-06). Each host is enrolled once and holds a client certificate from the hub's own
  small CA; the hub listens with mutual TLS (rustls) and accepts nothing from an unenrolled peer. To enrol, the hub
  (its CLI, or an admin's app) shows a short single-use word code, magic-wormhole style, valid for minutes; it is
  entered on the new host, with word-list completion in the app. Both ends run a PAKE over the code, so the code never
  crosses the network, an eavesdropper learns nothing, and an attacker gets one guess before the code is void. The
  authenticated channel carries the hub's CA certificate to the host and the host's public key to the hub. Removing a
  host is the hub forgetting its certificate; a CA that issues only to itself needs no revocation lists. Rejected:
  comparing a fingerprint on both screens (needs both at once, and fails by habitual "yes") and a one-time token file
  (the transfer is the hard part, and a stray token is a credential).
- **How enrolment runs** (decided, 2026-12-15; built in `crates/vc-link`). The hub opens a second port (47461) only
  while a code is live, so the always-open port parses nothing from an unauthenticated peer. The host connects with
  TLS but cannot check the hub's certificate yet. Inside that session both ends run SPAKE2 (RustCrypto `spake2` 0.4,
  the variant magic-wormhole has used for years) and prove the derived key to each other with an HMAC over the TLS
  session's exporter secret, the hub first. A machine in the middle holds two TLS sessions with two exporters, so it
  fails even if it knows the code. The first connection that offers a PAKE message spends the code, whatever its
  outcome; one that never does, such as a port scan, costs nothing. The code is two words from the BIP-39 English list
  (MIT), whose words differ in their first four letters, so four letters of each are enough to type. Two words are 22
  bits, ample for a code that allows one guess and lapses after ten minutes. Rejected: implementing CPace ourselves
  (the `cpace` crate was last released in 2020, and a protocol of our own has no other users or tests), and a long code
  with no PAKE (about ten words to type, since a short code would fall to an offline attack). `spake2` is not RFC 9382
  and has never been independently audited; the TLS around it, and the one-guess rule, are what limit the cost of a
  flaw in it.
- **The report link** (decided, 2026-12-15; built in `crates/vc-link`). Port 47460, mutual TLS on rustls with
  aws-lc-rs, TLS 1.3 only, and `X25519MLKEM768` as the only key exchange, the fleet's sshd stance: a session recorded
  today cannot be decrypted by a quantum computer later. Every key is Ed25519; signatures stay classical until the
  ecosystem has post-quantum ones. Each certificate does one job. The hub's is a server certificate for the fixed name
  `hub.vigilant-canine.invalid`, which every host checks whatever address it dialled; the hub issues itself a fresh one
  with a fresh key at every start, so only the CA key needs protecting at rest. A host's is a client certificate and
  nothing else, valid ten years, since hosts cannot yet renew; a lapsed certificate shows up as silence. Inside the
  TLS, messages are postcard frames (`vc_proto::hub`), and the hub serves each connection on a thread of its own, as
  the broker serves its inputs. Rejected: system OpenSSL under rustls (fixes through apt, as with SQLite, but a
  less-travelled provider), and HTTP on hyper and tokio (an HTTP parser and an async runtime on the one process that
  faces the network). The cost of aws-lc-rs: AWS-LC is C linked into the binary, so its fixes reach hosts only when we
  rebuild.
- **Store-and-forward receiver**, with its own SQLite store of every host's alerts (built in `crates/vc-hub`). TLS
  admits any certificate the CA issued; the store then decides, by the certificate's SHA-256 fingerprint, whether it
  still belongs to an enrolled host, so removing a host takes effect at its next connection. An alert is acknowledged
  with `Stored` only once it is committed. It is known by its `uid`, 16 random bytes the broker's store gives it, so one
  resent after a lost acknowledgement is stored once. The first hub went by the host's own row number, which begins
  again when a host loses its database or restores a backup: it then answered `Stored` for new alerts and kept none of
  them (fixed 2026-12-18). The hub's own alerts carry a category (`silence`) and a source (`hub`) that it accepts from
  no host.
- **Versions** (built 2026-12-18). Hosts and hub are upgraded at different times, so each side opens with the range of
  protocol versions it speaks and they use the newest both do. With none in common the hub says so before closing, and
  both ends log it with the versions each speaks. A category or source is a checked name, not a closed set, so a hub
  stores one it has never heard of and an older hub does not stop a newer host from reporting. The bytes of the opening
  messages are held by a test, since they can never change.
- **Strangers at the door** (built 2026-12-18). Anyone on the LAN can connect; only an enrolled host can prove itself.
  Connections not yet proved are counted apart, at most 32 and at most 8 from one address, each with ten seconds in all
  to finish however it paces itself, and a new one closes the oldest instead of being refused. An enrolled host holds
  one connection, the latest. The first hub had one limit of 64 for both, and 64 silent connections kept every host out
  for as long as they cared to. Enrolment still serves one connection at a time, with five seconds for each to begin,
  so while a code is live a persistent stranger can hold it up, though not learn or spend the code without guessing.
- **Silence detection** (built in `crates/vc-hub`). A host that has not reported for longer than its allowance raises a
  warning on the hub, once, and an informational alert when it reports again. This is what turns "root can stop the
  daemon" from invisible to visible. The allowance follows the kind of host, given at enrolment (`enrol --kind`): a
  server should never be quiet, a desktop may be off overnight, a laptop may be away for a week, so the defaults are
  2 hours, 16 hours and 7 days, set in `[silence]` in `/etc/vigilant-canine/hub.toml`. Any message counts as
  reporting, a heartbeat included; a host that has never reported is measured from its enrolment. The hub calls nobody
  silent until it has itself been listening for fifteen minutes under a steady clock, so a hub that was off, suspended
  or had its clock set does not report every host at once (2026-12-18). `hosts` also shows a host that reports but is
  not, or only partly, watched.
- **Running it.** The unit (`crates/vc-hub/data/`) runs the hub as its own locked system user, with no capability and
  no address family but IPv4 and IPv6; its CA and store are in a state directory only that user can read. The
  commands (`enrol`, `hosts`, `remove`) run from a terminal as the same user, `sudo -u vigilant-canine-hub
  vigilant-canine-hub enrol`, and refuse to run as root, which would leave files the daemon cannot read. They share
  the store with the daemon through SQLite's locking, and the CA file is written once, by whichever process gets there
  first.
- **Off-host baselines.** Hosts report the hashes of their watched files at each verification pass; the hub keeps its
  own record and compares. Two hosts with the same package version should hold identical files, so the network also
  gives a cross-check no single host has: a file that differs from the same package's file on its siblings is
  suspicious on its face.
- **Outbound notification** (decided, 2026-12-06): mail, handed to `/usr/sbin/sendmail`, so the hub holds no SMTP
  credentials and the machine's own mail system (msmtp, Postfix) delivers. A **daily digest goes out even when nothing
  happened**: a dead hub sends nothing, which looks exactly like a quiet day, so the missing digest is the alarm for the
  hub itself. A webhook (one HTTP POST target, reaching ntfy, Gotify or Home Assistant, carrying a summary only) is the
  expected next channel; native ntfy was rejected as one service a webhook already reaches.

**Viewers** (decided, 2026-12-06). The hub marks some enrolled hosts as viewers, at enrolment or later. Only a
viewer's broker may fetch the household view; every other host sees its own alerts and nothing more. On a viewer,
polkit still decides which local users may ask, so the hub chooses the machines and each machine's own admin policy
chooses the people. Rejected: every host a viewer (any host's admin, or any compromised broker, would see the whole
household) and the view on the hub alone (useless when the hub is headless).

**The hub cannot command hosts.** Hosts push; the hub acknowledges. Nothing flows from the hub to a host that changes
the host's behaviour, so taking over the hub reveals the household's alerts but grants nothing on any other machine.

### vigilant-canine-notify — desktop notifications (decided, 2026-12-06; built 2026-12-14)

A small per-session agent (systemd user unit, with an XDG autostart fallback) that subscribes to the broker's D-Bus
signals and posts freedesktop notifications. The C++ daemon tried to post notifications itself, from root, on a
session bus that does not exist for a system service; the notification has to be posted from inside the user's
session, and this is the process that does it.

The system bus lets any connection send any signal, so an `AlertRaised` naming the broker's interface proves nothing.
The notifier hears the signal only from the current owner of the broker's name, which the bus policy reserves for the
broker's user. It then treats the signal as a cue only: the alert's text and severity come from `GetAlert`, a call to
that name, which a forger cannot answer. A second notifier in the same session finds the notifier's session-bus name
taken and exits, rather than posting every alert twice. The broker likewise never hands its own name to a second
broker. Three decisions (2026-12-14):

- **A user who may not read alerts is told only that there is one, and how severe.** polkit refuses that user's
  `GetAlert`, and the notifier posts "Security warning: an administrator can see what it was." It never asks polkit to
  prompt. Rejected: asking for an administrator's password (a dialog that appears unbidden teaches people to type that
  password into whatever asks for it) and posting nothing (the person at the machine would never learn anything
  happened).
- **A notification has no actions.** An alert is acknowledged in the app, where its whole context is shown. Clicking
  the notification opens the app: each one names the app's desktop entry in its `desktop-entry` hint, and GNOME Shell
  opens that app when a notification with no default action is clicked (read in GNOME Shell 48's
  `notificationDaemon.js`; not yet tried on a desktop with the packages installed). Rejected: an Acknowledge button,
  because dismissing a security popup without reading it becomes a habit.
- **Bursts are coalesced.** An alert that arrives within two seconds of the one before joins the notification on
  screen, which is updated in place at most once every two seconds and shows the count and the latest summary at its
  own severity. An alert more severe than the notification on screen always gets one of its own, because the server
  sets how prominently it shows a notification from the urgency it had when first posted. Rejected: one notification
  per alert, which before deduplication would be hundreds of popups for one recursive copy.

### vigilant-canine — the GTK app (decided: GTK, 2026-12-05; first window built 2026-12-16)

GTK 4 with libadwaita, in Rust, app ID `io.github.tonywalker1.VigilantCanine`. It talks only to the local broker over
D-Bus and holds no credentials of its own; when the broker is enrolled with a hub, the broker fetches the household
view on the app's behalf. The one screen that matters most is "is everything all right?" — a host list with a clear
yes or no for each — and every alert must say what happened, on which machine, and what to do about it.

Written with `gtk4-rs` directly, each screen a GObject subclass with a composite template in Blueprint, compiled from
`build.rs` by `blueprint-compiler` (decided, 2026-12-06). It is the route GNOME's own Rust apps take (Fractal, Loupe,
Snapshot), so GNOME's documentation, translation tooling and examples apply unchanged; the subclassing boilerplate is
mechanical. Rejected: `relm4` (less code, but a layer that trails gtk4-rs and libadwaita releases, with opaque macro
errors) and GtkBuilder XML (verbose to write and review).

The first window (built 2026-12-16) shows this computer only. Two decisions (2026-12-16):

- **The status, then the alerts.** The window opens on a clear answer, "No alerts need attention" or "2 alerts need
  attention", with the alerts that need it below and the acknowledged ones under "Earlier". An alert opens on a page of
  its own: what happened, when, the file, what to do about it, and Acknowledge. A host that is not a viewer only ever
  sees its own alerts, so most machines will show one host forever. A viewer will put a host list in front of this
  same page. Rejected: a host list from the start, which costs every single-host machine a click that shows nothing.
- **polkit prompts only after a click.** Alerts are first read without allowing a prompt, so a person who is not an
  administrator sees "Alerts are locked" and an Unlock button, GNOME Settings' padlock, which reads again allowing one.
  This keeps the notifier's rule that no password dialog appears unbidden, including when a notification click opened
  the app. Acknowledge always allows a prompt, since it follows a click. With `auth_admin_keep`, one password lasts
  polkit's five minutes. Rejected: prompting on opening (a notification click becomes a password dialog) and never
  prompting (a household member with the administrator's password could not use the app).

The window reads the alerts again when the broker raises one and when the broker's name changes hands, so it follows
the broker starting, stopping and restarting. A broker's text, a summary or a path, is never shown as markup. Its tests
run the real broker on a private bus with a stand-in polkit, and draw on a private Broadway display with a private
session bus, so `cargo test` needs no desktop and touches none.

A Cockpit page is the candidate for headless hosts later. It would use the same D-Bus interface.

## Detection, by sensor

### File integrity — fanotify (filesystem marks decided, 2026-12-07; btrfs decided, 2026-12-07)

**Filesystem marks** (decided, 2026-12-07, on the measurements below and the VM suite that holds them):
filesystem-wide marks (`FAN_MARK_FILESYSTEM`) reporting directory handle and name (`FAN_REPORT_DFID_NAME`), resolved
with `open_by_handle_at`, replacing the C++ code's mount marks. A filesystem mark sees a write whichever mount and
namespace it came through, and DFID_NAME reports creations, deletions and renames, which mount marks cannot ask for.

Real-time events say *that* something changed. A paced verification scan, battery-aware as in the C++ scanner, says
whether the content still matches. It is not built yet. Two decisions (2026-12-18):

- **The sensor hashes; the broker stores and compares.** Only root can read every watched file, and the sensor is the
  only root process, so it walks the watched places and sends each file's BLAKE3 hash and metadata. It keeps no record
  and passes no judgement: the baseline, the package manager's records (`dpkg`'s md5sums, `rpm`'s SHA-256 digests) and
  the comparison are the broker's. The scan runs when a broker connects and after a queue overflow, as well as on its
  timer, and it is what finds a change the events missed. Rejected: a baseline in the sensor (a database, package
  formats and policy as root) and the broker reading files itself (it would need to read every user's home).
- **An upgrade is one entry, not thousands.** When watched files change while the package manager runs, the broker waits
  for it to finish, checks the changed files against its records, and shows one "software updated" entry for those that
  match; any that does not match is an alert as usual. Measured on 2026-12-18: 1,000 files replaced as `dpkg` does it
  send 5,000 messages, each an alert today. Rejected: ignoring changes while the package manager runs, which would give
  an attacker a time to act in.

**Known flaws in the events** (measured in the VM, 2026-12-18; each is held by a test in
`crates/vc-sensor/tests/known_flaws_vm.rs` that its fix must turn round):

- **Renaming a parent** of a watched place, writing into it under its other name and renaming it back puts a file in
  `~/.config/autostart` with nothing reported, because neither name of the rename is under a watched path.
- **A write through a hard link** made outside the watched places changes a watched file with nothing reported.
- **Deleting an unwatched tree** reports changes whose directory was gone before it could be resolved.
- **An overflow of the queue, or a time without a broker**, loses the changes in it. Any user can cause the first:
  200,000 rounds of create, write and delete in 2.5 seconds did it three times.

**Measured** in a virtme-ng VM booting Debian 13's kernel 6.12.118, on throwaway ext4, xfs and btrfs filesystems
(`spikes/fanotify-fid/`; `run.sh` reproduces it, and the full output is beside it):

- **ext4, xfs and the btrfs top level** accept the mark, and all six operations tried (mkdir, create and write, chmod,
  rename, unlink, rmdir) arrive with the directory resolved to a path and the entry's name. A rename arrives once as
  `FAN_RENAME` with both old and new names, as well as the `MOVED_FROM`/`MOVED_TO` pair. The kernel merges queued events
  as it likes: the committed run shows `MODIFY|CLOSE_WRITE` as one event throughout, an earlier run delivered them
  separately once, so nothing may depend on merging.
- **Other mounts and namespaces:** the mark sees writes through a bind mount, from another mount namespace, and with the
  watcher in a private namespace whose view is a read-only bind, as `ProtectSystem=strict` gives a service.
- **The C++ design measured:** a mount mark may ask only for content events (`MODIFY`, `CLOSE_WRITE`; any inode event is
  `EINVAL`), and from inside that private read-only namespace it saw **nothing** of writes made through the host's
  mount, while the same mark in the host namespace saw them. The C++ daemon, running under `ProtectSystem=`, saw at most
  its own writes.
- **btrfs subvolumes:** a filesystem mark on a subvolume is refused with `EXDEV`, whether reached through its own mount
  or as a path under the top level, and a mount mark on a subvolume's mount is `EINVAL` with inode events and `EXDEV`
  without. A filesystem mark on the **top level** (subvolid 5) sees writes in every subvolume, even those made through
  the subvolume's own mount; handles resolve to paths under the top-level mount (`<top>/sub/d`, not `/home/d`), and the
  event carries the top level's fsid, not the subvolume's.

**btrfs: the sensor mounts the top level privately** (decided, 2026-12-07). On a btrfs installation that mounts
subvolumes rather than the top level at `/` and `/home` (Fedora's default, and openSUSE's), no mark can go on what the
host mounts. So the sensor mounts each btrfs filesystem's top level (`subvolid=5`) read-only, `nosuid`, `nodev` and
`noexec`, in its own mount namespace, marks that, and translates each resolved path from the subvolume's place under the
top level to where the host mounts it, using the root column of the host's `/proc/1/mountinfo`. The fsid cannot tell
subvolumes apart; the path can. A path in a subvolume the host does not mount (a snapshot, a container's storage) has no
host path, and is reported against the filesystem and its subvolume instead.

Measured on that layout (`root` and `home` subvolumes, only `home` mounted, read-write): the sensor-side read-only
top-level mount is accepted alongside it, and every operation made through the host's `/home` arrives resolved to
`<top>/home/...`, the host's mountinfo root column for that mount being `/home`.

What it costs: the sensor's unit must allow mount system calls (`@mount` in `SystemCallFilter=`), which `ProtectSystem=`
already places in a private namespace, and the sensor holds a view of every subvolume, snapshots included, which it
already could reach as root. Rejected: watching only filesystems the host mounts at their top level, which leaves
Fedora's `/` and `/home` unwatched.

A directory handle names nothing once the directory is gone: `open_by_handle_at` returns `ESTALE`, and
`crates/vc-sensor/tests/fanotify_vm.rs` holds the kernel to that. So a change inside a directory must be resolved before
the directory is removed, or from a path remembered for that handle earlier; the sensor will keep such a cache,
invalidated by the rename and delete events that change it.

Not yet measured: kernels other than 6.12, and overlayfs (container storage).

### Logs — the systemd journal (proposed)

Read by the broker, not the sensor (see above). The C++ default rule set — sshd, sudo and PAM failures, invalid users,
sudo, su and pkexec use, service failures, kernel segfaults — is in `carried-over/journal-rules.toml`. Nine of its ten
rules match only on fields the logging client writes (`SYSLOG_IDENTIFIER`, `MESSAGE`), so `logger -t sshd` forges an
sshd alert. The rewrite matches identity on the journal's trusted fields (`_COMM`, `_EXE`, `_SYSTEMD_UNIT`, `_UID`) and
treats the rest as content.

### Processes and the kernel — eBPF (decided, 2026-12-06)

Replaces the Linux audit subsystem. The C++ audit monitor never subscribed to the audit stream it read from, and the
approach had deeper costs: it depends on audit rules it may not be allowed to load, and audit's per-syscall records
are heavy for what a household needs. eBPF programs, written in Rust with `aya`, filter in the kernel and send only what
matters: program execution with its path and parent, credential changes, kernel module loads.

**Attach points: tracepoints first, LSM hooks only where nothing else fits** (decided, 2026-12-06). An LSM hook fires
when the kernel checks an operation, not when it succeeds: `bprm_check_security` runs for an exec that AppArmor then
refuses, so a sensor built on it reports programs that never ran. Tracepoints such as `sched_process_exec` and
`module_load` fire after the fact and are a stable kernel interface, so execution and module loads come from them. LSM
hooks are used for what has no tracepoint: credential changes (`task_fix_setuid`), `ptrace` attaches
(`ptrace_access_check`), and BPF program loads (`bpf`), which is how an eBPF rootkit arrives. The same hooks can refuse
an operation, which keeps prevention open without designing for it now.

Measured on a Debian 13 workstation (kernel 6.12): `CONFIG_DEBUG_INFO_BTF=y`, and `bpf` is in the active LSM list
(`/sys/kernel/security/lsm`) from Debian's own `CONFIG_LSM`, with no `lsm=` on the command line. On a kernel without
the BPF LSM the sensor loses only the LSM-hook watches, keeps execution and module loads, and reports the gap as a
posture finding rather than failing.

Audit was the alternative and was rejected: a read-only multicast reader can coexist with `auditd`, but it sees only
what someone else's rules generate, and a host that locks its rules at boot (`-e 2`, as the author's network does)
leaves no way to add any.

The eBPF programs are a separate crate licensed `GPL-2.0-only OR MIT`: the kernel exposes most tracing helpers only to
programs declaring a GPL-compatible licence, and GPL-3.0 is not compatible with the kernel's GPL-2.0.

### Posture (proposed)

Cheap checks run on a timer: Secure Boot state (efivars), whether the root disk is sealed to the TPM, whether a
firewall ruleset is loaded, whether `sshd` accepts passwords, how long security updates have been pending. Each is a
fact about the machine rather than an event, and each is something the household's admin can fix.

## Privilege model (decided, 2026-12-06)

| Process                  | Runs as                        | Parses input from                  |
|--------------------------|--------------------------------|------------------------------------|
| `vigilant-canined`       | root, bounded capabilities     | the kernel; broker commands        |
| `vigilant-canine-broker` | system user, `systemd-journal` | the journal; D-Bus callers; the hub |
| `vigilant-canine-hub`    | system user                    | the network, enrolled peers only   |
| `vigilant-canine-notify` | the logged-in user             | broker signals                     |
| `vigilant-canine` (app)  | the logged-in user             | broker replies                     |

The broker holds the host's store and its hub client certificate, so compromising it gives an attacker the host's alert
history and its ability to report to the hub, not root; on a viewer host, the household's alert history as well. The hub
holds the household's store and the CA, so compromising it gives the household's alert history and the ability to enrol
a new host, not any existing host. The notifier and the app hold nothing.

## Storage

SQLite via `rusqlite`, owned by the broker on each host and by the hub for the household, linked against the system
`libsqlite3` so that SQLite's security fixes arrive with the distribution's updates rather than our rebuilds. Both open
and migrate their stores through `crates/vc-sqlite`, which makes a first opening by several processes at once safe. The
C++ schema carries over table by table as the broker comes to use each, with these changes: `audit_events` becomes a
table of eBPF process events; paths are stored as `BLOB`, since a Linux path is bytes, not UTF-8; each closed set
(severity, category, source) is `CHECK`ed; and the version lives in `PRAGMA user_version` instead of a `schema_version`
table. `alerts` has moved so far (`crates/vc-broker/src/store.rs`). Retention defaults (90 days for alerts, 30 for event
detail), startup-and-periodic pruning, and NOCOW on the state directory all carry over unchanged. None of the three is
built yet: both stores grow without limit, and the hub has no quota for a host that floods it.

## Configuration

TOML, `/etc/vigilant-canine/config.toml`, with a `config.d/` drop-in directory read in lexical order so that packages
and administrators can add rules without editing one shared file. The C++ section layout (`[monitor.*]`, `[scan]`,
`[retention]`, `[[journal.rules]]`) carries over where its meaning does. Per-user home configuration from the C++
version is replaced by a fixed default: the persistence paths listed under "Threat model" are watched for every
human account, because they hold programs, not documents; anything beyond them is opt-in.

## Distribution (decided, 2026-12-06)

Packages are built with `cargo-deb` for amd64 and arm64 (a Raspberry Pi is the natural always-on hub) and published in
our own signed apt repository: one package for the sensor, broker and notifier, one for the hub, one for the app.
Because we build every binary, the toolchain is ours to choose, and the eBPF crate's nightly is a build detail rather
than a constraint on users.

The repository signing key is a supply-chain root: whoever holds it can ship code that runs as root on every subscribing
host. The files can sit on any static host, since the signature, not the host, is what is trusted.

Rejected for now: Debian proper (every dependency crate packaged in Debian, Debian's own `rustc`, and aya's nightly-only
eBPF build fit badly; a later aspiration, not a starting point) and Flatpak for the app (two install routes for one
product, and a sandbox hole to the system bus; possible later, on top of the apt repository).

### Toolchain (decided, 2026-12-06)

Everything is pinned and bumped deliberately, each bump its own commit, so a build that breaks after one names the
cause. A `rust-toolchain.toml` at the workspace root names an exact stable release (1.100.1 at the start); the eBPF
crate has its own naming a dated nightly with `rust-src`, which aya's eBPF build still requires. `bpf-linker` comes from
a pinned release tarball with a checked checksum, as its README advises for rustup users, not from `cargo install`.
`Cargo.lock` is committed. `cargo-deny` checks every dependency's licence for compatibility with GPL-3.0 and the
advisory database for known vulnerabilities. No minimum supported Rust version is promised: only we build the code.
Rejected: floating on the latest toolchains (unreproducible, and nightly breaks the eBPF build with nothing in the
repository changed) and holding to Debian 13's `rustc` 1.85 (old crate versions pinned for a deferred goal).

## Workspace layout (proposed)

One Cargo workspace:

| Crate                      | Kind     | Purpose                                                     |
|----------------------------|----------|-------------------------------------------------------------|
| `vc-proto`                 | library  | Event and alert types; sensor↔broker and broker↔hub messages |
| `vc-link`                  | library  | Broker↔hub TLS policy, certificates, framing, deadlines, enrolment |
| `vc-api`                   | library  | The broker's D-Bus API: names, severity, the wire alert, a client proxy |
| `vc-log`                   | library  | stderr logging with sd-daemon priority prefixes              |
| `vc-sqlite`                | library  | Opening and migrating the broker's and the hub's stores      |
| `vc-sensor`                | binary   | `vigilant-canined`                                           |
| `vc-sensor-ebpf`           | eBPF     | Kernel-side programs (`GPL-2.0-only OR MIT`)                |
| `vc-broker`                | binary   | `vigilant-canine-broker`                                     |
| `vc-hub`                   | binary   | `vigilant-canine-hub`: receiver, store, silence, enrolment   |
| `vc-notify`                | binary   | `vigilant-canine-notify`                                     |
| `vc-app`                   | binary   | `vigilant-canine`, the GTK app: status, alerts, acknowledging |
| `vc-testbus`               | library  | Tests only: a private `dbus-daemon` and a stand-in polkit    |

Everything else is `GPL-3.0-or-later` (**decided, 2026-12-06**).

## Order of work (decided, 2026-12-06)

The C++ tree failed between its components, not inside them: every part passed its tests and nothing had run end to end
on a real system. The boundaries decided above are the costliest things to change later, so they are exercised first,
with a thin slice through all of them, and the slice is then deepened.

0. **Measure** fanotify filesystem marks with `FAN_REPORT_DFID_NAME` on ext4, xfs and btrfs subvolumes. The sensor's
   design depends on the result. Done 2026-12-07; see "File integrity".
1. **One event, end to end**: a write to a watched file, seen by the sensor (with its VM test), stored by the broker,
   signalled on D-Bus, posted by the notifier, forwarded to a hub enrolled by word code over mutual TLS, with silence
   detection on the hub and a minimal app window. Installed from `cargo-deb` packages on a development host and one
   libvirt guest. Every component is built, and the packages and their installation wait for step 5.
2. **The protocol and the hub**, before more hosts depend on them: health and coverage, version agreement, `uid`,
   connection limits, the hub's grace period. Built 2026-12-18.
3. **The verification scan**, with the fixes for renamed parents and hard links.
4. **Upgrades as one entry**, deduplication, retention and quotas.
5. **The hub's mail**, then the two items left of step 1:
   - **TODO:** the `cargo-deb` packages. The broker's unit must allow `AF_INET` and `AF_INET6` for its hub link.
   - **TODO:** installing them on a development host and one libvirt guest, the test VM.
6. **Deepen**: journal rules, posture, off-host baselines and cross-host comparison, the household view, and eBPF last.

Steps 2 to 6 were one step, "deepen", until a review of the whole on 2026-12-18 put them in this order.

Rejected: building up from the sensor (the hub protocol and enrolment would be exercised last, after everything beneath
them had set around guesses) and hub first (silence detection is the part the author's network already has).

## Testing: against the real kernel from the first commit

The C++ tree passed its unit tests and did not work, because every kernel interface was tested against a mock. In this
design, a sensor without a test that provokes the real kernel event and asserts on what arrives is not finished.

- **Kernel-facing tests run in a throwaway VM.** `virtme-ng` (Debian 13 has 1.35) boots the host's own kernel with the
  host filesystem mounted read-only, runs the test as root inside, and exits in seconds — fanotify and eBPF tests need
  root and must not need it on the developer's machine. `scripts/vm-test.sh` runs every `#[ignore]` test in the
  workspace that way, against throwaway ext4, xfs and btrfs filesystems, and fails if any test does.
- **Hub tests** use real libvirt guests on the development host, enrolled and reporting over the network.
- **A flaw found and not yet fixed is a test too**, in a `known_flaws` file: it asserts the right behaviour and is
  marked `#[should_panic(expected = "KNOWN FLAW: ...")]`, so the fix makes it fail until the mark is taken off.
- Unit tests remain for rule evaluation, parsing and storage, where a mock is not hiding the thing under test.

## What carries over from the C++ tree

`carried-over/` holds what was kept as data: the default journal rules (moved out of C++ into TOML), the database
schema, the configuration examples, and the sensor's unit file and tmpfiles entry. Its `README.md` lists the defects
each file brings with it, the worst being that most journal rules match on fields any local user can write. Kept as
design, and readable at `cpp-final`: the retention policy and NOCOW handling, battery-aware scan pacing, and
distribution and package-manager detection.

Not carried over: the audit monitor, the HTTP API daemon, notification from the root daemon, and `ProtectHome=yes` on a
daemon that is meant to watch home directories.

**The tree went in one commit** (decided, 2026-12-06), before the Rust workspace was scaffolded: what was worth keeping
moved to `carried-over/`, the rest was deleted with the RPM packaging, `README.md` and `CLAUDE.md` were rewritten in the
same change, and `main`'s last C++ commit is tagged `cpp-final`. Code that never ran against a real system is no parity
target, and a tree holding CMake and Cargo side by side misleads tools and readers alike. Rejected: deleting part by
part at parity, and moving it to `legacy/cpp/`.

## Decisions

| Date       | Decision                                                                                |
|------------|-----------------------------------------------------------------------------------------|
| 2026-12-05 | Rewrite in Rust, replacing C++.                                                         |
| 2026-12-05 | GTK 4 with libadwaita for the desktop app.                                              |
| 2026-12-06 | The audience is a household network, not a single machine.                              |
| 2026-12-06 | Licence stays `GPL-3.0-or-later`; the eBPF crate is `GPL-2.0-only OR MIT`.              |
| 2026-12-06 | Four processes per the privilege model; local API on system D-Bus with polkit.          |
| 2026-12-06 | eBPF replaces audit; tracepoints first, LSM hooks only where none exists.               |
| 2026-12-06 | Enrolment by a single-use word code and a PAKE.                                         |
| 2026-12-06 | Only hosts the hub marks as viewers may fetch the household view.                       |
| 2026-12-06 | The hub mails through `sendmail`, with a daily digest even when all is well.            |
| 2026-12-06 | The app uses `gtk4-rs` directly, with Blueprint templates.                              |
| 2026-12-06 | Our own signed apt repository, built with `cargo-deb`, amd64 and arm64.                 |
| 2026-12-06 | Toolchains pinned exactly and bumped deliberately; `cargo-deny` on licences.            |
| 2026-12-06 | Build a thin slice through every component first, then deepen.                          |
| 2026-12-06 | Remove the C++ tree in one commit, keeping its data; tag `main` `cpp-final`.            |
| 2026-12-07 | File integrity uses fanotify filesystem marks with `FAN_REPORT_DFID_NAME`.             |
| 2026-12-07 | On btrfs the sensor mounts the top level read-only in its own namespace and marks that. |
| 2026-12-07 | Sensor and broker talk over `SOCK_SEQPACKET` with `postcard` messages; peer checked.    |
| 2026-12-07 | The sensor filters to the configured paths; the broker sees nothing else.               |
| 2026-12-07 | The broker runs each input on its own thread, joined by channels; no async runtime.     |
| 2026-12-14 | polkit: administrators read and acknowledge alerts unprompted; others need admin auth.  |
| 2026-12-14 | `AlertRaised` carries only an alert's id and severity; its text needs `GetAlert`.       |
| 2026-12-14 | The notifier tells a user who may not read alerts only that one exists; never prompts.  |
| 2026-12-14 | Notifications carry no actions; alerts are acknowledged in the app.                     |
| 2026-12-14 | The notifier coalesces bursts into one notification; a more severe alert gets its own.  |
| 2026-12-15 | Hub link: rustls on aws-lc-rs, TLS 1.3, `X25519MLKEM768` only, Ed25519 certificates.    |
| 2026-12-15 | Enrolment: `spake2` inside TLS, bound by the exporter; one guess per two-word code.     |
| 2026-12-15 | Broker↔hub messages are postcard frames; the hub serves each connection on a thread.    |
| 2026-12-15 | The hub listens for enrolment on a second port, open only while a code is live.         |
| 2026-12-16 | The app opens on this computer's status, then its alerts; a viewer adds a host list.    |
| 2026-12-16 | The app reads alerts unprompted; only Unlock and Acknowledge, both clicks, may prompt.  |
| 2026-12-18 | The sensor hashes watched files; the broker stores the baseline and compares.           |
| 2026-12-18 | An upgrade is checked against the package manager's records and shown as one entry.     |
| 2026-12-18 | Order after the review: protocol and hub, scan, upgrades, mail and packages, the rest.  |

## Open decisions

None at present. The ten raised in the first draft were settled on 2026-12-06; each is recorded in the section it
governs, with what was rejected and why, and summarised in the table above.
