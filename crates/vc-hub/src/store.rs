//! The household's store: SQLite, owned by the hub (`docs/architecture.md`, "Storage"), versioned with
//! `PRAGMA user_version` like the broker's. The daemon's store thread is its main user; the `enrol`, `hosts` and
//! `remove` commands open it from their own processes, which WAL allows.
//!
//! Every host's alerts are kept with the host's own id beside the hub's, unique per host, so an alert forwarded twice is
//! stored once. The hub's own alerts (a host gone quiet, and back) have no host id and a category and source no host
//! can send: the shared enums in `vc_proto` do not contain them, so no forwarded message can name them.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior, params};
use vc_proto::Severity;
use vc_proto::hub::ForwardedAlert;

/// The hub's own category and source, for alerts it raises itself.
pub const SILENCE: &str = "silence";
pub const HUB: &str = "hub";

const MIGRATIONS: &[&str] = &[
    // 1: enrolled hosts and every host's alerts. Times the hub computes with are Unix seconds; times only shown are
    // ISO 8601 text, as in the broker. A host is never deleted, since its alerts refer to it; removing it stamps
    // `removed_at`, after which its certificate opens nothing and its name may be enrolled again.
    "CREATE TABLE hosts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT NOT NULL,
        kind        TEXT NOT NULL CHECK (kind IN ('desktop', 'laptop', 'server')),
        certificate BLOB NOT NULL CHECK (length(certificate) = 32),
        enrolled_at INTEGER NOT NULL,
        last_seen   INTEGER,
        silent      INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)),
        removed_at  INTEGER
    );
    CREATE UNIQUE INDEX idx_hosts_certificate ON hosts(certificate);
    CREATE UNIQUE INDEX idx_hosts_active_name ON hosts(name) WHERE removed_at IS NULL;
    CREATE TABLE alerts (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id       INTEGER NOT NULL REFERENCES hosts(id),
        host_alert_id INTEGER,
        severity      TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
        category      TEXT NOT NULL CHECK (category IN ('file_integrity', 'silence')),
        source        TEXT NOT NULL CHECK (source IN ('fanotify', 'hub')),
        path          BLOB,
        summary       TEXT NOT NULL,
        created_at    TEXT NOT NULL,
        received_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        UNIQUE (host_id, host_alert_id)
    );
    CREATE INDEX idx_alerts_host ON alerts(host_id);",
];

macro_rules! kinds {
    ($($variant:ident => $text:literal,)+) => {
        /// What sort of machine a host is, which sets how long it may be quiet before the hub says so.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum Kind {
            $($variant,)+
        }

        impl Kind {
            pub const ALL: &'static [Kind] = &[$(Kind::$variant,)+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $(Kind::$variant => $text,)+
                }
            }

            pub fn parse(s: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|k| k.as_str() == s)
            }
        }
    };
}

kinds! {
    Desktop => "desktop",
    Laptop => "laptop",
    Server => "server",
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Host {
    pub id: i64,
    pub name: String,
    pub kind: Kind,
    pub enrolled_at: i64,
    pub last_seen: Option<i64>,
    pub silent: bool,
}

/// What became of a forwarded alert.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Recorded {
    New(i64),
    /// The host sent it before; it was stored then.
    Duplicate,
    /// The host was removed while connected; nothing it sends is kept.
    HostRemoved,
}

#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
    TooNew {
        found: i64,
        known: i64,
    },
    Corrupt {
        id: i64,
        column: &'static str,
    },
    /// An enrolled host already has this name.
    NameTaken(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Sqlite(e) => write!(f, "{e}"),
            StoreError::TooNew { found, known } => {
                write!(f, "database schema version {found} is newer than this hub's {known}")
            }
            StoreError::Corrupt { id, column } => write!(f, "row {id} has an unknown {column}"),
            StoreError::NameTaken(name) => write!(
                f,
                "a host named {name:?} is already enrolled; remove it first with `vigilant-canine-hub remove {name}`"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Sqlite(e)
    }
}

/// How long an open or a write waits for another process's lock.
const BUSY: Duration = Duration::from_secs(5);

/// Switches the file to WAL. Two processes making a new file at once can both need its exclusive lock here, and SQLite
/// answers the loser `SQLITE_BUSY` without waiting, since a wait could deadlock; the loser waits here instead.
fn wal(conn: &Connection) -> rusqlite::Result<()> {
    let deadline = Instant::now() + BUSY;
    loop {
        match conn.pragma_update(None, "journal_mode", "WAL") {
            Err(e) if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            done => return done,
        }
    }
}

#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Store::init(Connection::open_with_flags(path, flags)?)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Store::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        // The daemon and a command beside it (`enrol`, `remove`) share the file, and either may hold the write lock
        // for a moment. First, because switching to WAL takes that lock too.
        conn.busy_timeout(BUSY)?;
        wal(&conn)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let mut store = Store { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), StoreError> {
        let known = MIGRATIONS.len() as i64;
        // The version is read under the write lock: two processes opening a new file at once would otherwise both
        // read 0 and both run the first migration.
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let found: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if found > known {
            return Err(StoreError::TooNew { found, known });
        }
        if found == known {
            return Ok(());
        }
        for sql in &MIGRATIONS[found as usize..] {
            tx.execute_batch(sql)?;
        }
        tx.pragma_update(None, "user_version", known)?;
        tx.commit()?;
        Ok(())
    }

    /// Enrols a host whose certificate has fingerprint `certificate`, and returns its id.
    pub fn enrol(&self, name: &str, kind: Kind, certificate: &[u8; 32], now: i64) -> Result<i64, StoreError> {
        let taken: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM hosts WHERE name = ?1 AND removed_at IS NULL)",
            params![name],
            |r| r.get(0),
        )?;
        if taken {
            return Err(StoreError::NameTaken(name.to_owned()));
        }
        self.conn.execute(
            "INSERT INTO hosts (name, kind, certificate, enrolled_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, kind.as_str(), &certificate[..], now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The enrolled host that holds the certificate with this fingerprint; `None` for an unknown or removed one.
    pub fn host_by_certificate(&self, certificate: &[u8; 32]) -> Result<Option<Host>, StoreError> {
        Ok(self
            .select_hosts(
                "WHERE certificate = ?1 AND removed_at IS NULL",
                params![&certificate[..]],
            )?
            .pop())
    }

    /// Every enrolled host, by name.
    pub fn hosts(&self) -> Result<Vec<Host>, StoreError> {
        self.select_hosts("WHERE removed_at IS NULL ORDER BY name", [])
    }

    /// Removes the enrolled host `name`; false if there is none.
    pub fn remove(&self, name: &str, now: i64) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "UPDATE hosts SET removed_at = ?2 WHERE name = ?1 AND removed_at IS NULL",
            params![name, now],
        )? == 1)
    }

    /// Notes that host `id` was heard from at `now`. Returns the host as it was before, so the caller can tell whether
    /// it had been silent; `None` if it has been removed.
    pub fn heard_from(&self, id: i64, now: i64) -> Result<Option<Host>, StoreError> {
        let before = self
            .select_hosts("WHERE id = ?1 AND removed_at IS NULL", params![id])?
            .pop();
        if before.is_some() {
            self.conn.execute(
                "UPDATE hosts SET last_seen = ?2, silent = 0 WHERE id = ?1",
                params![id, now],
            )?;
        }
        Ok(before)
    }

    pub fn mark_silent(&self, id: i64) -> Result<(), StoreError> {
        self.conn
            .execute("UPDATE hosts SET silent = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Stores an alert that host `host` forwarded, once.
    pub fn record_forwarded(&self, host: i64, alert: &ForwardedAlert) -> Result<Recorded, StoreError> {
        let path = alert
            .path
            .as_ref()
            .map(|p| p.as_path().as_os_str().as_encoded_bytes().to_vec());
        let inserted = self.conn.execute(
            "INSERT INTO alerts (host_id, host_alert_id, severity, category, source, path, summary, created_at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 FROM hosts WHERE id = ?1 AND removed_at IS NULL
             ON CONFLICT (host_id, host_alert_id) DO NOTHING",
            params![
                host,
                alert.id,
                alert.severity.as_str(),
                alert.category.as_str(),
                alert.source.as_str(),
                path,
                alert.summary,
                alert.created_at
            ],
        )?;
        if inserted == 1 {
            return Ok(Recorded::New(self.conn.last_insert_rowid()));
        }
        let active: bool = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM hosts WHERE id = ?1 AND removed_at IS NULL)",
            params![host],
            |r| r.get(0),
        )?;
        Ok(if active {
            Recorded::Duplicate
        } else {
            Recorded::HostRemoved
        })
    }

    /// Stores an alert the hub raised itself about host `host`.
    pub fn raise(&self, host: i64, severity: Severity, summary: &str) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO alerts (host_id, severity, category, source, summary, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            params![host, severity.as_str(), SILENCE, HUB, summary],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// `(host name, severity, category, summary)` of every alert, oldest first: for tests and, later, the viewer.
    pub fn alerts(&self) -> Result<Vec<(String, String, String, String)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT h.name, a.severity, a.category, a.summary FROM alerts a JOIN hosts h ON h.id = a.host_id
             ORDER BY a.id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn select_hosts(&self, rest: &'static str, args: impl rusqlite::Params) -> Result<Vec<Host>, StoreError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, name, kind, enrolled_at, last_seen, silent FROM hosts {rest}"
        ))?;
        let rows = stmt.query_map(args, |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, bool>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, kind, enrolled_at, last_seen, silent) = row?;
            out.push(Host {
                id,
                name,
                kind: Kind::parse(&kind).ok_or(StoreError::Corrupt { id, column: "kind" })?,
                enrolled_at,
                last_seen,
                silent,
            });
        }
        Ok(out)
    }

    /// Whether a host by this name was ever enrolled, removed or not: for tests.
    #[cfg(test)]
    fn rows_named(&self, name: &str) -> i64 {
        self.conn
            .query_row("SELECT count(*) FROM hosts WHERE name = ?1", params![name], |r| {
                r.get(0)
            })
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vc_proto::path::RawPath;
    use vc_proto::{Category, Source};

    fn forwarded(id: i64, path: &[u8]) -> ForwardedAlert {
        ForwardedAlert {
            id,
            severity: Severity::Warning,
            category: Category::FileIntegrity,
            source: Source::Fanotify,
            path: Some(RawPath::new(path.to_vec()).unwrap()),
            summary: format!("Wrote {path:?}"),
            created_at: "2026-12-15T10:00:00.000Z".into(),
        }
    }

    #[test]
    fn processes_opening_a_new_file_together_build_it_once() {
        let dir = std::env::temp_dir().join(format!("vc-hub-store-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Two races, each lost only some of the time, so many rounds of each: a file that does not exist, where the
        // openers contend to switch it to WAL, and a file already in WAL with no schema, where they go straight to
        // the migrations.
        for round in 0..40 {
            let path = dir.join(format!("hub-{round}.sqlite"));
            if round % 2 == 1 {
                let bare = Connection::open(&path).unwrap();
                bare.pragma_update(None, "journal_mode", "WAL").unwrap();
            }
            let barrier = std::sync::Barrier::new(8);
            let opened: Vec<Result<(), String>> = std::thread::scope(|s| {
                let openers: Vec<_> = (0..8)
                    .map(|_| {
                        s.spawn(|| {
                            barrier.wait();
                            Store::open(&path).map(drop).map_err(|e| e.to_string())
                        })
                    })
                    .collect();
                openers.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(opened.iter().all(Result::is_ok), "round {round}: {opened:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_enrolled_host_is_found_by_its_certificate_until_removed() {
        let s = Store::in_memory().unwrap();
        let id = s.enrol("laptop", Kind::Laptop, &[1; 32], 100).unwrap();
        let found = s.host_by_certificate(&[1; 32]).unwrap().unwrap();
        assert_eq!(
            (found.id, found.name.as_str(), found.kind),
            (id, "laptop", Kind::Laptop)
        );
        assert_eq!(s.host_by_certificate(&[2; 32]).unwrap(), None);
        assert!(s.remove("laptop", 200).unwrap());
        assert_eq!(
            s.host_by_certificate(&[1; 32]).unwrap(),
            None,
            "a removed host's certificate opens nothing"
        );
        assert!(!s.remove("laptop", 300).unwrap(), "already gone");
    }

    #[test]
    fn a_name_is_enrolled_once_until_its_host_is_removed() {
        let s = Store::in_memory().unwrap();
        s.enrol("laptop", Kind::Laptop, &[1; 32], 100).unwrap();
        assert!(matches!(
            s.enrol("laptop", Kind::Laptop, &[2; 32], 100),
            Err(StoreError::NameTaken(n)) if n == "laptop"
        ));
        s.remove("laptop", 200).unwrap();
        s.enrol("laptop", Kind::Laptop, &[2; 32], 300).unwrap();
        assert_eq!(s.rows_named("laptop"), 2, "the old host is kept for its alerts");
    }

    #[test]
    fn a_forwarded_alert_is_stored_once_and_not_after_removal() {
        let s = Store::in_memory().unwrap();
        let host = s.enrol("laptop", Kind::Laptop, &[1; 32], 100).unwrap();
        assert!(matches!(
            s.record_forwarded(host, &forwarded(5, b"/etc/a")).unwrap(),
            Recorded::New(_)
        ));
        assert_eq!(
            s.record_forwarded(host, &forwarded(5, b"/etc/a")).unwrap(),
            Recorded::Duplicate
        );
        assert!(matches!(
            s.record_forwarded(host, &forwarded(6, b"/etc/b")).unwrap(),
            Recorded::New(_)
        ));
        s.remove("laptop", 200).unwrap();
        assert_eq!(
            s.record_forwarded(host, &forwarded(7, b"/etc/c")).unwrap(),
            Recorded::HostRemoved
        );
        assert_eq!(s.alerts().unwrap().len(), 2);
    }

    #[test]
    fn two_hosts_may_use_the_same_alert_id() {
        let s = Store::in_memory().unwrap();
        let a = s.enrol("a", Kind::Desktop, &[1; 32], 100).unwrap();
        let b = s.enrol("b", Kind::Desktop, &[2; 32], 100).unwrap();
        assert!(matches!(
            s.record_forwarded(a, &forwarded(1, b"/etc/a")).unwrap(),
            Recorded::New(_)
        ));
        assert!(matches!(
            s.record_forwarded(b, &forwarded(1, b"/etc/a")).unwrap(),
            Recorded::New(_)
        ));
    }

    #[test]
    fn hearing_from_a_silent_host_clears_its_silence_and_reports_it() {
        let s = Store::in_memory().unwrap();
        let id = s.enrol("pi", Kind::Server, &[1; 32], 100).unwrap();
        s.mark_silent(id).unwrap();
        let before = s.heard_from(id, 500).unwrap().unwrap();
        assert!(before.silent);
        let after = s.host_by_certificate(&[1; 32]).unwrap().unwrap();
        assert_eq!((after.silent, after.last_seen), (false, Some(500)));
    }

    #[test]
    fn the_hubs_own_alerts_use_names_no_host_can_send() {
        assert!(!Category::ALL.iter().any(|c| c.as_str() == SILENCE));
        assert!(!Source::ALL.iter().any(|s| s.as_str() == HUB));
        let s = Store::in_memory().unwrap();
        let id = s.enrol("pi", Kind::Server, &[1; 32], 100).unwrap();
        s.raise(id, Severity::Warning, "pi has not reported for 3 hours")
            .unwrap();
        assert_eq!(s.alerts().unwrap()[0].2, "silence");
    }
}
