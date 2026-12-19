//! The household's store: SQLite, owned by the hub (`docs/architecture.md`, "Storage"), versioned with
//! `PRAGMA user_version` like the broker's. The daemon's store thread is its main user; the `enrol`, `hosts` and
//! `remove` commands open it from their own processes, which `vc_sqlite` makes safe.
//!
//! Every host's alerts are kept under the `uid` the host gave each, so an alert forwarded twice is stored once, and one
//! that only shares another's number on the host is stored beside it. The hub's own alerts (a host gone quiet, and
//! back) have no `uid` and a category and source of their own, which the hub takes from no host.

use std::path::Path;

use rusqlite::{Connection, params};
use vc_proto::hub::ForwardedAlert;
use vc_proto::{Health, Severity};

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
    // 2: alerts are known by `uid`, not by the host's own id, which begins again when a host loses its database: the
    // hub took the new alerts for the old ones and dropped them. Category and source may be any label, so that a
    // host newer than the hub can forward kinds of alert the hub has not heard of. And what each host says of its
    // own health. An alert from before keeps no `uid`; its host has long been told that it is stored.
    "CREATE TABLE alerts_2 (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id     INTEGER NOT NULL REFERENCES hosts(id),
        uid         BLOB CHECK (length(uid) = 16),
        severity    TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
        category    TEXT NOT NULL CHECK (length(category) BETWEEN 1 AND 32),
        source      TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 32),
        path        BLOB,
        summary     TEXT NOT NULL,
        created_at  TEXT NOT NULL,
        received_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        UNIQUE (host_id, uid)
    );
    INSERT INTO alerts_2 (id, host_id, severity, category, source, path, summary, created_at, received_at)
        SELECT id, host_id, severity, category, source, path, summary, created_at, received_at FROM alerts;
    DROP TABLE alerts;
    ALTER TABLE alerts_2 RENAME TO alerts;
    ALTER TABLE hosts ADD COLUMN health TEXT CHECK (health IN ('watching', 'partly', 'not_watching'));",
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
    /// Whether it is being watched, as it last said; `None` if it has not said.
    pub health: Option<Health>,
}

/// What became of a forwarded alert.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Recorded {
    New(i64),
    /// The host sent it before; it was stored then.
    Duplicate,
    /// The host was removed while connected; nothing it sends is kept.
    HostRemoved,
    /// It names a category or source that is the hub's own. No broker of ours sends one.
    Forged,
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

impl From<vc_sqlite::MigrateError> for StoreError {
    fn from(e: vc_sqlite::MigrateError) -> Self {
        match e {
            vc_sqlite::MigrateError::Sqlite(e) => StoreError::Sqlite(e),
            vc_sqlite::MigrateError::TooNew { found, known } => StoreError::TooNew { found, known },
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Sqlite(e)
    }
}

#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Store::init(vc_sqlite::open(path)?)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Store::init(vc_sqlite::in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self, StoreError> {
        vc_sqlite::migrate(&mut conn, MIGRATIONS)?;
        Ok(Store { conn })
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

    /// Notes what host `id` says of its health.
    pub fn set_health(&self, id: i64, health: Health) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE hosts SET health = ?2 WHERE id = ?1 AND removed_at IS NULL",
            params![id, health.as_str()],
        )?;
        Ok(())
    }

    /// Brings times later than `now` back to it. They were written under a clock since set back, and until the clock
    /// caught up with them again their hosts could not be missed.
    pub fn forget_the_future(&self, now: i64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE hosts SET last_seen = min(last_seen, ?1), enrolled_at = min(enrolled_at, ?1)
             WHERE last_seen > ?1 OR enrolled_at > ?1",
            params![now],
        )?;
        Ok(())
    }

    pub fn mark_silent(&self, id: i64) -> Result<(), StoreError> {
        self.conn
            .execute("UPDATE hosts SET silent = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Stores an alert that host `host` forwarded, once.
    pub fn record_forwarded(&self, host: i64, alert: &ForwardedAlert) -> Result<Recorded, StoreError> {
        if alert.category.as_str() == SILENCE || alert.source.as_str() == HUB {
            return Ok(Recorded::Forged);
        }
        let path = alert
            .path
            .as_ref()
            .map(|p| p.as_path().as_os_str().as_encoded_bytes().to_vec());
        let inserted = self.conn.execute(
            "INSERT INTO alerts (host_id, uid, severity, category, source, path, summary, created_at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8 FROM hosts WHERE id = ?1 AND removed_at IS NULL
             ON CONFLICT (host_id, uid) DO NOTHING",
            params![
                host,
                &alert.uid[..],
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
            "SELECT id, name, kind, enrolled_at, last_seen, silent, health FROM hosts {rest}"
        ))?;
        let rows = stmt.query_map(args, |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, bool>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, kind, enrolled_at, last_seen, silent, health) = row?;
            out.push(Host {
                id,
                name,
                kind: Kind::parse(&kind).ok_or(StoreError::Corrupt { id, column: "kind" })?,
                enrolled_at,
                last_seen,
                silent,
                health: health
                    .map(|h| Health::parse(&h).ok_or(StoreError::Corrupt { id, column: "health" }))
                    .transpose()?,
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
    use vc_proto::hub::Label;
    use vc_proto::path::RawPath;
    use vc_proto::{Category, Source};

    /// A host's alert, known by `uid`; its id on the host is always the same.
    fn forwarded(uid: u8, path: &[u8]) -> ForwardedAlert {
        ForwardedAlert {
            uid: [uid; 16],
            id: 1,
            severity: Severity::Warning,
            category: Category::FileIntegrity.into(),
            source: Source::Fanotify.into(),
            path: Some(RawPath::new(path.to_vec()).unwrap()),
            summary: format!("Wrote {path:?}"),
            created_at: "2026-12-15T10:00:00.000Z".into(),
        }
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
    fn two_hosts_may_use_the_same_uid() {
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
    fn an_alert_that_only_shares_anothers_number_is_stored_too() {
        // A host that lost its database, or went back to a backup of it, numbers its alerts from where that begins.
        let s = Store::in_memory().unwrap();
        let host = s.enrol("laptop", Kind::Laptop, &[1; 32], 100).unwrap();
        let (before, after) = (forwarded(1, b"/etc/old"), forwarded(2, b"/etc/cron.d/evil"));
        assert_eq!(before.id, after.id);
        for a in [&before, &after] {
            assert!(matches!(s.record_forwarded(host, a).unwrap(), Recorded::New(_)));
        }
        assert_eq!(s.alerts().unwrap().len(), 2);
    }

    #[test]
    fn a_kind_of_alert_newer_than_the_hub_is_kept() {
        let s = Store::in_memory().unwrap();
        let host = s.enrol("laptop", Kind::Laptop, &[1; 32], 100).unwrap();
        let new = ForwardedAlert {
            category: Label::new("posture").unwrap(),
            source: Label::new("efivars").unwrap(),
            ..forwarded(1, b"/etc/a")
        };
        assert!(matches!(s.record_forwarded(host, &new).unwrap(), Recorded::New(_)));
        assert_eq!(s.alerts().unwrap()[0].2, "posture");
    }

    #[test]
    fn the_hubs_own_names_are_taken_from_no_host() {
        assert!(!Category::ALL.iter().any(|c| c.as_str() == SILENCE));
        assert!(!Source::ALL.iter().any(|s| s.as_str() == HUB));
        let s = Store::in_memory().unwrap();
        let id = s.enrol("pi", Kind::Server, &[1; 32], 100).unwrap();
        let mut forged = forwarded(1, b"/etc/a");
        forged.category = Label::new(SILENCE).unwrap();
        assert_eq!(s.record_forwarded(id, &forged).unwrap(), Recorded::Forged);
        let mut forged = forwarded(1, b"/etc/a");
        forged.source = Label::new(HUB).unwrap();
        assert_eq!(s.record_forwarded(id, &forged).unwrap(), Recorded::Forged);
        assert!(s.alerts().unwrap().is_empty());

        // And its own need no uid, however many there are.
        for _ in 0..2 {
            s.raise(id, Severity::Warning, "pi has not reported for 3 hours")
                .unwrap();
        }
        assert_eq!(s.alerts().unwrap()[1].2, "silence");
    }

    #[test]
    fn a_host_is_remembered_by_the_health_it_last_gave() {
        let s = Store::in_memory().unwrap();
        let id = s.enrol("pi", Kind::Server, &[1; 32], 100).unwrap();
        assert_eq!(s.hosts().unwrap()[0].health, None);
        for &h in Health::ALL {
            s.set_health(id, h).unwrap();
            assert_eq!(s.hosts().unwrap()[0].health, Some(h));
        }
    }

    #[test]
    fn times_from_the_future_are_brought_back() {
        let s = Store::in_memory().unwrap();
        let id = s.enrol("pi", Kind::Server, &[1; 32], 9_000).unwrap();
        s.heard_from(id, 10_000).unwrap();
        s.forget_the_future(500).unwrap();
        let h = &s.hosts().unwrap()[0];
        assert_eq!((h.enrolled_at, h.last_seen), (500, Some(500)));
        s.forget_the_future(600).unwrap();
        assert_eq!(s.hosts().unwrap()[0].last_seen, Some(500), "the past is left alone");
    }

    #[test]
    fn a_store_from_version_1_keeps_its_hosts_and_alerts() {
        let dir = std::env::temp_dir().join(format!("vc-hub-store-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("hub.sqlite");
        {
            let v1 = Connection::open(&db).unwrap();
            v1.execute_batch(MIGRATIONS[0]).unwrap();
            v1.pragma_update(None, "user_version", 1).unwrap();
            v1.execute_batch(
                "INSERT INTO hosts (name, kind, certificate, enrolled_at) VALUES ('pi', 'server', zeroblob(32), 5);
                 INSERT INTO alerts (host_id, host_alert_id, severity, category, source, summary, created_at)
                 VALUES (1, 1, 'warning', 'file_integrity', 'fanotify', 'one', 't'),
                        (1, 2, 'warning', 'file_integrity', 'fanotify', 'two', 't'),
                        (1, NULL, 'warning', 'silence', 'hub', 'quiet', 't');",
            )
            .unwrap();
        }
        let s = Store::open(&db).unwrap();
        let said: Vec<String> = s.alerts().unwrap().into_iter().map(|a| a.3).collect();
        assert_eq!(said, ["one", "two", "quiet"]);
        assert!(matches!(
            s.record_forwarded(1, &forwarded(1, b"/etc/a")).unwrap(),
            Recorded::New(4)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
