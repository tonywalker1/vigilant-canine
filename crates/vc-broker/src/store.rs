//! The host's alert store: SQLite, owned by the broker (`docs/architecture.md`, "Storage"). One thread owns the
//! connection; everything else reaches it through a channel.
//!
//! The schema is versioned with `PRAGMA user_version` and built by the migrations below, each run once, in order,
//! inside one transaction (`vc_sqlite`). It replaces the C++ `schema_version` table, which recorded the same number in a table of
//! its own. Tables arrive here from `carried-over/schema.sql` as the broker comes to use them.

use std::path::Path;

use rusqlite::{Connection, params};

use crate::alert::{Alert, Category, Severity, Source};

/// Each entry takes the schema from version `i` to `i + 1`.
const MIGRATIONS: &[&str] = &[
    // 1: alerts, from the C++ schema, with `path` as a BLOB: a Linux path is bytes, and TEXT would have SQLite and
    // every reader assume UTF-8. The closed sets are CHECKed, so a row the code cannot read cannot be written.
    "CREATE TABLE alerts (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        severity     TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
        category     TEXT NOT NULL CHECK (category IN ('file_integrity')),
        source       TEXT NOT NULL CHECK (source IN ('fanotify')),
        path         BLOB,
        summary      TEXT NOT NULL,
        acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
        created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE INDEX idx_alerts_severity ON alerts(severity);
    CREATE INDEX idx_alerts_created ON alerts(created_at);
    CREATE INDEX idx_alerts_path ON alerts(path);",
    // 2: whether the hub has stored the alert. Every alert starts unforwarded, those from before an enrolment
    // included, so a host enrolled late gives the hub its history. The partial index keeps the hub link's question
    // cheap however long the history grows.
    "ALTER TABLE alerts ADD COLUMN forwarded INTEGER NOT NULL DEFAULT 0 CHECK (forwarded IN (0, 1));
    CREATE INDEX idx_alerts_unforwarded ON alerts(id) WHERE forwarded = 0;",
    // 3: `uid`, which tells an alert from every other for good. `id` does not: it begins again in a database made
    // afresh or restored from a backup, and the hub, knowing alerts by it, took new ones for old and dropped them.
    // And alerts the broker raises about itself. SQLite cannot change a CHECK in place, so the table is made anew;
    // renaming it carries the AUTOINCREMENT counter along.
    "CREATE TABLE alerts_3 (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        uid          BLOB NOT NULL UNIQUE CHECK (length(uid) = 16),
        severity     TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
        category     TEXT NOT NULL CHECK (category IN ('file_integrity', 'monitoring')),
        source       TEXT NOT NULL CHECK (source IN ('fanotify', 'broker')),
        path         BLOB,
        summary      TEXT NOT NULL,
        acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
        created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        forwarded    INTEGER NOT NULL DEFAULT 0 CHECK (forwarded IN (0, 1))
    );
    INSERT INTO alerts_3 (id, uid, severity, category, source, path, summary, acknowledged, created_at, forwarded)
        SELECT id, randomblob(16), severity, category, source, path, summary, acknowledged, created_at, forwarded
        FROM alerts;
    DROP TABLE alerts;
    ALTER TABLE alerts_3 RENAME TO alerts;
    CREATE INDEX idx_alerts_severity ON alerts(severity);
    CREATE INDEX idx_alerts_created ON alerts(created_at);
    CREATE INDEX idx_alerts_path ON alerts(path);
    CREATE INDEX idx_alerts_unforwarded ON alerts(id) WHERE forwarded = 0;
    CREATE INDEX idx_alerts_attention ON alerts(acknowledged, id);",
];

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredAlert {
    pub id: i64,
    /// Random, and so unlike any other alert's, on this host or another, whatever becomes of the database.
    pub uid: [u8; 16],
    pub alert: Alert,
    pub acknowledged: bool,
    pub created_at: String,
}

#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
    /// The database was written by a newer broker; reading it with this one could misread it.
    TooNew {
        found: i64,
        known: i64,
    },
    /// A row holds a value outside its closed set, which the CHECK constraints should have refused.
    Corrupt {
        id: i64,
        column: &'static str,
    },
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Sqlite(e) => write!(f, "{e}"),
            StoreError::TooNew { found, known } => {
                write!(f, "database schema version {found} is newer than this broker's {known}")
            }
            StoreError::Corrupt { id, column } => write!(f, "alert {id} has an unknown {column}"),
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

    pub fn record(&self, alert: &Alert) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO alerts (uid, severity, category, source, path, summary)
             VALUES (randomblob(16), ?1, ?2, ?3, ?4, ?5)",
            params![
                alert.severity.as_str(),
                alert.category.as_str(),
                alert.source.as_str(),
                alert.path,
                alert.summary
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// At most `limit` alerts: the unacknowledged ones first, then the others, each newest first. By age alone, enough
    /// newer alerts would push an unacknowledged one out of the list, and the app would say that none needs attention.
    pub fn list(&self, limit: u32) -> Result<Vec<StoredAlert>, StoreError> {
        self.select("ORDER BY acknowledged, id DESC LIMIT ?1", params![limit])
    }

    /// The newest alert of a category.
    pub fn last_of(&self, category: Category) -> Result<Option<StoredAlert>, StoreError> {
        Ok(self
            .select(
                "WHERE category = ?1 ORDER BY id DESC LIMIT 1",
                params![category.as_str()],
            )?
            .pop())
    }

    pub fn get(&self, id: i64) -> Result<Option<StoredAlert>, StoreError> {
        Ok(self.select("WHERE id = ?1", params![id])?.pop())
    }

    /// Marks an alert acknowledged; false if there is no such alert. Acknowledging twice is not an error.
    pub fn acknowledge(&self, id: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?1", params![id])?
            == 1)
    }

    /// The oldest alerts the hub has not yet stored, at most `limit` of them.
    pub fn unforwarded(&self, limit: u32) -> Result<Vec<StoredAlert>, StoreError> {
        self.select("WHERE forwarded = 0 ORDER BY id LIMIT ?1", params![limit])
    }

    /// Notes that the hub has stored the alert; false if there is no such alert.
    pub fn mark_forwarded(&self, id: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("UPDATE alerts SET forwarded = 1 WHERE id = ?1", params![id])?
            == 1)
    }

    /// `rest` is a constant fragment of SQL; values go in `args`, never into it.
    fn select(&self, rest: &'static str, args: impl rusqlite::Params) -> Result<Vec<StoredAlert>, StoreError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, uid, severity, category, source, path, summary, acknowledged, created_at FROM alerts {rest}"
        ))?;
        let rows = stmt.query_map(args, |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, [u8; 16]>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, bool>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, uid, severity, category, source, path, summary, acknowledged, created_at) = row?;
            let corrupt = |column| StoreError::Corrupt { id, column };
            out.push(StoredAlert {
                id,
                uid,
                alert: Alert {
                    severity: Severity::parse(&severity).ok_or(corrupt("severity"))?,
                    category: Category::parse(&category).ok_or(corrupt("category"))?,
                    source: Source::parse(&source).ok_or(corrupt("source"))?,
                    path,
                    summary,
                },
                acknowledged,
                created_at,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(path: Option<&[u8]>, summary: &str) -> Alert {
        Alert {
            severity: Severity::Warning,
            category: Category::FileIntegrity,
            source: Source::Fanotify,
            path: path.map(<[u8]>::to_vec),
            summary: summary.to_owned(),
        }
    }

    #[test]
    fn alerts_are_recorded_and_read_back_newest_first() {
        let s = Store::in_memory().unwrap();
        let a = s.record(&alert(Some(b"/etc/a"), "one")).unwrap();
        let b = s.record(&alert(None, "two")).unwrap();
        let got = s.list(10).unwrap();
        assert_eq!(got.iter().map(|g| g.id).collect::<Vec<_>>(), vec![b, a]);
        assert_eq!(got[1].alert, alert(Some(b"/etc/a"), "one"));
        assert!(!got[0].acknowledged);
        assert!(got[0].created_at.ends_with('Z'), "{}", got[0].created_at);
    }

    #[test]
    fn an_unacknowledged_alert_is_listed_however_many_are_newer() {
        let s = Store::in_memory().unwrap();
        let old = s.record(&alert(None, "the one that matters")).unwrap();
        for _ in 0..20 {
            let id = s.record(&alert(None, "noise")).unwrap();
            s.acknowledge(id).unwrap();
        }
        let new = s.record(&alert(None, "new")).unwrap();
        let ids: Vec<i64> = s.list(5).unwrap().iter().map(|a| a.id).collect();
        assert_eq!(ids, [new, old, new - 1, new - 2, new - 3]);
    }

    #[test]
    fn an_alert_keeps_a_uid_no_other_has_even_where_its_id_comes_again() {
        // Two stores: the second is what a host has after losing the first.
        let (a, b) = (Store::in_memory().unwrap(), Store::in_memory().unwrap());
        let (first, again) = (
            a.record(&alert(None, "x")).unwrap(),
            b.record(&alert(None, "x")).unwrap(),
        );
        assert_eq!(first, again, "ids begin at the same place");
        let uid = |s: &Store| s.get(first).unwrap().unwrap().uid;
        assert_ne!(uid(&a), uid(&b));
        a.acknowledge(first).unwrap();
        assert_eq!(uid(&a), a.unforwarded(1).unwrap()[0].uid);
    }

    #[test]
    fn the_newest_of_a_category_is_found() {
        let s = Store::in_memory().unwrap();
        assert_eq!(s.last_of(Category::Monitoring).unwrap(), None);
        let mine = crate::health::Watch::NoSensor.alert();
        s.record(&mine).unwrap();
        s.record(&alert(None, "a file")).unwrap();
        assert_eq!(s.last_of(Category::Monitoring).unwrap().unwrap().alert, mine);
    }

    #[test]
    fn an_alert_is_fetched_and_acknowledged_by_id() {
        let s = Store::in_memory().unwrap();
        let id = s.record(&alert(Some(b"/etc/a"), "one")).unwrap();
        assert_eq!(s.get(id).unwrap().unwrap().alert.summary, "one");
        assert_eq!(s.get(id + 1).unwrap(), None);
        assert!(s.acknowledge(id).unwrap());
        assert!(s.acknowledge(id).unwrap(), "twice is not an error");
        assert!(!s.acknowledge(id + 1).unwrap(), "no such alert");
        assert!(s.get(id).unwrap().unwrap().acknowledged);
    }

    #[test]
    fn a_path_that_is_not_utf8_is_kept_byte_for_byte() {
        let s = Store::in_memory().unwrap();
        let raw: &[u8] = b"/home/u/\xff\xfe";
        s.record(&alert(Some(raw), "x")).unwrap();
        assert_eq!(s.list(1).unwrap()[0].alert.path.as_deref(), Some(raw));
        let kind: String = s
            .conn
            .query_row("SELECT typeof(path) FROM alerts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kind, "blob");
    }

    #[test]
    fn a_value_outside_a_closed_set_is_refused_by_the_schema() {
        let s = Store::in_memory().unwrap();
        let err = s
            .conn
            .execute(
                "INSERT INTO alerts (uid, severity, category, source, summary)
                 VALUES (randomblob(16), 'bogus', 'file_integrity', 'fanotify', 'x')",
                [],
            )
            .unwrap_err();
        assert!(err.to_string().contains("CHECK"), "{err}");
    }

    #[test]
    fn unforwarded_alerts_come_oldest_first_until_marked() {
        let s = Store::in_memory().unwrap();
        let ids: Vec<i64> = ["a", "b", "c"]
            .iter()
            .map(|n| s.record(&alert(None, n)).unwrap())
            .collect();
        let first = |s: &Store| s.unforwarded(2).unwrap().iter().map(|a| a.id).collect::<Vec<_>>();
        assert_eq!(first(&s), vec![ids[0], ids[1]]);
        assert!(s.mark_forwarded(ids[0]).unwrap());
        assert!(s.mark_forwarded(ids[0]).unwrap(), "marking twice is not an error");
        assert_eq!(first(&s), vec![ids[1], ids[2]]);
        assert!(!s.mark_forwarded(999).unwrap());
        assert_eq!(s.list(10).unwrap().len(), 3, "forwarding keeps the alert");
    }

    #[test]
    fn alerts_from_before_the_hub_link_are_queued_for_it() {
        let dir = std::env::temp_dir().join(format!("vc-broker-store-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("broker.sqlite");
        {
            let v1 = Connection::open(&db).unwrap();
            v1.execute_batch(MIGRATIONS[0]).unwrap();
            v1.pragma_update(None, "user_version", 1).unwrap();
            v1.execute(
                "INSERT INTO alerts (severity, category, source, summary) VALUES ('warning', 'file_integrity', \
                 'fanotify', 'from version 1')",
                [],
            )
            .unwrap();
        }
        let s = Store::open(&db).unwrap();
        let queued = s.unforwarded(10).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].alert.summary, "from version 1");
        assert_eq!(
            s.record(&alert(None, "next")).unwrap(),
            2,
            "ids go on from where they were"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reopening_migrates_nothing_twice_and_a_newer_schema_is_refused() {
        let dir = std::env::temp_dir().join(format!("vc-broker-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("broker.sqlite");
        let _ = std::fs::remove_file(&db);
        Store::open(&db).unwrap().record(&alert(None, "kept")).unwrap();
        let again = Store::open(&db).unwrap();
        assert_eq!(again.list(10).unwrap().len(), 1, "the second open kept the data");
        again.conn.pragma_update(None, "user_version", 99).unwrap();
        drop(again);
        assert!(matches!(Store::open(&db), Err(StoreError::TooNew { found: 99, .. })));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
