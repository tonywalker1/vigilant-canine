//! The host's alert store: SQLite, owned by the broker (`docs/architecture.md`, "Storage"). One thread owns the
//! connection; everything else reaches it through a channel.
//!
//! The schema is versioned with `PRAGMA user_version` and built by the migrations below, each run once, in order,
//! inside one transaction. It replaces the C++ `schema_version` table, which recorded the same number in a table of
//! its own. Tables arrive here from `carried-over/schema.sql` as the broker comes to use them.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, params};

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
];

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredAlert {
    pub id: i64,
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
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Store::init(Connection::open_with_flags(path, flags)?)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Store::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        // WAL lets readers (the D-Bus side, a test) read while the broker writes; NORMAL is durable across a crash of
        // the process, and loses at most the last transactions on power loss, which for alerts that are also sent on
        // is the usual trade.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let mut store = Store { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), StoreError> {
        let known = MIGRATIONS.len() as i64;
        let found: i64 = self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if found > known {
            return Err(StoreError::TooNew { found, known });
        }
        let tx = self.conn.transaction()?;
        for sql in &MIGRATIONS[found as usize..] {
            tx.execute_batch(sql)?;
        }
        tx.pragma_update(None, "user_version", known)?;
        tx.commit()?;
        Ok(())
    }

    pub fn record(&self, alert: &Alert) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO alerts (severity, category, source, path, summary) VALUES (?1, ?2, ?3, ?4, ?5)",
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

    /// The newest alerts first, at most `limit` of them.
    pub fn recent(&self, limit: u32) -> Result<Vec<StoredAlert>, StoreError> {
        self.select("ORDER BY id DESC LIMIT ?1", params![limit])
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

    /// `rest` is a constant fragment of SQL; values go in `args`, never into it.
    fn select(&self, rest: &'static str, args: impl rusqlite::Params) -> Result<Vec<StoredAlert>, StoreError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, severity, category, source, path, summary, acknowledged, created_at FROM alerts {rest}"
        ))?;
        let rows = stmt.query_map(args, |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, bool>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, severity, category, source, path, summary, acknowledged, created_at) = row?;
            let corrupt = |column| StoreError::Corrupt { id, column };
            out.push(StoredAlert {
                id,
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
        let got = s.recent(10).unwrap();
        assert_eq!(got.iter().map(|g| g.id).collect::<Vec<_>>(), vec![b, a]);
        assert_eq!(got[1].alert, alert(Some(b"/etc/a"), "one"));
        assert!(!got[0].acknowledged);
        assert!(got[0].created_at.ends_with('Z'), "{}", got[0].created_at);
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
        assert_eq!(s.recent(1).unwrap()[0].alert.path.as_deref(), Some(raw));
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
                "INSERT INTO alerts (severity, category, source, summary) VALUES ('bogus', 'file_integrity', 'fanotify', 'x')",
                [],
            )
            .unwrap_err();
        assert!(err.to_string().contains("CHECK"), "{err}");
    }

    #[test]
    fn reopening_migrates_nothing_twice_and_a_newer_schema_is_refused() {
        let dir = std::env::temp_dir().join(format!("vc-broker-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("broker.sqlite");
        let _ = std::fs::remove_file(&db);
        Store::open(&db).unwrap().record(&alert(None, "kept")).unwrap();
        let again = Store::open(&db).unwrap();
        assert_eq!(again.recent(10).unwrap().len(), 1, "the second open kept the data");
        again.conn.pragma_update(None, "user_version", 99).unwrap();
        drop(again);
        assert!(matches!(Store::open(&db), Err(StoreError::TooNew { found: 99, .. })));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
