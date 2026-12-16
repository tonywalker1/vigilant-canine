//! How the broker and the hub open their SQLite stores (`docs/architecture.md`, "Storage"): WAL, a busy timeout, and a
//! schema versioned with `PRAGMA user_version` and built by migrations, each run once, in order, in one transaction.
//!
//! More than one process may open a store at once -- the hub's daemon and its commands, the broker and a reader --
//! and the first opening of a new file is where that goes wrong. Two things make it safe, each found by a test that
//! failed without it:
//!
//! - The switch to WAL needs the file's exclusive lock, and SQLite answers a second process asking for it at the same
//!   moment `SQLITE_BUSY` without calling the busy handler, since a wait there could deadlock. [`open`] retries it
//!   within the busy timeout instead.
//! - [`migrate`] reads the schema version under the write lock (`BEGIN IMMEDIATE`), so two openers cannot both see an
//!   empty file and both run the first migration.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};

/// How long an open or a write waits for another process's lock.
pub const BUSY: Duration = Duration::from_secs(5);

/// Opens, or creates, the store at `path`.
pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    configure(Connection::open_with_flags(path, flags)?)
}

/// A store in memory, for tests.
pub fn in_memory() -> rusqlite::Result<Connection> {
    configure(Connection::open_in_memory()?)
}

fn configure(conn: Connection) -> rusqlite::Result<Connection> {
    // First, because switching to WAL takes the lock too.
    conn.busy_timeout(BUSY)?;
    wal(&conn)?;
    // NORMAL is durable across a crash of the process and loses at most the last transactions on power loss, which
    // for alerts that are also sent on is the usual trade.
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(conn)
}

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
pub enum MigrateError {
    Sqlite(rusqlite::Error),
    /// The file was written by a newer program; reading it with this one could misread it.
    TooNew {
        found: i64,
        known: i64,
    },
}

impl From<rusqlite::Error> for MigrateError {
    fn from(e: rusqlite::Error) -> Self {
        MigrateError::Sqlite(e)
    }
}

/// Brings the schema to the last of `migrations`, where entry `i` takes it from version `i` to `i + 1`.
pub fn migrate(conn: &mut Connection, migrations: &[&str]) -> Result<(), MigrateError> {
    let known = i64::try_from(migrations.len()).expect("fewer migrations than i64::MAX");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if found > known || found < 0 {
        return Err(MigrateError::TooNew { found, known });
    }
    if found == known {
        return Ok(());
    }
    for sql in &migrations[found as usize..] {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", known)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIGRATIONS: &[&str] = &[
        "CREATE TABLE one (a INTEGER);",
        "CREATE TABLE two (b INTEGER); INSERT INTO one VALUES (1);",
    ];

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vc-sqlite-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn migrations_run_once_each_and_a_newer_schema_is_refused() {
        let d = dir("once");
        let path = d.join("s.sqlite");
        let mut c = open(&path).unwrap();
        migrate(&mut c, &MIGRATIONS[..1]).unwrap();
        migrate(&mut c, MIGRATIONS).unwrap();
        migrate(&mut c, MIGRATIONS).unwrap();
        let rows: i64 = c.query_row("SELECT count(*) FROM one", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 1, "the second migration ran once");
        let mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, "wal");
        assert!(matches!(
            migrate(&mut c, &MIGRATIONS[..1]),
            Err(MigrateError::TooNew { found: 2, known: 1 })
        ));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn processes_opening_a_new_file_together_build_it_once() {
        let d = dir("race");
        // Two races, each lost only some of the time, so many rounds of each: a file that does not exist, where the
        // openers contend to switch it to WAL, and a file already in WAL with no schema, where they go straight to
        // the migrations.
        for round in 0..40 {
            let path = d.join(format!("s-{round}.sqlite"));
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
                            let mut c = open(&path).map_err(|e| e.to_string())?;
                            migrate(&mut c, MIGRATIONS).map_err(|e| format!("{e:?}"))
                        })
                    })
                    .collect();
                openers.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(opened.iter().all(Result::is_ok), "round {round}: {opened:?}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
