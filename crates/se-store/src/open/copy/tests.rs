use super::*;
use rusqlite::Connection;
use std::sync::atomic::{AtomicBool, Ordering};

type Check = Result<(), Box<dyn std::error::Error>>;

const ROWS: i64 = 400;

/// Every transaction gives every row the same new value, so a copy that mixes
/// two states shows two values even where each page is intact.
fn write_until(stop: &AtomicBool, home: &Path) -> rusqlite::Result<i64> {
    let mut value = 0;
    while !stop.load(Ordering::Relaxed) {
        let db = Connection::open(home.join(DATABASE))?;
        db.execute_batch("PRAGMA synchronous=OFF; PRAGMA wal_autocheckpoint=0;")?;
        for _ in 0..4 {
            value += 1;
            db.execute("UPDATE pages SET value=?1", [value])?;
            if value % 3 == 0 {
                db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            }
        }
        // Closing the last connection checkpoints and removes the log.
        drop(db);
    }
    Ok(value)
}

#[test]
fn a_copy_taken_beside_a_busy_writer_is_never_torn() -> Check {
    let mut random = [0; 8];
    se_proc::fill_entropy(&mut random)?;
    let root = std::env::temp_dir().join(format!("se-copy-{}", se_types::hex_lower(&random)));
    let home = root.join("home");
    NativeStateFiles::create(&home)?;
    let db = Connection::open(home.join(DATABASE))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE pages(id INTEGER PRIMARY KEY, value INTEGER, fill BLOB);",
    )?;
    for id in 0..ROWS {
        db.execute("INSERT INTO pages VALUES(?1,0,zeroblob(3000))", [id])?;
    }
    db.close().map_err(|(_, error)| error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(home.join(DATABASE), fs::Permissions::from_mode(0o600))?;
    }

    let stop = AtomicBool::new(false);
    let (written, taken) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| write_until(&stop, &home));
        let read = (|| -> Result<u32, Box<dyn std::error::Error>> {
            let until = std::time::Instant::now() + Duration::from_secs(4);
            let mut taken = 0;
            while std::time::Instant::now() < until {
                let copy = match PrivateCopy::take(&home) {
                    Ok(copy) => copy,
                    Err(error) if error.code == StoreErrorCode::Busy => continue,
                    Err(error) => return Err(error.into()),
                };
                let db = Connection::open(copy.directory().join(DATABASE))?;
                let intact: String =
                    db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
                assert_eq!(intact, "ok");
                let (rows, values): (i64, i64) = db.query_row(
                    "SELECT count(*),count(DISTINCT value) FROM pages",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert_eq!((rows, values), (ROWS, 1), "the copy mixes two states");
                db.close().map_err(|(_, error)| error)?;
                copy.remove()?;
                taken += 1;
            }
            Ok(taken)
        })();
        stop.store(true, Ordering::Relaxed);
        (writer.join(), read)
    });
    let written = written.map_err(|_| "the writer panicked")??;
    let taken = taken?;
    fs::remove_dir_all(&root)?;
    assert!(written > 0 && taken > 0, "{written} written, {taken} taken");
    Ok(())
}
