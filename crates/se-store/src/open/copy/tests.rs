use super::*;
use rusqlite::Connection;
use std::sync::atomic::{AtomicBool, Ordering};

type Fault = Box<dyn std::error::Error>;
type Check = Result<(), Fault>;

const ROWS: i64 = 400;

/// A home whose store is larger than one chunk, removed with its owner.
struct Home(PathBuf);

impl Home {
    fn new() -> Result<Self, Fault> {
        let mut random = [0; 8];
        se_proc::fill_entropy(&mut random)?;
        let name = format!("se-copy-{}", se_types::hex_lower(&random));
        let home = Self(std::env::temp_dir().join(name));
        NativeStateFiles::create(&home.0)?;
        let db = Connection::open(home.0.join(DATABASE))?;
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
            fs::set_permissions(home.0.join(DATABASE), fs::Permissions::from_mode(0o600))?;
        }
        Ok(home)
    }

    fn bytes(&self) -> std::io::Result<u64> {
        Ok(fs::metadata(self.0.join(DATABASE))?.len())
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("test home cleanup failed: {error}");
        }
    }
}

/// Every transaction gives every row the same new value, so a copy that mixes
/// two states shows two values even where each page is intact.
fn write_until(stop: &AtomicBool, home: &Path, value: fn(i64) -> i64) -> rusqlite::Result<i64> {
    let mut written = 0;
    while !stop.load(Ordering::Relaxed) {
        let db = Connection::open(home.join(DATABASE))?;
        db.execute_batch("PRAGMA synchronous=OFF; PRAGMA wal_autocheckpoint=0;")?;
        for _ in 0..4 {
            written += 1;
            db.execute("UPDATE pages SET value=?1", [value(written)])?;
            if written % 3 == 0 {
                db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            }
        }
        // Closing the last connection checkpoints and removes the log.
        drop(db);
    }
    Ok(written)
}

fn copies_are_whole_beside(value: fn(i64) -> i64) -> Check {
    let home = Home::new()?;
    let home = &home.0;
    let stop = AtomicBool::new(false);
    let (written, taken) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| write_until(&stop, home, value));
        let read = (|| -> Result<u32, Fault> {
            let until = Instant::now() + Duration::from_secs(4);
            let mut taken = 0;
            while Instant::now() < until {
                let copy = match PrivateCopy::take(home) {
                    Ok(copy) => copy,
                    Err(error) if error.code == StoreErrorCode::Busy => continue,
                    Err(error) => return Err(error.into()),
                };
                let db = Connection::open(copy.directory().join(DATABASE))?;
                let intact: String =
                    db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
                let (rows, values): (i64, i64) = db.query_row(
                    "SELECT count(*),count(DISTINCT value) FROM pages",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                if (intact.as_str(), rows, values) != ("ok", ROWS, 1) {
                    return Err(
                        format!("a torn copy: {intact}, {rows} rows, {values} values").into(),
                    );
                }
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
    assert!(written > 0 && taken > 0, "{written} written, {taken} taken");
    Ok(())
}

#[test]
fn a_copy_taken_beside_a_busy_writer_is_never_torn() -> Check {
    copies_are_whole_beside(|step| step)
}

/// Going back and forth between two states can show two readings of the file
/// the same mixture of both.
#[test]
fn a_copy_taken_beside_an_alternating_writer_is_never_torn() -> Check {
    copies_are_whole_beside(|step| step % 2)
}

/// Equal bytes do not prove that nothing was written between two readings.
#[test]
fn a_write_of_the_same_bytes_is_still_noticed() -> Check {
    let home = Home::new()?;
    let path = home.0.join(DATABASE);
    let bytes = fs::read(&path)?;
    // Right after a write, when another could share its clock tick.
    let mut writer = File::options().write(true).open(&path)?;
    writer.write_all(&bytes)?;
    let file = File::open(&path)?;
    let stamp = Stamp::settled(&file)?;
    assert_eq!(Stamp::of(&file)?, stamp);
    writer.rewind()?;
    writer.write_all(&bytes)?;
    drop(writer);
    assert_eq!(fs::read(&path)?, bytes);
    assert_ne!(Stamp::of(&file)?, stamp);
    Ok(())
}

#[test]
fn a_copy_beyond_its_size_or_time_is_refused() -> Check {
    let home = Home::new()?;
    let bytes = home.bytes()?;
    assert!(bytes > CHUNK as u64);
    let fill = |mut allowance: Allowance| -> StoreResult<()> {
        let copy = PrivateCopy::create(&home.0)?;
        let filled = copy.fill(&home.0, &mut allowance);
        ended(filled, copy.remove())
    };
    let wait = Duration::from_secs(30);
    fill(Allowance::new(bytes, wait))?;
    for (allowance, reason) in [
        (Allowance::new(bytes - 1, wait), "too large"),
        (Allowance::new(LARGEST, Duration::ZERO), "too long"),
    ] {
        let refused = fill(allowance).err().ok_or("the copy was not refused")?;
        // Never Busy, which would only be tried again.
        assert_eq!(refused.code, StoreErrorCode::ReadBudgetTooSmall);
        assert!(refused.cause.contains(reason), "{refused:?}");
    }

    // A store over the ceiling is refused before its first byte is copied.
    File::options()
        .write(true)
        .open(home.0.join(DATABASE))?
        .set_len(LARGEST + 1)?;
    let copy = PrivateCopy::create(&home.0)?;
    let refused = Allowance::measure(&home.0, copy.directory()).err();
    let refused = refused.ok_or("the oversized store was accepted")?;
    assert!(refused.cause.contains("too large"), "{refused:?}");
    assert_eq!(fs::read_dir(copy.directory())?.count(), 0);
    copy.remove()?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_copy_that_will_not_go_is_named_beside_the_first_error() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new()?;
    for code in [StoreErrorCode::Busy, StoreErrorCode::Corrupt] {
        let copy = PrivateCopy::create(&home.0)?;
        let directory = copy.directory().to_owned();
        fs::write(directory.join(DATABASE), b"x")?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o500))?;
        let error = ended::<()>(Err(fail(code, "the first error")), copy.remove());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        fs::remove_dir_all(&directory)?;
        let error = error.err().ok_or("the leftover copy was not reported")?;
        assert!(error.cause.contains("the first error"), "{error:?}");
        let named = directory.display().to_string();
        assert!(error.remedy.text.contains(&named), "{error:?}");
        // Busy is retried, which would forget the folder.
        assert_ne!(error.code, StoreErrorCode::Busy);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_log_that_vanishes_is_retried_and_an_unsafe_one_is_refused() -> Check {
    use std::{cell::Cell, os::unix::fs::PermissionsExt};
    let home = Home::new()?;
    let files = NativeStateFiles::open(&home.0)?;
    let (database, log) = (home.0.join(DATABASE), home.0.join(LOG));
    fs::write(&log, [7; 4 * LOG_HEADER])?;
    fs::set_permissions(&log, fs::Permissions::from_mode(0o644))?;
    assert!(files.readback(&log).is_err());

    // Unsafe every time it is looked at.
    let refused = PrivateCopy::take(&home.0)
        .err()
        .ok_or("the unsafe log was read")?;
    assert_eq!(refused.code, StoreErrorCode::Unreadable, "{refused:?}");

    // Failed its checks once, and a sound file has taken the name since.
    let looks = Cell::new(0);
    let replaced = steady(&home.0, &database, || {
        looks.set(looks.get() + 1);
        files.readback(if looks.get() == 1 { &log } else { &database })
    });
    let replaced = replaced.err().ok_or("a replaced file was read")?;
    assert_eq!(replaced.code, StoreErrorCode::Busy, "{replaced:?}");

    // Failed its checks because its name was already gone.
    let gone = steady(&home.0, &home.0.join("gone"), || files.readback(&log));
    let gone = gone.err().ok_or("a vanished file was read")?;
    assert_eq!(gone.code, StoreErrorCode::Busy, "{gone:?}");
    Ok(())
}
