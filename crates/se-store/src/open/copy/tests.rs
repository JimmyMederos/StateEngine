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
        let StoreDetail::LeftBehind {
            directory: named, ..
        } = &error.detail
        else {
            return Err(format!("the folder is not named: {error:?}").into());
        };
        assert_eq!(*named, directory);
        // Busy is retried, which would forget the folder.
        assert_ne!(error.code, StoreErrorCode::Busy);
    }
    Ok(())
}

/// The writer names a new log at once, so only the opened one can tell that it
/// was removed.
#[test]
fn a_log_removed_while_it_is_opened_is_never_called_unsafe() -> Check {
    let home = Home::new()?;
    let files = NativeStateFiles::open(&home.0)?;
    let log = home.0.join(LOG);
    // Small, so that the log is opened and measured as often as possible.
    fs::write(home.0.join(DATABASE), b"a small database")?;
    let stop = AtomicBool::new(false);
    let (writer, read) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| -> std::io::Result<()> {
            while !stop.load(Ordering::Relaxed) {
                let mut options = File::options();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                options.open(&log)?.write_all(&[7; 2 * LOG_HEADER])?;
                fs::remove_file(&log)?;
            }
            Ok(())
        });
        let until = Instant::now() + Duration::from_secs(1);
        let mut read = Ok(());
        while read.is_ok() && Instant::now() < until {
            read = [
                log_generation(&files, &home.0).map(drop),
                untouched::sidecar_bytes(&home.0, LOG).map(drop),
                PrivateCopy::take(&home.0).and_then(PrivateCopy::remove),
            ]
            .into_iter()
            .find(|read| matches!(read, Err(error) if error.code != StoreErrorCode::Busy))
            .unwrap_or(Ok(()));
        }
        stop.store(true, Ordering::Relaxed);
        (writer.join(), read)
    });
    writer.map_err(|_| "the writer panicked")??;
    Ok(read?)
}

/// Let every account read `path`, which its home never allows.
fn open_to_everyone(path: &Path) -> Check {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    #[cfg(windows)]
    {
        let granted = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-1-0:(R)"])
            .output()?;
        assert!(granted.status.success(), "{granted:?}");
    }
    Ok(())
}

#[test]
fn an_unsafe_log_is_refused_and_never_retried() -> Check {
    let home = Home::new()?;
    let log = home.0.join(LOG);
    fs::write(&log, [7; 2 * LOG_HEADER])?;
    open_to_everyone(&log)?;
    let refused = PrivateCopy::take(&home.0)
        .err()
        .ok_or("the unsafe log was read")?;
    assert_eq!(refused.code, StoreErrorCode::Unreadable, "{refused:?}");
    assert!(refused.cause.contains("LocationUnsafe"), "{refused:?}");
    Ok(())
}

/// Only a removal under way makes a size that cannot be read worth a retry.
#[test]
fn a_log_that_cannot_be_measured_is_refused_and_never_retried() -> Check {
    let home = Home::new()?;
    let log = home.0.join(LOG);
    let refused = |what: &str| -> Check {
        let error = PrivateCopy::take(&home.0).err();
        let error = error.ok_or_else(|| format!("{what} was read"))?;
        assert_eq!(error.code, StoreErrorCode::Unreadable, "{what}: {error:?}");
        Ok(())
    };
    fs::create_dir(&log)?;
    refused("a folder")?;
    fs::remove_dir(&log)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::os::unix::fs::symlink(home.0.join(DATABASE), &log)?;
        refused("a link")?;
        fs::set_permissions(&home.0, fs::Permissions::from_mode(0o600))?;
        let closed = untouched::sidecar_bytes(&home.0, LOG).err();
        fs::set_permissions(&home.0, fs::Permissions::from_mode(0o700))?;
        let closed = closed.ok_or("a log in a closed home was measured")?;
        assert_eq!(closed.code, StoreErrorCode::Unreadable, "{closed:?}");
    }
    Ok(())
}

#[test]
fn a_store_with_an_unfinished_journal_is_not_copied() -> Check {
    let home = Home::new()?;
    fs::write(home.0.join(JOURNAL), b"unfinished")?;
    let copy = PrivateCopy::create(&home.0)?;
    let filled = copy.fill(
        &home.0,
        &mut Allowance::new(LARGEST, Duration::from_secs(30)),
    );
    let copied = fs::read_dir(copy.directory())?.count();
    copy.remove()?;
    let refused = filled.err().ok_or("the changing store was copied")?;
    assert_eq!(refused.code, StoreErrorCode::Busy, "{refused:?}");
    assert_eq!(copied, 0, "refused only after copying");
    Ok(())
}

#[test]
fn only_the_file_itself_can_vanish() -> Check {
    let home = Home::new()?;
    let (absent, present) = (home.0.join(LOG), home.0.join(DATABASE));
    let about = |code, path: &Path| StateFileError {
        code,
        operation: "a failed check",
        path: path.to_owned(),
        source: None,
    };
    use StateFileErrorCode::{LocationUnsafe, SourceChanged, Unreadable, Unsupported};
    for (code, path, expected) in [
        (LocationUnsafe, &absent, true),
        (Unreadable, &absent, true),
        // A replaced home is never a moving store, whatever is missing in it.
        (SourceChanged, &absent, false),
        (Unsupported, &absent, false),
        (LocationUnsafe, &home.0, false),
        (Unreadable, &home.0, false),
    ] {
        let error = about(code, path);
        assert_eq!(vanished(&error, &absent), expected, "{error}");
    }
    // Still there, so still unsafe.
    assert!(!vanished(&about(LocationUnsafe, &present), &present));
    Ok(())
}
