//! The open seam keeps NOFOLLOW on Unix: a symlinked final name is refused
//! behind a trusted ancestor, while a real final file still opens.
#![cfg(unix)]
use super::open;
use rusqlite::OpenFlags;
use std::{error::Error, os::unix::fs::symlink};
// A std-only fixture root: the seam test needs no state-file custody, so it
// keeps this crate's tests free of the shared custody-backed directory
// helper.
struct TempRoot(std::path::PathBuf);
impl std::ops::Deref for TempRoot {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl TempRoot {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "se-store-seam-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir(&dir)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn unix_open_refuses_a_symlinked_final_name_behind_a_trusted_ancestor() -> Result<(), Box<dyn Error>>
{
    let root = TempRoot::new()?;
    let real = root.join("real");
    std::fs::create_dir(&real)?;
    // A real database at the real location: the refusal is about the name,
    // not the content.
    {
        let db = rusqlite::Connection::open(real.join("db.sqlite"))?;
        db.execute_batch("CREATE TABLE probe (x INTEGER)")?;
    }
    let alias = root.join("alias");
    symlink(&real, &alias)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let opened = open(&alias.join("db.sqlite"), flags);
    assert!(
        opened.is_ok(),
        "trusted ancestor with a real final file refused: {opened:?}"
    );
    drop(opened);
    let linked_name = real.join("linked.sqlite");
    symlink(real.join("db.sqlite"), &linked_name)?;
    let refused = open(&alias.join("linked.sqlite"), flags);
    assert!(
        refused.is_err(),
        "a symlinked final name opened at the seam"
    );
    Ok(())
}

/// How often the sources under `folder` contain any of `calls`.
fn occurrences(folder: &std::path::Path, calls: &[&str]) -> std::io::Result<usize> {
    let mut found = 0;
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            found += occurrences(&path, calls)?;
        } else if path.extension().is_some_and(|kind| kind == "rs") && !path.ends_with("tests.rs") {
            let source = std::fs::read_to_string(&path)?;
            found += calls
                .iter()
                .map(|call| source.matches(call).count())
                .sum::<usize>();
        }
    }
    Ok(found)
}

/// Protects: one `se status` finds each statement still compiled when it comes
/// to the next agent. Its statements are bounded by this crate's cached call
/// sites. This says nothing of a connection that serves every kind of mail
/// listing: those filters combine into more statements, one listing at a time.
#[test]
fn the_statement_cache_holds_what_one_status_can_reach() -> Result<(), Box<dyn Error>> {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let calls = [".prepare_cached(", ".cached_row(", ".head(", ".head_with("];
    let sites = occurrences(&source, &calls)?;
    // Three sites do not name a fixed statement. One only passes on the text of
    // the counted callers. Status gives each of the others two texts: the newest
    // mail of a sender, to anyone or to one recipient; and a project's head, in
    // its own scope or in the registry. A new such site must be counted here.
    let built = [
        ".prepare_cached(sql",
        ".prepare_cached(&",
        ".head(\"projects\", &",
    ];
    assert_eq!(occurrences(&source, &built)?, 3);
    let shapes = sites + 2;
    assert!(sites > 0 && shapes <= super::CACHED_STATEMENTS, "{shapes}");
    let root = TempRoot::new()?;
    let path = root.join("db.sqlite");
    rusqlite::Connection::open(&path)?.execute_batch("CREATE TABLE probe (x INTEGER)")?;
    let db = super::connect(&path, false, std::time::Duration::from_secs(1))?;
    for earlier_runs in 0..2 {
        for shape in 0..shapes {
            let mut kept = db.prepare_cached(&format!("SELECT {shape}"))?;
            let runs = kept.get_status(rusqlite::StatementStatus::Run);
            assert_eq!(runs, earlier_runs, "statement {shape} of {shapes}");
            kept.query_row([], |row| row.get::<_, i64>(0))?;
        }
    }
    Ok(())
}
