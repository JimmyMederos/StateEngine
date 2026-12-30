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

/// Every place under `folder` that can compile a cached statement.
fn cached_call_sites(folder: &std::path::Path) -> std::io::Result<usize> {
    let mut sites = 0;
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            sites += cached_call_sites(&path)?;
        } else if path.extension().is_some_and(|kind| kind == "rs") && !path.ends_with("tests.rs") {
            let source = std::fs::read_to_string(&path)?;
            let calls = [".prepare_cached(", ".cached_row(", ".head(", ".head_with("];
            sites += calls
                .map(|call| source.matches(call).count())
                .iter()
                .sum::<usize>();
        }
    }
    Ok(sites)
}

/// Protects: a listing that used every cached statement of this crate would
/// still find each one compiled when it comes to the next agent.
#[test]
fn the_statement_cache_holds_every_cached_call_site() -> Result<(), Box<dyn Error>> {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // Two sites build their text. A listing asks for mail by recipient, by
    // sender, by both or by neither; a project head has one of two filters.
    let shapes = cached_call_sites(&source)? + 3 + 1;
    assert!(shapes > 4 && shapes <= super::CACHED_STATEMENTS, "{shapes}");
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
