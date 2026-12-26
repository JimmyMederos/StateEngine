//! Quoted SQL identifiers, names the Atlas wire cannot carry, a subtree past
//! the depth bound, and a reader bounded by a deadline.
use se_atlas::index::{
    custody::{GuardedRead, IndexSourceRoot},
    extract::{SymbolKind, extract, imports::Resolver},
    rules::Why,
    store::{BuildOptions, PathOutcome, Reader, Store, StoreIdentity},
    walk::{self, WalkOptions},
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "se-atlas-index-review-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn write(&self, relative: &str, text: &str) -> std::io::Result<()> {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, text)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sql_create_names_may_be_quoted_and_schema_qualified() {
    let sql = concat!(
        "CREATE TABLE \"users\" (id INTEGER);\n",
        "CREATE TABLE IF NOT EXISTS \"app\".\"order items\" (id INTEGER);\n",
        "CREATE UNIQUE INDEX \"users_id\" ON \"users\"(id);\n",
        "CREATE VIEW `active_users` AS SELECT 1;\n",
        "CREATE TABLE [audit log](id INTEGER);\n",
        "CREATE TABLE public.plain(id INTEGER);\n",
        "CREATE TABLE \"unterminated (id INTEGER);\n",
    );
    let extracted = extract("db/schema.sql", sql.as_bytes(), false);
    let names: Vec<(SymbolKind, &str)> = extracted
        .symbols
        .iter()
        .map(|symbol| (symbol.kind, symbol.name.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (SymbolKind::Table, "users"),
            (SymbolKind::Table, "order items"),
            (SymbolKind::Key, "users_id"),
            (SymbolKind::Table, "active_users"),
            (SymbolKind::Table, "audit log"),
            (SymbolKind::Table, "plain"),
        ]
    );
    assert_eq!(extracted.symbols[1].line, 2);
}

#[test]
fn windows_device_names_are_never_indexed_on_any_platform() -> TestResult {
    let repo = TempDir::new("devices")?;
    let reserved = ["src/aux.py", "src/con.rs", "nul.txt", "lib/COM1.c", "lpt9"];
    for path in reserved {
        repo.write(path, "fn reserved() {}\n")?;
    }
    for path in [
        "src/ok.rs",
        "src/console.rs",
        "src/auxiliary.py",
        "com10.txt",
    ] {
        repo.write(path, "fn fine() {}\n")?;
    }
    let root = IndexSourceRoot::open(repo.path())?;
    let discovery = walk::discover(&root, &WalkOptions::default())?;
    assert_eq!(
        discovery.files,
        [
            "com10.txt",
            "src/auxiliary.py",
            "src/console.rs",
            "src/ok.rs"
        ]
    );
    assert_eq!(discovery.count(Why::Unnameable) as usize, reserved.len());
    for path in reserved {
        assert!(
            matches!(root.read_guarded_file(path)?, GuardedRead::Refused),
            "{path}"
        );
    }
    // A watcher event for such a name refuses it too, so no answer ever
    // has to carry a path the wire refuses.
    let state = TempDir::new("devices-state")?;
    let (mut store, _) = Store::open(&state.path().join("atlas.db"), &StoreIdentity::default())?;
    store.cold_build(&root, &BuildOptions::default())?;
    let mut resolver = Resolver::new(discovery.files.iter().map(String::as_str));
    let outcome = store.index_path(&root, &mut resolver, "src/aux.py")?;
    assert!(matches!(outcome, PathOutcome::Refused { removed: false }));
    let indexed: i64 = store
        .connection()
        .query_row("SELECT count(*) FROM files", [], |row| row.get(0))?;
    assert_eq!(indexed, 4);
    Ok(())
}

#[test]
fn a_subtree_past_the_depth_bound_is_skipped_not_fatal() -> TestResult {
    let repo = TempDir::new("deep")?;
    let deep: Vec<&str> = std::iter::repeat_n("d", 140).collect();
    repo.write(&format!("a/{}/deep.rs", deep.join("/")), "fn deep() {}\n")?;
    repo.write("a/shallow.rs", "fn shallow() {}\n")?;
    for name in ["b", "m", "z"] {
        repo.write(&format!("{name}/kept.rs"), "fn kept() {}\n")?;
    }
    let root = IndexSourceRoot::open(repo.path())?;
    let discovery = walk::discover(&root, &WalkOptions::default())?;
    assert_eq!(
        discovery.files,
        ["a/shallow.rs", "b/kept.rs", "m/kept.rs", "z/kept.rs"]
    );
    assert_eq!(discovery.count(Why::TooDeep), 1);
    assert!(!discovery.complete);
    Ok(())
}

fn busy_timeout(reader: &Reader) -> rusqlite::Result<i64> {
    reader
        .connection()
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
}

#[test]
fn a_reader_deadline_interrupts_and_bounds_lock_waits_until_cleared() -> TestResult {
    let repo = TempDir::new("deadline")?;
    repo.write("src/lib.rs", "pub fn one() {}\n")?;
    let state = TempDir::new("deadline-state")?;
    let db = state.path().join("atlas.db");
    let (mut store, _) = Store::open(&db, &StoreIdentity::default())?;
    store.cold_build(
        &IndexSourceRoot::open(repo.path())?,
        &BuildOptions::default(),
    )?;
    let mut reader = Reader::open(&db)?;
    assert_eq!(busy_timeout(&reader)?, 250);
    // A near deadline also cuts the lock wait short of it.
    reader.interrupt_at(Some(Instant::now() + Duration::from_millis(40)))?;
    let waited = busy_timeout(&reader)?;
    assert!((1..=40).contains(&waited), "{waited}");
    // A passed deadline interrupts a statement long enough to check.
    reader.interrupt_at(Some(Instant::now()))?;
    let slow = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000000)
                SELECT count(*) FROM n";
    let result = reader
        .connection()
        .query_row(slow, [], |row| row.get::<_, i64>(0));
    assert!(
        matches!(
            &result,
            Err(error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted)
        ),
        "{result:?}"
    );
    // Clearing restores the defaults: no interrupt and the full lock wait.
    reader.interrupt_at(None)?;
    assert_eq!(busy_timeout(&reader)?, 250);
    let small = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
                 SELECT count(*) FROM n";
    let count: i64 = reader.connection().query_row(small, [], |row| row.get(0))?;
    assert_eq!(count, 10_000);
    Ok(())
}
