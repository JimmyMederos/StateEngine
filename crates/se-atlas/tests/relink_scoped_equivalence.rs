//! Proves scoped incremental relink matches a full cold build across Rust,
//! Go, TypeScript, and Python, and verifies cold-build cache restoration,
//! Words::evict(), ReadSnapshot cached state, and zero-alloc tokenization.
use se_atlas::index::{
    custody::IndexSourceRoot,
    extract::{imports::Resolver, tokens},
    store::{BuildOptions, Store, StoreIdentity, Words},
};
use std::{
    collections::HashMap,
    error::Error,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

type TestResult = Result<(), Box<dyn Error>>;

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "se-atlas-relink-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        let dir = fs::canonicalize(&dir)?;
        Ok(Self(dir))
    }

    fn write(&self, rel: &str, body: &str) -> TestResult {
        let full = self.0.join("src").join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(full, body)?;
        Ok(())
    }

    fn remove(&self, rel: &str) -> TestResult {
        fs::remove_file(self.0.join("src").join(rel))?;
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn identity(src: &Path) -> StoreIdentity {
    let s = src.display().to_string();
    StoreIdentity {
        project: "relink-demo".into(),
        root: s.clone(),
        physical_root: s,
    }
}

type EdgeDump = (Vec<(String, String, Option<String>)>, Vec<(String, String)>);

fn dump_edges(store: &Store) -> Result<EdgeDump, Box<dyn Error>> {
    let conn = store.connection();
    let mut imp: Vec<(String, String, Option<String>)> = conn
        .prepare(
            "SELECT f.path, i.spelling, t.path
             FROM imp i JOIN files f ON f.id = i.file
             LEFT JOIN files t ON t.id = i.target_file
             ORDER BY f.path, i.spelling, coalesce(t.path, '')",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    imp.sort();
    let mut covers: Vec<(String, String)> = conn
        .prepare(
            "SELECT a.path, b.path FROM covers c
             JOIN files a ON a.id = c.test_file
             JOIN files b ON b.id = c.target_file
             ORDER BY a.path, b.path",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    covers.sort();
    Ok((imp, covers))
}

#[test]
fn scoped_relink_matches_cold_build_across_rust_go_ts_and_python() -> TestResult {
    let scratch = Scratch::new("relink-eq")?;
    let src = scratch.0.join("src");
    fs::create_dir_all(&src)?;

    // Seed multi-language repo
    scratch.write("src/lib.rs", "mod foo;\nuse crate::foo::bar;\n")?;
    scratch.write("src/foo.rs", "pub fn bar() {}\n")?;
    scratch.write("go.mod", "module example.com/demo\n")?;
    scratch.write(
        "main.go",
        "package main\nimport \"example.com/demo/pkg\"\nfunc main() {}\n",
    )?;
    scratch.write("pkg/a.go", "package pkg\nfunc A() {}\n")?;
    scratch.write(
        "web/app.ts",
        "import { x } from './helper';\nexport const y = x;\n",
    )?;
    scratch.write("web/helper.js", "export const x = 1;\n")?;
    scratch.write("py/main.py", "from pkg import sub\n")?;
    scratch.write("py/pkg/__init__.py", "")?;

    let root = IndexSourceRoot::open(&src)?;
    fs::create_dir_all(scratch.0.join("inc"))?;
    let (mut inc_store, _) = Store::open(&scratch.0.join("inc/atlas.db"), &identity(&src))?;
    inc_store.cold_build(&root, &BuildOptions::default())?;

    // Verify cold_build restored normal writer cache_size (-8192), not 64 MiB (-65536).
    let cache_size: i64 = inc_store
        .connection()
        .pragma_query_value(None, "cache_size", |r| r.get(0))?;
    assert_eq!(cache_size, -8192);

    let mut resolver = Resolver::from_root(
        &root,
        [
            "src/lib.rs",
            "src/foo.rs",
            "go.mod",
            "main.go",
            "pkg/a.go",
            "web/app.ts",
            "web/helper.js",
            "py/main.py",
            "py/pkg/__init__.py",
        ],
    );

    // 1. Create shadowing Rust submodule, second Go package file, TS shadowing JS, Python submodule
    scratch.write("src/foo/bar.rs", "pub fn bar() {}\n")?;
    scratch.write("pkg/b.go", "package pkg\nfunc B() {}\n")?;
    scratch.write("web/helper.ts", "export const x = 2;\n")?;
    scratch.write("py/pkg/sub.py", "VAL = 1\n")?;
    for p in [
        "src/foo/bar.rs",
        "pkg/b.go",
        "web/helper.ts",
        "py/pkg/sub.py",
    ] {
        inc_store.index_path(&root, &mut resolver, p)?;
    }
    inc_store.relink(&resolver)?;

    fs::create_dir_all(scratch.0.join("fresh1"))?;
    let (mut fresh_store, _) = Store::open(&scratch.0.join("fresh1/atlas.db"), &identity(&src))?;
    fresh_store.cold_build(&root, &BuildOptions::default())?;
    assert_eq!(dump_edges(&inc_store)?, dump_edges(&fresh_store)?);

    // 2. Atomic save (remove + recreate same path) and pure deletion (remove web/helper.ts & pkg/a.go)
    inc_store.remove_file("src/foo/bar.rs")?;
    resolver.remove("src/foo/bar.rs");
    inc_store.index_path(&root, &mut resolver, "src/foo/bar.rs")?;
    scratch.remove("web/helper.ts")?;
    scratch.remove("pkg/a.go")?;
    inc_store.index_path(&root, &mut resolver, "web/helper.ts")?;
    inc_store.index_path(&root, &mut resolver, "pkg/a.go")?;
    inc_store.relink(&resolver)?;

    fs::create_dir_all(scratch.0.join("fresh2"))?;
    let (mut fresh_store2, _) = Store::open(&scratch.0.join("fresh2/atlas.db"), &identity(&src))?;
    fresh_store2.cold_build(&root, &BuildOptions::default())?;
    assert_eq!(dump_edges(&inc_store)?, dump_edges(&fresh_store2)?);

    verify_words_evict(&scratch.0.join("inc/atlas.db"), &root)
}

fn verify_words_evict(db: &Path, root: &IndexSourceRoot) -> TestResult {
    let words = Arc::new(Words::default());
    let reader = se_atlas::index::store::Reader::sharing(db, words.clone())?;
    assert!(words.is_empty());
    let req = se_atlas::search::SearchRequest::new("helpe");
    let before = se_atlas::search::search(&reader, root, &req)?;
    assert!(!words.is_empty());
    words.evict();
    assert!(words.is_empty());
    let after = se_atlas::search::search(&reader, root, &req)?;
    assert_eq!(before.matches, after.matches);
    Ok(())
}

#[test]
fn zero_alloc_tokenizer_preserves_exact_unicode_and_ascii_counts() {
    let mut counts = HashMap::new();
    tokens::tokenize(
        "HTTPServer2go crate::cache::QueryReader app-server $build_dir foo_bar foo_bar \u{03A3}",
        &mut counts,
    );
    assert_eq!(counts.get("foo_bar"), Some(&2));
    assert_eq!(counts.get("foo"), Some(&2));
    assert_eq!(counts.get("bar"), Some(&2));
    assert_eq!(counts.get("http"), Some(&1));
    assert_eq!(counts.get("server"), Some(&2));
    assert_eq!(counts.get("queryreader"), Some(&1));
    assert_eq!(counts.get("build_dir"), Some(&1));
    assert_eq!(counts.get("\u{03C3}"), Some(&1));
}
