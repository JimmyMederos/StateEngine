//! Proves incremental relink matches a full cold build across Rust custom `[lib]`,
//! Go package/fallback directories, TypeScript dotted names, Sass partials,
//! create-remove-create cycles, and pure in-place edits; also verifies cold-build
//! cache_size restoration, Words::evict() full hit equivalence, and tokenizer counts.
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
type EdgeDump = (Vec<(String, String, Option<String>)>, Vec<(String, String)>);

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

    fn assert_matches_cold(&self, tag: &str, root: &IndexSourceRoot, inc: &Store) -> TestResult {
        let db_dir = self.0.join(tag);
        fs::create_dir_all(&db_dir)?;
        let (mut fresh, _) = Store::open(&db_dir.join("atlas.db"), &identity(&self.0.join("src")))?;
        fresh.cold_build(root, &BuildOptions::default())?;
        assert_eq!(dump_edges(inc)?, dump_edges(&fresh)?);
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

fn dump_edges(store: &Store) -> Result<EdgeDump, Box<dyn Error>> {
    let conn = store.connection();
    let mut imp: Vec<(String, String, Option<String>)> = conn
        .prepare(
            "SELECT f.path, i.spelling, t.path
             FROM imp i JOIN files f ON f.id = i.file
             LEFT JOIN files t ON t.id = i.target_file
             ORDER BY f.path, i.spelling, coalesce(t.path, '')",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    imp.sort();
    let mut covers: Vec<(String, String)> = conn
        .prepare(
            "SELECT a.path, b.path FROM covers c
             JOIN files a ON a.id = c.test_file
             JOIN files b ON b.id = c.target_file
             ORDER BY a.path, b.path",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    covers.sort();
    Ok((imp, covers))
}

#[test]
fn relink_matches_cold_build_across_rust_go_ts_and_python() -> TestResult {
    let scratch = Scratch::new("relink-eq")?;
    let src = scratch.0.join("src");
    fs::create_dir_all(&src)?;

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
        .pragma_query_value(None, "cache_size", |row| row.get(0))?;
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
    scratch.assert_matches_cold("fresh1", &root, &inc_store)?;

    // 2. Pure in-place content edit (no create/remove) + atomic save + pure deletions
    scratch.write(
        "web/app.ts",
        "import { x } from './helper';\nexport const z = x + 1;\n",
    )?;
    inc_store.index_path(&root, &mut resolver, "web/app.ts")?;
    inc_store.relink(&resolver)?;
    scratch.assert_matches_cold("fresh_inplace", &root, &inc_store)?;

    inc_store.remove_file("src/foo/bar.rs")?;
    resolver.remove("src/foo/bar.rs");
    inc_store.index_path(&root, &mut resolver, "src/foo/bar.rs")?;
    scratch.remove("web/helper.ts")?;
    scratch.remove("pkg/a.go")?;
    inc_store.index_path(&root, &mut resolver, "web/helper.ts")?;
    inc_store.index_path(&root, &mut resolver, "pkg/a.go")?;
    inc_store.relink(&resolver)?;
    scratch.assert_matches_cold("fresh2", &root, &inc_store)?;

    verify_words_evict(&scratch.0.join("inc/atlas.db"), &root)
}

#[test]
fn relink_matches_cold_build_for_custom_lib_dotted_ts_sass_and_create_remove_create() -> TestResult
{
    let scratch = Scratch::new("relink-edge-cases")?;
    let src = scratch.0.join("src");
    fs::create_dir_all(&src)?;

    // Cargo custom [lib] path, Go fallback directory, TS dotted name, Sass partial
    scratch.write(
        "Cargo.toml",
        "[package]\nname = \"custom_demo\"\nversion = \"0.1.0\"\n[lib]\npath = \"custom/entry.rs\"\n",
    )?;
    scratch.write("custom/entry.rs", "pub mod sub;\n")?;
    scratch.write("src/bin/app.rs", "use custom_demo::sub;\n")?;
    scratch.write("go.mod", "module example.com/fallback\n")?;
    scratch.write(
        "cmd/main.go",
        "package main\nimport \"example.com/fallback/util\"\n",
    )?;
    scratch.write(
        "web/index.ts",
        "import { svc } from './user.service';\nexport { svc };\n",
    )?;
    scratch.write("web/user.service.js", "export const svc = 1;\n")?;
    scratch.write("styles/app.scss", "@use 'button';\n")?;
    scratch.write("styles/button.scss", ".btn { color: red; }\n")?;

    let root = IndexSourceRoot::open(&src)?;
    fs::create_dir_all(scratch.0.join("inc"))?;
    let (mut inc_store, _) = Store::open(&scratch.0.join("inc/atlas.db"), &identity(&src))?;
    inc_store.cold_build(&root, &BuildOptions::default())?;

    let mut resolver = Resolver::from_root(
        &root,
        [
            "Cargo.toml",
            "custom/entry.rs",
            "src/bin/app.rs",
            "go.mod",
            "cmd/main.go",
            "web/index.ts",
            "web/user.service.js",
            "styles/app.scss",
            "styles/button.scss",
        ],
    );

    // Add Cargo custom lib submodule, Go fallback dir file, TS dotted shadowing file, Sass partial
    scratch.write("custom/sub.rs", "pub fn sub() {}\n")?;
    scratch.write("util/fallback.go", "package util\nfunc F() {}\n")?;
    scratch.write("web/user.service.ts", "export const svc = 2;\n")?;
    scratch.write("styles/_button.scss", ".btn { color: blue; }\n")?;
    for p in [
        "custom/sub.rs",
        "util/fallback.go",
        "web/user.service.ts",
        "styles/_button.scss",
    ] {
        inc_store.index_path(&root, &mut resolver, p)?;
    }
    // Create-remove-create cycle of a brand-new file inside one batch before relink()
    scratch.write("styles/extra.scss", ".x {}\n")?;
    inc_store.index_path(&root, &mut resolver, "styles/extra.scss")?;
    scratch.remove("styles/extra.scss")?;
    inc_store.index_path(&root, &mut resolver, "styles/extra.scss")?;
    scratch.write("styles/extra.scss", ".x { color: green; }\n")?;
    inc_store.index_path(&root, &mut resolver, "styles/extra.scss")?;

    inc_store.relink(&resolver)?;
    scratch.assert_matches_cold("fresh_edge", &root, &inc_store)
}

fn verify_words_evict(db: &Path, root: &IndexSourceRoot) -> TestResult {
    let words = Arc::new(Words::default());
    let reader = se_atlas::index::store::Reader::sharing(db, words.clone())?;
    assert!(words.is_empty());
    let req = se_atlas::search::SearchRequest::new("helpe");
    let before = se_atlas::search::search(&reader, root, &req)?;
    assert!(!words.is_empty());
    assert!(!before.hits.is_empty());
    words.evict();
    assert!(words.is_empty());
    let after = se_atlas::search::search(&reader, root, &req)?;
    assert_eq!(before.matches, after.matches);
    assert_eq!(before.hits, after.hits);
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
