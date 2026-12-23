//! A scoped search reads every candidate in its scope and none outside it, and
//! an empty quoted phrase is refused instead of scanning.
use se_atlas::index::{
    IndexError,
    custody::IndexSourceRoot,
    store::{BuildOptions, Reader, Store, StoreIdentity},
};
use se_atlas::search::{SearchRequest, search};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> std::io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "se-atlas-search-review-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A repository of `files` paths holding `needle`, indexed cold.
fn indexed(
    label: &str,
    files: &[String],
) -> Result<(TempDir, TempDir, IndexSourceRoot, Reader), Box<dyn std::error::Error>> {
    let repo = TempDir::new(label)?;
    for path in files {
        let full = repo.0.join(path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(full, "fn needle() {}\n")?;
    }
    let state = TempDir::new(&format!("{label}-state"))?;
    let db = state.0.join("atlas.db");
    let (mut store, _) = Store::open(&db, &StoreIdentity::default())?;
    let root = IndexSourceRoot::open(&repo.0)?;
    store.cold_build(&root, &BuildOptions::default())?;
    let reader = Reader::open(&db)?;
    Ok((repo, state, root, reader))
}

#[test]
fn a_scoped_search_reads_every_candidate_in_scope() -> TestResult {
    let files: Vec<String> = (0..400)
        .flat_map(|n| [format!("in/f{n:03}.rs"), format!("out/f{n:03}.rs")])
        .collect();
    let (_repo, _state, root, reader) = indexed("scoped", &files)?;
    let mut request = SearchRequest::new("needle");
    request.in_paths = vec!["in".into()];
    request.deadline = Duration::from_secs(60);
    let outcome = search(&reader, &root, &request)?;
    assert!(!outcome.hits.is_empty());
    assert!(outcome.hits.iter().all(|hit| hit.path.starts_with("in/")));
    assert_eq!((outcome.files_read, outcome.candidate_files), (400, 400));
    assert_eq!((outcome.matches, outcome.matching_files), (400, 400));
    assert_eq!(outcome.omitted, 400 - outcome.hits.len());
    assert!(!outcome.stopped_early());
    Ok(())
}

#[test]
fn an_empty_quoted_phrase_is_refused_not_scanned() -> TestResult {
    let (_repo, _state, root, reader) = indexed("empty-phrase", &["src/lib.rs".to_owned()])?;
    for query in ["\"\"", "\" \"", "\"\" \"\""] {
        let result = search(&reader, &root, &SearchRequest::new(query));
        assert!(
            matches!(result, Err(IndexError::Invalid(_))),
            "{query}: {result:?}"
        );
    }
    // A phrase beside an empty one still searches.
    let outcome = search(&reader, &root, &SearchRequest::new("\"\" needle"))?;
    assert!(!outcome.hits.is_empty());
    Ok(())
}
