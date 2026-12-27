//! End-to-end verification for O(N) outline budget fitting,
//! PageBuilder pagination/truncation/cursor consistency, and parallel warm reconcile.
use se_atlas_host::service::{RecordCheck, Root, RootSpec};
use se_types::{
    ProjectId, Read,
    code::{
        AtlasCursor, AtlasTarget, FindQuery, IndexState, OutlineQuery, QueryBudget, QueryText,
        RecordHit, RecordPointer, RefsQuery, RelativePath, RootId, SearchKind, SearchMode,
        SearchOrder, SearchScope,
    },
};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

type TestResult = Result<(), Box<dyn Error>>;

struct NoRecords;
impl RecordCheck for NoRecords {
    fn hit(&self, _: &RecordPointer, _: Option<&QueryText>) -> se_types::Result<Read<RecordHit>> {
        Ok(Read::Absent {
            checked: "none".into(),
        })
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "se-atlas-host-perf-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src"))?;
        fs::create_dir_all(dir.join("idx"))?;
        #[cfg(unix)]
        let dir = fs::canonicalize(&dir)?;
        Ok(Self(dir))
    }

    fn root(&self) -> Result<std::sync::Arc<Root>, Box<dyn Error>> {
        Ok(Root::start(RootSpec {
            project: ProjectId::from_parts(1_700_000_000_000, [11; 10])?,
            root: RootId::from_parts(1_700_000_000_000, [12; 10])?,
            source: self.0.join("src"),
            directory: self.0.join("idx"),
            worktree: None,
        })?)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait_ready(root: &Root) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if matches!(root.summary()?.state, IndexState::Current) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("root did not settle: {:?}", root.summary()?.state).into())
}

fn empty_scope() -> SearchScope {
    SearchScope {
        paths: Vec::new(),
        languages: Vec::new(),
    }
}

fn seed_repo(src: &Path) -> TestResult {
    let mut big_rs = String::new();
    for i in 0..120 {
        big_rs.push_str(&format!(
            "pub fn func_{i:03}(x: usize) -> usize {{ x + {i} }}\n"
        ));
    }
    fs::write(src.join("big.rs"), &big_rs)?;
    for i in 0..96 {
        let dir = src.join(format!("mod_{:02}", i / 12));
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join(format!("f_{i:03}.rs")),
            format!("pub fn target_needle_{i:03}() {{ let _ = {i}; }}\n"),
        )?;
    }
    Ok(())
}

fn verify_outline_budget(root: &Root, tight_budget: QueryBudget) -> TestResult {
    let ans = root.outline(
        &OutlineQuery {
            path: RelativePath::new("big.rs")?,
            next: None,
            budget: tight_budget,
        },
        &NoRecords,
    )?;
    let Read::Present { value: ref outline } = ans.data else {
        return Err("expected Present outline".into());
    };
    assert!(
        !outline.complete,
        "tight budget must mark outline incomplete"
    );
    assert!(!outline.symbols.is_empty() && outline.symbols.len() < 120);
    let json_buf = serde_json::to_vec(&ans)?;
    assert!(json_buf.len() <= tight_budget.max_bytes as usize);
    Ok(())
}

fn verify_pagination(root: &Root) -> TestResult {
    let mut seen = Vec::new();
    let mut next = None;
    for _ in 0..4 {
        let res = root.find(
            &FindQuery {
                query: QueryText::new("target needle")?,
                kind: SearchKind::Symbol,
                mode: None,
                order: SearchOrder::default(),
                regex: false,
                full: false,
                guesses: None,
                scope: empty_scope(),
                budget: QueryBudget {
                    max_results: 5,
                    max_bytes: 16_384,
                    work: Duration::from_millis(250),
                },
                next: next.clone(),
            },
            &NoRecords,
        )?;
        let Read::Present { value } = res.data else {
            return Err("expected Present find results".into());
        };
        assert_eq!(value.page.items().len(), 5);
        next = value
            .page
            .next()
            .map(|c| AtlasCursor::new(c.as_str()))
            .transpose()?;
        seen.extend(value.page.into_items());
        assert!(next.is_some());
    }
    assert_eq!(seen.len(), 20);
    let refs_ans = root.refs(&RefsQuery {
        target: AtlasTarget::Auto(QueryText::new("func_000")?),
        kinds: Vec::new(),
        include_name_only: true,
        budget: QueryBudget {
            max_results: 10,
            max_bytes: 16_384,
            work: Duration::from_millis(250),
        },
        next: None,
    })?;
    assert!(matches!(refs_ans.data, Read::Present { .. }));
    Ok(())
}

fn check_exact_symbol(root: &Root, query: &str) -> Result<usize, Box<dyn Error>> {
    let res = root.find(
        &FindQuery {
            query: QueryText::new(query)?,
            kind: SearchKind::Symbol,
            mode: Some(SearchMode::Phrase),
            order: SearchOrder::default(),
            regex: false,
            full: false,
            guesses: None,
            scope: empty_scope(),
            budget: QueryBudget {
                max_results: 20,
                max_bytes: 65_536,
                work: Duration::from_millis(250),
            },
            next: None,
        },
        &NoRecords,
    )?;
    Ok(match res.data {
        Read::Present { value } if value.fallback_from.is_none() => value.page.items().len(),
        _ => 0,
    })
}

#[test]
fn linear_outline_and_page_builder_pagination_and_parallel_reconcile() -> TestResult {
    let scratch = Scratch::new("all")?;
    let src = scratch.0.join("src");
    seed_repo(&src)?;
    let root = scratch.root()?;
    wait_ready(&root)?;
    let tight_budget = QueryBudget {
        max_results: 200,
        max_bytes: 2_048,
        work: Duration::from_millis(250),
    };
    verify_outline_budget(&root, tight_budget)?;
    verify_pagination(&root)?;

    root.stop(Duration::from_secs(10))?;
    fs::write(
        src.join("mod_00/f_000.rs"),
        "pub fn reconciled_symbol_after_restart() {}\n",
    )?;
    fs::remove_file(src.join("mod_07/f_095.rs"))?;
    fs::write(
        src.join("mod_07/f_new.rs"),
        "pub fn newly_added_after_restart() {}\n",
    )?;

    let restarted = scratch.root()?;
    wait_ready(&restarted)?;
    assert_eq!(
        check_exact_symbol(&restarted, "reconciled_symbol_after_restart")?,
        1
    );
    assert_eq!(
        check_exact_symbol(&restarted, "newly_added_after_restart")?,
        1
    );
    assert_eq!(check_exact_symbol(&restarted, "target_needle_095")?, 0);
    let gone_outline = restarted.outline(
        &OutlineQuery {
            path: RelativePath::new("mod_07/f_095.rs")?,
            next: None,
            budget: tight_budget,
        },
        &NoRecords,
    )?;
    assert!(matches!(gone_outline.data, Read::Unknown { .. }));
    restarted.stop(Duration::from_secs(10))?;
    Ok(())
}
