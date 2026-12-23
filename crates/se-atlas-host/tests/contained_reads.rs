#![cfg(feature = "listener")]
//! A read that panics is the plain error of its own question: the others in
//! the same call, and every later one, are answered.

mod support;

use se_atlas_host::{
    atlas_queries::{Surface, compact, execute},
    service::RecordCheck,
};
use se_core::ops::{AnyOutput, AtlasAsk, AtlasRead};
use se_types::{
    Read,
    code::{
        AtlasPrincipal, MentionTarget, QueryText, RecordHit, RecordPointer, RecordVisibility,
        RelativePath,
    },
};
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// The fault: core's answer about a record panics. One record mentions
/// `src/odd.rs`, so only a question about that file asks for it.
struct Broken;

impl RecordCheck for Broken {
    fn hit(&self, _: &RecordPointer, _: Option<&QueryText>) -> se_types::Result<Read<RecordHit>> {
        panic!("the record check broke")
    }
}

fn start(label: &str) -> Outcome<LiveRoot> {
    let live = LiveRoot::start(
        label,
        &[
            ("src/lib.rs", "pub fn ledger() {}\n"),
            ("src/odd.rs", "pub fn odd() {}\n"),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let (record, _) = build_record_pair(
        &live.spec.project,
        SeedSpec {
            key: "message:odd",
            event_seq: 1,
            occurred_unix_ms: 1,
            title: "odd",
            body: "look at it",
            visibility: RecordVisibility::Project,
            mentions: vec![MentionTarget::File(RelativePath::new("src/odd.rs")?)],
        },
    )?;
    feed_batch(
        live.root()?,
        &live.spec.project,
        None,
        event_id(1)?,
        vec![record],
    )?;
    Ok(live)
}

fn ask(live: &LiveRoot, records: &dyn RecordCheck, questions: &[&str]) -> Outcome<String> {
    let input: AtlasAsk = serde_json::from_value(serde_json::json!({ "query": questions }))?;
    let output = execute(
        live.root()?,
        &AtlasRead::Ask(input),
        records,
        &AtlasPrincipal::Guest,
    )?;
    Ok(compact(&output, 16_384, false, Surface::Cli)?.ok_or("not an Atlas answer")?)
}

#[test]
fn a_question_that_panics_leaves_the_others_their_answers() -> TestResult {
    let live = start("contained-ask")?;
    let shown = ask(&live, &Broken, &["src/odd.rs", "ledger"])?;
    for part in [
        "Atlas failed while",
        "ask src/odd.rs",
        "contained_reads.rs:",
        "other questions still work",
        "## ledger [name]",
        "src/lib.rs",
    ] {
        assert!(shown.contains(part), "{part} is missing:\n{shown}");
    }
    let log = std::fs::read_to_string(live.state.join("failures.log"))?;
    assert_eq!(log.lines().count(), 1, "{log}");
    let later = ask(&live, &DenyAllRecords, &["src/odd.rs", "ledger"])?;
    assert!(!later.contains("Atlas failed"), "{later}");
    Ok(())
}

#[test]
fn a_read_that_panics_is_an_error_and_the_index_works_on() -> TestResult {
    let mut live = start("contained-outline")?;
    let outline = serde_json::from_value(serde_json::json!({ "path": "src/odd.rs" }))?;
    let request = AtlasRead::Outline(outline);
    let run = |records: &dyn RecordCheck| -> Outcome<Result<AnyOutput, String>> {
        let found = execute(live.root()?, &request, records, &AtlasPrincipal::Guest);
        Ok(found.map_err(|error| error.to_string()))
    };
    for _ in 0..4 {
        let error = run(&Broken)?.err().ok_or("the panic was lost")?;
        assert!(error.contains("outline src/odd.rs"), "{error}");
        assert!(run(&DenyAllRecords)?.is_ok());
    }
    // The writer never noticed.
    live.repo
        .write("src/later.rs", "pub fn afterwards() {}\n")?;
    wait_find_path(live.root()?, "afterwards", "src/later.rs")?;
    live.stop(SETTLE_TIMEOUT)
}
