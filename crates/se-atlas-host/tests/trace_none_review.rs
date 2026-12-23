//! Traces that report a checked "none" about code the index kept no
//! declarations or imports of.
mod support;

use se_atlas::render::{self, Surface};
use se_types::{
    Read,
    code::{AtlasTarget, CoverageReason, QueryText, TraceQuery},
};
use support::{LiveRoot, SETTLE_TIMEOUT, STOP_TIMEOUT, TestResult, budget, wait_current};

fn assert_open(label: &str, caller: &str) -> TestResult {
    let mut live = LiveRoot::start(
        label,
        &[
            ("lib/a.js", "export function shared() { return 1 }\n"),
            ("web/user.js", caller),
        ],
    )?;
    let root = live.root()?;
    let _ = wait_current(root, SETTLE_TIMEOUT)?;
    let answer = root.trace(&TraceQuery {
        from: None,
        to: Some(AtlasTarget::Auto(QueryText::new("shared")?)),
        depth: 1,
        budget: budget(200, 16_384)?,
    })?;
    let text = render::trace(&answer, 8_192, Surface::Cli)?;
    let Read::Present { value } = answer.data else {
        return Err(format!("no trace: {text}").into());
    };
    assert!(
        !value.calls.is_empty() || !value.complete,
        "called complete with no caller:\n{text}"
    );
    live.stop(STOP_TIMEOUT)
}

/// One long line, as a bundler writes it. `se atlas refs` lists it.
#[test]
fn a_caller_in_a_minified_file_is_listed_or_the_answer_stays_open() -> TestResult {
    let mut bundle = String::from("import{shared}from'../lib/a.js';");
    for at in 0..900 {
        bundle.push_str(&format!("var a{at}=function(){{return shared()+{at}}};"));
    }
    bundle.push('\n');
    assert_open("none-minified", &bundle)
}

/// Brackets nested past the limit leave a file without an outline.
#[test]
fn a_caller_in_a_too_deeply_nested_file_is_listed_or_the_answer_stays_open() -> TestResult {
    let (open, close) = ("[".repeat(3_000), "]".repeat(3_000));
    let text = format!(
        "import {{ shared }} from '../lib/a.js'\nexport function deep() {{ return {open}shared(){close} }}\n"
    );
    assert_open("none-nested", &text)
}

/// Right after an edit the index is behind, and a caller just written is not
/// in it yet. `refs` then says its "no matches" is incomplete.
#[test]
fn no_callers_beside_unindexed_edits_or_a_file_read_in_part_is_only_so_far() -> TestResult {
    let mut live = LiveRoot::start("none-behind", &[("a.py", "def alone():\n    return 1\n")])?;
    let root = live.root()?;
    let _ = wait_current(root, SETTLE_TIMEOUT)?;
    let query = TraceQuery {
        from: None,
        to: Some(AtlasTarget::Auto(QueryText::new("alone")?)),
        depth: 1,
        budget: budget(200, 16_384)?,
    };
    let mut flat = Vec::new();
    for reason in [
        CoverageReason::StaleSnapshot,
        CoverageReason::SourceBytesLimit,
    ] {
        let mut answer = root.trace(&query)?;
        answer.index.note(reason);
        let text = render::trace(&answer, 8_192, Surface::Tool)?;
        if text.contains("no callers found") && !text.contains("so far") {
            flat.push(format!("{reason:?}:\n{text}"));
        }
    }
    assert!(flat.is_empty(), "{}", flat.join("\n"));
    live.stop(STOP_TIMEOUT)
}
