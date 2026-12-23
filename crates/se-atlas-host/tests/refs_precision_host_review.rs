//! Wire-level end-to-end regression tests for QA Friction #6 through `se-atlas-host`.
mod support;

use se_atlas::render;
use se_types::{
    Read,
    code::{
        Accuracy, AtlasTarget, AtlasText as _, FindMethod, HitTarget, QueryText, ReferenceHit,
        ReferenceKind, RefsQuery, SearchKind, SymbolKind,
    },
};
use std::time::Duration;
use support::{
    DenyAllRecords, LiveRoot, SETTLE_TIMEOUT, STOP_TIMEOUT, TestResult, budget, find_query,
    wait_current,
};

fn refs_req(target: AtlasTarget, kinds: Vec<ReferenceKind>) -> RefsQuery {
    RefsQuery {
        target,
        kinds,
        include_name_only: true,
        next: None,
        budget: se_types::code::QueryBudget {
            max_results: 50,
            max_bytes: 16_384,
            work: Duration::from_secs(10),
        },
    }
}

#[test]
fn wire_refs_and_find_enforce_comment_exclusion_qualified_resolution_and_honest_render()
-> TestResult {
    let mut live = LiveRoot::start(
        "wire-refs-precision",
        &[
            (
                "crates/se-render/src/lib.rs",
                "pub mod terminal;\npub mod ui;\n",
            ),
            (
                "crates/se-render/src/terminal.rs",
                concat!(
                    "// Header comment about terminal text\n",
                    "pub fn text(input: &str) -> String {\n",
                    "    input.to_owned()\n",
                    "}\n",
                ),
            ),
            (
                "crates/se-render/src/ui.rs",
                concat!(
                    "use crate::terminal;\n",
                    "// Comment mentioning text should never be ImportedFile\n",
                    "pub fn draw(text: &str) -> String {\n",
                    "    let _ = text.len();\n",
                    "    terminal::text(text)\n",
                    "}\n",
                ),
            ),
            ("README.md", "Documenting terminal text.\n"),
        ],
    )?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;

    // 1. Qualified wire refs (`terminal::text`) resolves without error and classifies as Call.
    let ans = live.root()?.refs(&refs_req(
        AtlasTarget::Auto(QueryText::new("terminal::text")?),
        Vec::new(),
    ))?;
    let Read::Present { value: page } = ans.data else {
        return Err("terminal::text must resolve on wire".into());
    };
    let hits: Vec<_> = page
        .items()
        .iter()
        .filter_map(|h| match h {
            ReferenceHit::Code(r) => Some(r),
            ReferenceHit::Record(_) => None,
        })
        .collect();
    assert_eq!(hits.len(), 1, "only real call line in ui.rs: {hits:?}");
    assert_eq!(hits[0].site.path.as_str(), "crates/se-render/src/ui.rs");
    assert_eq!(hits[0].site.span.map(|s| s.start.line), Some(5));
    assert_eq!(hits[0].kind, ReferenceKind::Call);
    assert_eq!(hits[0].accuracy, Accuracy::ImportedFile);
    assert!(
        hits[0].enclosing.is_some(),
        "enclosing SymbolId must be populated"
    );
    assert_eq!(hits[0].enclosing_name.as_deref(), Some("draw"));

    // 2. FILE:LINE wire refs on symbol declaration never emits comment lines as ImportedFile.
    let ans_line = live.root()?.refs(&refs_req(
        AtlasTarget::Auto(QueryText::new("crates/se-render/src/terminal.rs:2")?),
        Vec::new(),
    ))?;
    let rendered_refs = render::refs(&ans_line, 8192, render::Surface::Cli)?;
    assert!(!rendered_refs.contains("// Comment"), "{rendered_refs}");
    assert!(
        rendered_refs.contains("crates/se-render/src/ui.rs\n  L5 in draw: terminal::text(text)"),
        "{rendered_refs}"
    );

    // 3. Kind filter on wire (`kinds: [Import]`) excludes Call lines.
    let ans_imp = live.root()?.refs(&refs_req(
        AtlasTarget::Auto(QueryText::new("terminal::text")?),
        vec![ReferenceKind::Import],
    ))?;
    let Read::Present { value: imp_page } = ans_imp.data else {
        return Err("filtered refs must return Present".into());
    };
    assert!(imp_page.items().is_empty());

    // 4. Wire `find` for `terminal::text` reports an ExactName Function symbol and renders its definition.
    let fq = find_query(SearchKind::All, "terminal::text", budget(20, 16_384)?, None)?;
    let find_ans = live.root()?.find(&fq, &DenyAllRecords)?;
    let rendered_find = render::search(&find_ans, 8192, false, render::Surface::Cli)?;
    let Read::Present { value: results } = find_ans.data else {
        return Err("find must return Present".into());
    };
    let first = results.page.items().first().ok_or("must have top hit")?;
    let HitTarget::Code(code) = &first.target else {
        return Err("expected Code hit".into());
    };
    assert_eq!(code.kind, Some(SymbolKind::Function));
    assert_eq!(code.method, FindMethod::ExactName);
    assert!(
        rendered_find.contains("crates/se-render/src/terminal.rs\n  L2 definition: pub fn text("),
        "{rendered_find}"
    );

    live.stop(STOP_TIMEOUT)
}
