//! The exit code of an answer: how many hits it holds, and whether anything
//! it should have read or listed is missing.
use super::{AtlasImpactOutput, AtlasInspectOutput};
use se_types::{Page, Read, code::*};

pub(crate) fn find_facts(s: &SearchResults) -> (usize, bool) {
    let (hits, gap) = page_facts(&s.page);
    // A page that guesses fill does not know yet how many matches there are.
    let guessing = |text: &TextSearchStats| text.guesses > 0 && text.matches_at_least;
    let gap = gap || s.text.as_ref().is_some_and(guessing);
    let loose = matches!(s.mode, SearchMode::Broad | SearchMode::Related);
    let guess = loose && s.fallback_from.is_some();
    (if guess { 0 } else { hits }, gap)
}
pub(crate) fn map_facts(map: &RepoMap) -> (usize, bool) {
    (
        map.areas.len() + map.hubs.len(),
        !map.complete || !map.current,
    )
}
/// Refs and impact always apply; outline and changes count only when the
/// target has one defining file to read them from, or are the one section
/// asked for.
pub(crate) fn inspect_exit(v: &AtlasInspectOutput, required: bool) -> u8 {
    // Definitions to choose from are the answer when nothing else came.
    if let (Some(InspectFocus::Candidates { capped, .. }), None, None) =
        (&v.focus, &v.refs, &v.impact)
    {
        let index = v.outline.as_ref().map(|answer| &answer.index);
        let whole = !capped && index.is_some_and(IndexSummary::negative_complete);
        return if required && !whole { 2 } else { 0 };
    }
    let only = v.sections() == 1;
    let mut codes = Vec::new();
    codes.extend(v.refs.as_ref().map(|a| exit(a, required, page_facts)));
    codes.extend(v.impact.as_ref().map(|a| exit(a, required, impact_facts)));
    if let Some(a) = v
        .outline
        .as_ref()
        .filter(|a| only || matches!(a.data, Read::Present { .. }))
    {
        codes.push(exit(a, required, outline_facts));
    }
    if let Some(a) = v
        .changes
        .as_ref()
        .filter(|a| only || matches!(a.data, Read::Present { .. }))
    {
        codes.push(exit(a, required, page_facts));
    }
    let worst = codes.iter().copied().max().unwrap_or(0);
    if required || !codes.contains(&0) {
        worst
    } else {
        0
    }
}
/// A diff also answers with the names it changed, and leaves a gap where not
/// every file that may use one was read.
pub(crate) fn impact_exit(v: &AtlasImpactOutput, required: bool) -> u8 {
    let names = v.diff.iter().flat_map(|diff| &diff.names);
    let unread = v.diff.as_ref().is_some_and(|diff| diff.more_names)
        || names.clone().any(|name| !name.complete);
    exit(&v.answer, required, |impact| {
        let (hits, gap) = impact_facts(impact);
        (hits + names.clone().count(), gap || unread)
    })
}
/// One page with no cursor: rows trimmed to the byte budget, or changed paths
/// a diff left unread (past its cap or deadline, or unreadable), are a gap.
pub(crate) fn impact_facts(impact: &Impact) -> (usize, bool) {
    let hits = impact.dependents.len() + impact.tests.len() + impact.records.len();
    (hits, !impact.complete || !impact.frontier_count_complete)
}
pub(crate) fn outline_facts(outline: &Outline) -> (usize, bool) {
    (
        outline.symbols.len() + outline.records.len(),
        !outline.complete,
    )
}
/// Hits, and whether the page misses results its sources hold (unreadable or
/// incomplete), as opposed to one a page or byte limit cut short.
pub(crate) fn page_facts<T>(page: &Page<T>) -> (usize, bool) {
    (page.items().len(), page.window().exit_code(false) != 0)
}
/// `facts` gives the hit count and whether the family itself left a gap.
pub(crate) fn exit<T>(
    answer: &Answer<Read<T>>,
    required: bool,
    facts: impl Fn(&T) -> (usize, bool),
) -> u8 {
    let index = &answer.index;
    let value = match &answer.data {
        Read::Present { value } => value,
        // An unknown target may still appear while the index builds: incomplete.
        // On a complete index it stays a refusal (unavailable or policy-denied).
        Read::Unknown { .. } if !index.negative_complete() => return 2,
        other => return other.exit_code(),
    };
    let (hits, gap) = facts(value);
    let complete = !gap
        && !answer.snapshot_advanced
        && index.negative_complete()
        && !index.coverage.reasons.contains(&CoverageReason::TimeLimit);
    if complete || (hits > 0 && !required) {
        0
    } else {
        2
    }
}
