//! Compact graph/history pages retain coverage and continuation labels.
use super::*;
use se_types::Page;

/// The longest agent name shown with a change, in bytes.
const MAX_AUTHOR: usize = 64;

fn record(value: &RecordHit) -> String {
    format!(
        "{:?} {} \"{}\"",
        value.pointer.kind,
        escape(value.pointer.key.as_str()),
        escape(&value.line)
    )
}
pub(super) fn coverage(value: &FileCoverage) -> String {
    match value {
        FileCoverage::Indexed => "indexed".into(),
        FileCoverage::Partial { reasons } => format!("partial: {reasons:?}"),
        FileCoverage::Deferred { reason } => format!("deferred: {reason:?}"),
        FileCoverage::Failed { error } => format!("failed: {}", escape(&error.message())),
        FileCoverage::Stale {
            reason,
            last_good_generation,
            diagnostic,
            ..
        } => {
            let mut text = format!(
                "stale: {reason:?}; last good generation {}",
                last_good_generation.0
            );
            if let Some(error) = diagnostic {
                text.push_str(&format!("; {}", escape(&error.message())));
            }
            text
        }
    }
}
pub(super) fn available<T>(value: &Read<T>) -> std::result::Result<&T, String> {
    match value {
        Read::Present { value } => Ok(value),
        Read::Absent { checked } => Err(format!("absent: {}\n", escape(checked))),
        Read::Unknown { what } => Err(format!("unknown: {}\n", escape(what))),
        Read::Unreadable { source, reason, .. } => Err(format!(
            "unreadable {}: {}\n",
            escape(source),
            escape(reason)
        )),
    }
}
/// Where a page's continuation goes and how many bytes it may take.
#[derive(Clone, Copy)]
struct Fit {
    max: usize,
    surface: Surface,
}
fn finish(
    mut output: String,
    index: &IndexSummary,
    complete: bool,
    next: Option<&AtlasCursor>,
    fit: Fit,
) -> AtlasResult<String> {
    let Fit { max, surface } = fit;
    if output.is_empty() {
        output.push_str(none(complete));
    } else if !complete {
        output.push_str("[partial; inspect coverage or narrow the query]\n");
    }
    if let Some(next) = next {
        output.push_str(&more(next.as_str(), surface));
    }
    output.push_str(&footer(index));
    if output.len() > max {
        return Err(capacity(
            "Atlas compact response bytes",
            output.len() as u64,
            max as u64,
        ));
    }
    Ok(output)
}
pub fn refs(
    answer: &Answer<Read<Page<ReferenceHit>>>,
    max: usize,
    surface: Surface,
) -> AtlasResult<String> {
    let fit = Fit { max, surface };
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, fit);
        }
    };
    for hit in value.items() {
        let line = match hit {
            ReferenceHit::Code(site) => {
                let mut text = format!(
                    "{} {:?} {}",
                    pointer(&site.site),
                    site.kind,
                    escape(&site.spelling),
                );
                if let Some(enclosing) = &site.enclosing_name {
                    text.push_str(&format!(" · in {}", escape(enclosing)));
                }
                text.push_str(&format!(" · {:?}", site.accuracy));
                text.push_str(&of(site.definition.as_ref()));
                text
            }
            ReferenceHit::Record(hit) => record(hit),
        };
        output.push_str(&line);
        output.push('\n');
    }
    finish(
        output,
        &answer.index,
        value.window().complete(),
        value
            .next()
            .map(|c| c.as_str())
            .map(AtlasCursor::new)
            .transpose()?
            .as_ref(),
        fit,
    )
}
/// Which definition a row reaches, when the target names several.
fn of(definition: Option<&RelativePath>) -> String {
    definition.map_or_else(String::new, |path| {
        format!(" · of {}", escape(path.as_str()))
    })
}
pub fn impact(answer: &Answer<Read<Impact>>, max: usize, surface: Surface) -> AtlasResult<String> {
    impact_page(answer, max, surface, true)
}
/// `targeted` is false when a diff changed nothing, so no target was walked,
/// or changed a test itself, so an empty test list would read as untested.
pub(super) fn impact_page(
    answer: &Answer<Read<Impact>>,
    max: usize,
    surface: Surface,
    targeted: bool,
) -> AtlasResult<String> {
    let fit = Fit { max, surface };
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, fit);
        }
    };
    for (heading, wanted) in [
        ("callers:", Some(DependentRelation::Caller)),
        ("dependents:", None),
        (
            "possible callers (name-only):",
            Some(DependentRelation::PossibleCaller),
        ),
        (
            "import-only dependents:",
            Some(DependentRelation::ImportOnly),
        ),
    ] {
        let mut headed = false;
        for dependent in &value.dependents {
            if dependent_relation(dependent) != wanted {
                continue;
            }
            if !headed {
                output.push_str(heading);
                output.push('\n');
                headed = true;
            }
            render_dependent(
                &mut output,
                dependent,
                false,
                wanted == Some(DependentRelation::PossibleCaller),
            );
        }
    }
    if !value.tests.is_empty() {
        output.push_str("possible tests:\n");
        for dependent in &value.tests {
            render_dependent(&mut output, dependent, true, false);
        }
    }
    for hit in &value.records {
        output.push_str(&record(hit));
        output.push('\n');
    }
    if !value.frontier_count_complete {
        output.push_str("[additional frontier count unknown]\n");
    } else if value.omitted_frontier > 0 {
        output.push_str(&format!(
            "[{} frontier nodes omitted]\n",
            value.omitted_frontier
        ));
    }
    // A complete walk that reached no test says so: checked and empty is a
    // fact, distinct from a walk cut short, which stays marked partial.
    if targeted && value.tests.is_empty() && covered(answer, value) {
        output.push_str("tests: none reach this target\n");
    }
    finish(
        output,
        &answer.index,
        value.complete,
        value.next.as_ref(),
        fit,
    )
}
/// Classify a dependent row: checked symbol relations keep their variant,
/// while unchecked whole-file dependents stay `None` unless a hop is
/// name-only.
fn dependent_relation(dependent: &Dependent) -> Option<DependentRelation> {
    if let Some(relation) = dependent.relation {
        return Some(relation);
    }
    let unverified = dependent
        .hops
        .iter()
        .any(|hop| hop.accuracy == Accuracy::NameOnly)
        || dependent
            .file_hops
            .iter()
            .any(|hop| hop.accuracy == Accuracy::NameOnly);
    unverified.then_some(DependentRelation::PossibleCaller)
}

fn render_dependent(
    output: &mut String,
    dependent: &Dependent,
    is_test: bool,
    section_unverified: bool,
) {
    let hop_count = dependent.hops.len() + dependent.file_hops.len();
    let unverified = dependent
        .hops
        .iter()
        .any(|hop| hop.accuracy == Accuracy::NameOnly)
        || dependent
            .file_hops
            .iter()
            .any(|hop| hop.accuracy == Accuracy::NameOnly);
    output.push_str(&pointer(&dependent.pointer));
    if is_test && hop_count == 0 {
        output.push_str(" · inline");
    } else if hop_count > 1 {
        output.push_str(&format!(" · {hop_count} hops"));
    }
    if is_test && unverified {
        output.push_str(" · name-only");
    }
    output.push_str(&of(dependent.definition.as_ref()));
    let hops = dependent.hops.iter().map(|h| (&h.site, h.accuracy));
    let files = dependent.file_hops.iter().map(|h| (&h.site, h.accuracy));
    for (site, accuracy) in hops.chain(files) {
        if *site == dependent.pointer
            || (site.path == dependent.pointer.path && site.span.is_none())
        {
            continue;
        }
        output.push_str(&format!(" → {}", pointer(site)));
        if accuracy == Accuracy::NameOnly && !section_unverified && !(is_test && unverified) {
            output.push_str(" (name-only)");
        }
    }
    output.push('\n');
}

/// Whether an impact answer walked everything it could reach, in one
/// snapshot of an index that holds every file.
fn covered(answer: &Answer<Read<Impact>>, value: &Impact) -> bool {
    value.complete
        && value.frontier_count_complete
        && value.omitted_frontier == 0
        && value.next.is_none()
        && !answer.snapshot_advanced
        && !answer.epoch_retired
        && answer.index.negative_complete()
        && answer.index.coverage.reasons.is_empty()
}
/// Trim an impact answer until [`impact`] renders it in `max` bytes, the way
/// the service fits one to its byte budget. An impact page is cut by bytes,
/// never by a result limit, so asking again with a smaller limit would only
/// return the same page.
/// Fitted for the CLI, whose hints are the longer spelling, so it fits
/// either surface.
pub fn fit_impact(answer: &mut Answer<Read<Impact>>, max: usize) {
    let Read::Present { value } = &answer.data else {
        return;
    };
    if impact(answer, max, Surface::Cli).is_ok() {
        return;
    }
    let trimmed = |count: usize| {
        let mut answer = answer.clone();
        if let Read::Present { value } = &mut answer.data {
            drop_impact_rows(value, count);
        }
        answer
    };
    let count = fewest_dropped(impact_rows(value), |count| {
        impact(&trimmed(count), max, Surface::Cli).is_ok()
    });
    *answer = trimmed(count);
}
/// The rows an impact fitter may drop: tests, dependents and records.
pub fn impact_rows(value: &Impact) -> usize {
    value.tests.len() + value.dependents.len() + value.records.len()
}
/// Drop the last `count` rows the way every impact fitter does: tests while
/// they outnumber dependents, then dependents, then records. Each dropped
/// row counts as omitted, and a trimmed answer is incomplete.
pub fn drop_impact_rows(value: &mut Impact, count: usize) {
    for _ in 0..count {
        let dropped = if value.tests.len() > value.dependents.len() {
            value.tests.pop().is_some()
        } else {
            value.dependents.pop().is_some() || value.records.pop().is_some()
        };
        if !dropped {
            return;
        }
        value.omitted_frontier += 1;
        value.complete = false;
    }
}
/// The fewest of `total` entries to drop for `fits` to hold, found by
/// bisection, so a fitter measures its answer a logarithmic number of times;
/// dropping more never makes an answer larger. `total` when none fits.
pub fn fewest_dropped(total: usize, fits: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high) = (0, total);
    while low < high {
        let mid = low + (high - low) / 2;
        if fits(mid) {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    low
}

pub fn changes(
    answer: &Answer<Read<Page<CodeChange>>>,
    max: usize,
    surface: Surface,
) -> AtlasResult<String> {
    let fit = Fit { max, surface };
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, fit);
        }
    };
    let now = crate::index::store::now_unix_ms();
    for change in value.items() {
        match change {
            CodeChange::Edit(edit) => {
                let author = author(edit, now);
                output.push_str(&format!(
                    "{} {:?} · {author}{}\n",
                    pointer(&edit.pointer),
                    edit.kind,
                    if edit.baseline_reset {
                        " · baseline reset"
                    } else {
                        ""
                    }
                ));
            }
            CodeChange::Bulk(bulk) => output.push_str(&format!(
                "repository activity: {} files · {:?}{}\n",
                bulk.files,
                bulk.reason,
                if bulk.complete { "" } else { " · incomplete" }
            )),
        }
    }
    finish(
        output,
        &answer.index,
        value.window().complete(),
        value
            .next()
            .map(|c| c.as_str())
            .map(AtlasCursor::new)
            .transpose()?
            .as_ref(),
        fit,
    )
}
/// `edited by NAME 6m ago`, or that no single agent is known to have edited.
fn author(edit: &CodeEdit, now_unix_ms: i64) -> String {
    let name = match &edit.author {
        AuthorHint::Captured { .. } | AuthorHint::Witnessed { .. } => edit.author.agent(),
        AuthorHint::Mixed { .. } => return "mixed attribution".into(),
        AuthorHint::Unknown => None,
    };
    let Some((_, name)) = name else {
        return "unattributed".into();
    };
    let name = terminal::preview_line(name, MAX_AUTHOR, "…");
    let Some(at) = edit.observed_unix_ms else {
        return format!("edited by {name}");
    };
    format!(
        "edited by {name} {} ago",
        age(now_unix_ms.saturating_sub(at))
    )
}
/// A past moment's age in its largest useful unit.
pub(super) fn age(milliseconds: i64) -> String {
    match milliseconds.max(0) / 60_000 {
        minutes @ 0..60 => format!("{minutes}m"),
        minutes @ 60..2880 => format!("{}h", minutes / 60),
        minutes => format!("{}d", minutes / 1440),
    }
}
pub fn outline(
    answer: &Answer<Read<Outline>>,
    max: usize,
    surface: Surface,
) -> AtlasResult<String> {
    let fit = Fit { max, surface };
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, fit);
        }
    };
    output.push_str(&format!(
        "{} · {}\n",
        pointer(&value.file),
        coverage(&value.coverage)
    ));
    for symbol in &value.symbols {
        output.push_str(&format!(
            "{} {:?} {}\n",
            location(&value.file.path, Some(symbol.span)),
            symbol.kind,
            escape(&symbol.name)
        ));
    }
    for hit in &value.records {
        output.push_str(&record(hit));
        output.push('\n');
    }
    finish(
        output,
        &answer.index,
        value.complete,
        value.next.as_ref(),
        fit,
    )
}
