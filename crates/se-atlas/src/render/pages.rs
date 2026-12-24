//! Compact graph/history pages retain coverage and continuation labels.
use super::reach::{View, reach};
use super::rows::{Limits, Note, Row, list};
use super::*;
use se_types::Page;

/// The longest agent name shown with a change, in bytes.
const MAX_AUTHOR: usize = 64;

pub(super) fn record(value: &RecordHit) -> String {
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
pub(super) struct Fit {
    pub max: usize,
    pub surface: Surface,
}
pub(super) fn finish(
    mut output: String,
    index: &IndexSummary,
    complete: bool,
    next: Option<&AtlasCursor>,
    fit: Fit,
) -> AtlasResult<String> {
    let Fit { max, surface } = fit;
    if output.is_empty() && unfollowed(index) {
        output.push_str(&format!("cannot tell: {UNFOLLOWED}\n"));
    } else if output.is_empty() {
        output.push_str(none(complete));
    } else if !complete && unfollowed(index) {
        output.push_str(&format!("[more uses may exist: {UNFOLLOWED}]\n"));
    } else if !complete {
        output.push_str("[partial: more may exist than was read or listed]\n");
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
    let sites = |tied: bool| {
        let sites = value.items().iter().filter_map(|hit| match hit {
            ReferenceHit::Code(site) => Some(site),
            ReferenceHit::Record(_) => None,
        });
        let sites = sites.filter(|site| (site.accuracy != Accuracy::NameOnly) == tied);
        sites.map(row).collect::<Vec<_>>()
    };
    let caveat = Caveat::new(whole(value), &answer.index.coverage);
    let (certain, loose) = (sites(true), sites(false));
    let known = !unfollowed(&answer.index);
    let said = caveat.said().filter(|_| known);
    match &said {
        // All the lines that say the name are listed.
        Some(said) if certain.is_empty() => {
            let end = if loose.is_empty() { "" } else { ":" };
            output.push_str(&format!("no certain uses; {said}{end}\n"));
        }
        None if value.items().is_empty() && known => match caveat.read {
            true => output.push_str(&format!("no matches{UNSEEN}\n")),
            false => output.push_str(none(false)),
        },
        _ => {}
    }
    list(&mut output, &certain, Limits::ALL);
    if !loose.is_empty() && (said.is_none() || !certain.is_empty()) {
        output.push_str(MAYBE);
    }
    list(&mut output, &loose, Limits::ALL);
    if known && !output.is_empty() {
        let said: Vec<String> = said.into_iter().filter(|_| !certain.is_empty()).collect();
        output.push_str(&caveat.line(&said));
    }
    for hit in value.items() {
        if let ReferenceHit::Record(hit) = hit {
            output.push_str(&record(hit));
            output.push('\n');
        }
    }
    finish(
        output,
        &said_above(&answer.index),
        known || caveat.read,
        value
            .next()
            .map(|c| c.as_str())
            .map(AtlasCursor::new)
            .transpose()?
            .as_ref(),
        fit,
    )
}

/// Over the lines beside certain uses that may be some too.
pub(super) const MAYBE: &str = "maybe (the same name; nothing ties it to this definition):\n";

/// Whether everything a page looked through was read: rows left for the next
/// page are not missing.
pub(super) fn whole<T>(page: &Page<T>) -> bool {
    page.window().exit_code(false) == 0
}

const IMPORTS: [&str; 8] = [
    "import ", "from ", "use ", "pub ", "mod ", "export ", "#include", "pub(",
];

pub(super) fn row(site: &Reference) -> Row<'_> {
    Row {
        path: site.site.path.as_str(),
        line: site.site.span.map(|span| span.start.line),
        within: site.enclosing_name.as_deref(),
        // Most languages' own import lines say what they are.
        tag: match site.kind {
            _ if IMPORTS.iter().any(|word| site.spelling.starts_with(word)) => "",
            ReferenceKind::Import => "import: ",
            ReferenceKind::Export => "re-export: ",
            ReferenceKind::Call | ReferenceKind::TypeUse | ReferenceKind::ValueUse => "",
        },
        text: &site.spelling,
        note: Note {
            of: site.definition.as_ref().map(|path| path.as_str()),
            stale: match site.site.freshness {
                SnapshotFreshness::Current => None,
                state @ (SnapshotFreshness::Stale | SnapshotFreshness::Unknown) => Some(state),
            },
            import: None,
        },
        more: 0,
    }
}
/// Which definition a row reaches, when the target names several.
fn of(definition: Option<&RelativePath>) -> String {
    definition.map_or_else(String::new, |path| {
        format!(" · of {}", escape(path.as_str()))
    })
}
pub fn impact(answer: &Answer<Read<Impact>>, max: usize, surface: Surface) -> AtlasResult<String> {
    impact_page(answer, max, surface, None)
}
/// One target's whole page, or with `view` what a diff reaches.
pub(super) fn impact_page(
    answer: &Answer<Read<Impact>>,
    max: usize,
    surface: Surface,
    view: Option<&View<'_>>,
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
    output.push_str(&match view {
        Some(view) => reach(answer, value, view, surface),
        None => target_reach(answer, value),
    });
    if value.omitted_frontier > 0 {
        let floor = if value.frontier_count_complete {
            ""
        } else {
            " or more"
        };
        output.push_str(&format!(
            "[{}{floor} files past the list limit]\n",
            value.omitted_frontier
        ));
    }
    finish(
        output,
        &answer.index,
        value.complete,
        value.next.as_ref(),
        fit,
    )
}
/// Everything one target reaches, each with the way it is reached.
fn target_reach(answer: &Answer<Read<Impact>>, value: &Impact) -> String {
    let mut output = String::new();
    for (heading, wanted) in [
        ("callers:", Some(DependentRelation::Caller)),
        ("dependents:", None),
        (
            "possible callers (name-only):",
            Some(DependentRelation::PossibleCaller),
        ),
        ("indirect dependents:", Some(DependentRelation::Indirect)),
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
    if value.dependents.is_empty() && !unfollowed(&answer.index) {
        // A name can stand where neither an import nor a call leads.
        output.push_str("dependents: none by import or call; refs lists every line that says it\n");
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
    // A complete walk that reached no test says so: checked and empty is a
    // fact, distinct from a walk cut short, which stays marked partial.
    if value.tests.is_empty() && covered(answer, value) {
        output.push_str("tests: none reach this target\n");
    }
    output
}
/// Classify a dependent row: checked symbol relations keep their variant,
/// while unchecked whole-file dependents stay `None` unless a hop is
/// name-only.
pub(super) fn dependent_relation(dependent: &Dependent) -> Option<DependentRelation> {
    dependent.relation.or_else(|| {
        dependent
            .has_name_only_hop()
            .then_some(DependentRelation::PossibleCaller)
    })
}

fn render_dependent(
    output: &mut String,
    dependent: &Dependent,
    is_test: bool,
    section_unverified: bool,
) {
    let hop_count = dependent.hops.len() + dependent.file_hops.len();
    let unverified = dependent.has_name_only_hop();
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
pub(super) fn covered(answer: &Answer<Read<Impact>>, value: &Impact) -> bool {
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
    fit_view(answer, max, None);
}
/// [`fit_impact`] for a page read as `view`.
pub(super) fn fit_view(answer: &mut Answer<Read<Impact>>, max: usize, view: Option<&View<'_>>) {
    let Read::Present { value } = &answer.data else {
        return;
    };
    let fits = |answer: &_| impact_page(answer, max, Surface::Cli, view).is_ok();
    if fits(answer) {
        return;
    }
    let trimmed = |count: usize| {
        let mut answer = answer.clone();
        if let Read::Present { value } = &mut answer.data {
            drop_impact_rows(value, count);
        }
        answer
    };
    let count = fewest_dropped(impact_rows(value), |count| fits(&trimmed(count)));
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
    for item in value.items() {
        output.push_str(&change(item, now));
    }
    finish(
        output,
        &answer.index,
        whole(value),
        value
            .next()
            .map(|c| c.as_str())
            .map(AtlasCursor::new)
            .transpose()?
            .as_ref(),
        fit,
    )
}
/// One observed change on its own line.
pub(super) fn change(change: &CodeChange, now: i64) -> String {
    match change {
        CodeChange::Edit(edit) => format!(
            "{} {:?} · {}{}\n",
            pointer(&edit.pointer),
            edit.kind,
            author(edit, now),
            if edit.baseline_reset {
                " · baseline reset"
            } else {
                ""
            }
        ),
        CodeChange::Bulk(bulk) => format!(
            "repository activity: {} files · {:?}{}\n",
            bulk.files,
            bulk.reason,
            if bulk.complete { "" } else { " · incomplete" }
        ),
    }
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
    output.push_str(&declarations(value, usize::MAX));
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

/// A file's first `most` declarations under its path, and its coverage when
/// that is not simply whole.
pub(super) fn declarations(value: &Outline, most: usize) -> String {
    let mut output = pointer(&value.file);
    if value.link {
        output.push_str(" · a link, found by its path and not followed");
    } else if !matches!(value.coverage, FileCoverage::Indexed) {
        output.push_str(&format!(" · {}", coverage(&value.coverage)));
    }
    output.push('\n');
    for symbol in value.symbols.iter().take(most) {
        output.push_str(&format!(
            "  L{} {:?} {}{}\n",
            extent(symbol.span),
            symbol.kind,
            escape(&symbol.name),
            members::inline(symbol)
        ));
    }
    output
}
