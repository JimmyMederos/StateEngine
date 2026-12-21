//! Compact graph/history pages retain coverage and continuation labels.
use super::*;
use se_types::Page;
fn record(value: &RecordHit) -> String {
    format!(
        "{:?} {} \"{}\"",
        value.pointer.kind,
        escape(value.pointer.key.as_str()),
        escape(&value.line)
    )
}
fn coverage(value: &FileCoverage) -> String {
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
fn finish(
    mut output: String,
    index: &IndexSummary,
    complete: bool,
    next: Option<&AtlasCursor>,
    max: usize,
) -> AtlasResult<String> {
    if output.is_empty() {
        output.push_str(none(complete));
    } else if !complete {
        output.push_str("[partial; inspect coverage or narrow the query]\n");
    }
    if let Some(next) = next {
        output.push_str(&more(next.as_str()));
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
pub fn refs(answer: &Answer<Read<Page<ReferenceHit>>>, max: usize) -> AtlasResult<String> {
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, max);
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
        max,
    )
}
pub fn impact(answer: &Answer<Read<Impact>>, max: usize) -> AtlasResult<String> {
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, max);
        }
    };
    for (is_test, items) in [(false, &value.dependents), (true, &value.tests)] {
        for dependent in items {
            output.push_str(&format!(
                "{} · {} hop{}{}",
                pointer(&dependent.pointer),
                dependent.hops.len() + dependent.file_hops.len(),
                if dependent.hops.len() + dependent.file_hops.len() == 1 {
                    ""
                } else {
                    "s"
                },
                if is_test { " · possible test" } else { "" }
            ));
            let hops = dependent.hops.iter().map(|h| (&h.site, 0, 0, h.accuracy));
            let files = dependent
                .file_hops
                .iter()
                .map(|h| (&h.site, h.start_byte, h.end_byte, h.accuracy));
            let mut last_accuracy = None;
            for (site, start, end, accuracy) in hops.chain(files) {
                // A site that only repeats the dependent's own pointer adds nothing.
                let repeats_self = *site == dependent.pointer;
                if !repeats_self {
                    output.push_str(&format!(" → {}", pointer(site)));
                }
                if end > start {
                    output.push_str(&format!(" bytes {start}..{end}"));
                }
                if !repeats_self || end > start || last_accuracy != Some(accuracy) {
                    output.push_str(&format!(" ({accuracy:?})"));
                    last_accuracy = Some(accuracy);
                }
            }
            output.push('\n');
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
    finish(
        output,
        &answer.index,
        value.complete,
        value.next.as_ref(),
        max,
    )
}
/// Trim an impact answer until [`impact`] renders it in `max` bytes, the way
/// the service fits one to its byte budget. An impact page is cut by bytes,
/// never by a result limit, so asking again with a smaller limit would only
/// return the same page.
pub fn fit_impact(answer: &mut Answer<Read<Impact>>, max: usize) {
    let Read::Present { value } = &answer.data else {
        return;
    };
    if impact(answer, max).is_ok() {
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
        impact(&trimmed(count), max).is_ok()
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

pub fn changes(answer: &Answer<Read<Page<CodeChange>>>, max: usize) -> AtlasResult<String> {
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, max);
        }
    };
    for change in value.items() {
        match change {
            CodeChange::Edit(edit) => {
                let author = match &edit.author {
                    AuthorHint::Captured { agent, .. } => format!("captured agent {agent}"),
                    AuthorHint::Mixed { .. } => "mixed attribution".into(),
                    AuthorHint::Unknown => "unattributed".into(),
                };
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
        max,
    )
}
pub fn outline(answer: &Answer<Read<Outline>>, max: usize) -> AtlasResult<String> {
    let mut output = String::new();
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => {
            output.push_str(&text);
            return finish(output, &answer.index, true, None, max);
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
        max,
    )
}
