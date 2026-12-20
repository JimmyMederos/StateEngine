//! Impact of a working-tree diff: the paths Git records as changed against a
//! base revision, read by the library without running Git, then the
//! combined dependents and possible tests of every changed indexed file.
use crate::service::{
    RecordCheck, Root,
    wire::{answer, size},
};
use se_atlas::{errors::AtlasResult, render};
use se_core::ops::{AtlasImpactOutput, DiffImpact, IMPACT_DIFF_PATHS};
use se_types::{Read, code::*};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

/// How long reading the diff may take.
const DIFF_READ: Duration = Duration::from_secs(5);
/// How long the per-path impact reads may take together.
const IMPACT_WORK: Duration = Duration::from_secs(5);
/// Changed paths listed by the diff read at most. Past the first
/// [`IMPACT_DIFF_PATHS`] they are not read, but they stay out of the
/// dependents: a changed file is in the diff, not downstream of it.
const DIFF_LISTED: usize = 4096;

pub(super) fn impact(
    engine: &Root,
    diff: &DiffImpact,
    records: &dyn RecordCheck,
    compact_max: Option<usize>,
) -> AtlasResult<AtlasImpactOutput> {
    let index = engine.summary()?;
    let changed = se_repository::changed_paths(
        &engine.spec().source,
        &diff.base,
        DIFF_LISTED,
        Instant::now() + DIFF_READ,
    );
    let changed = match changed {
        Ok(Some(changed)) => changed,
        Ok(None) => {
            let what = "reading the working-tree diff passed its 5-second deadline; retry shortly";
            return Ok(output(
                answer(&index, Read::Unknown { what: what.into() }),
                None,
            ));
        }
        Err(reason) => {
            let data = Read::Unreadable {
                source: "working-tree diff".into(),
                reason,
                error: None,
            };
            return Ok(output(answer(&index, data), None));
        }
    };
    let listed: Vec<RelativePath> = changed
        .paths
        .iter()
        .filter_map(|path| RelativePath::new(path.clone()).ok())
        .collect();
    let mut merged = Combined::new(&listed);
    // Changed paths left unread: past the cap, not listed, or not a path
    // Atlas can name. Their dependents are unknown.
    let more =
        changed.more || listed.len() < changed.paths.len() || listed.len() > IMPACT_DIFF_PATHS;
    if more {
        merged.gap();
    }
    let paths: Vec<RelativePath> = listed.into_iter().take(IMPACT_DIFF_PATHS).collect();
    let mut coverage = Coverage::new(index);
    let started = Instant::now();
    for path in &paths {
        if started.elapsed() >= IMPACT_WORK {
            merged.gap();
            coverage.index.note(CoverageReason::TimeLimit);
            break;
        }
        let read = engine.impact(&diff.query(path.clone()), records)?;
        coverage.add(&read);
        match read.data {
            Read::Present { value } => merged.add(value),
            // A path the index does not hold has no dependents to report.
            Read::Absent { .. } => {}
            // Deleted, private, not yet indexed or unreadable: its
            // dependents are unknown, so the combined answer is incomplete.
            Read::Unknown { .. } | Read::Unreadable { .. } => merged.gap(),
        }
    }
    let mut found = AtlasImpactOutput {
        answer: coverage.answer(merged.impact),
        diff: Some(DiffScope {
            base: diff.base.clone(),
            paths,
            more,
        }),
    };
    match compact_max {
        Some(max) => {
            let scope = found.diff.as_ref().map(render::diff_scope);
            let room = max.saturating_sub(scope.map_or(0, |scope| scope.len()));
            render::fit_impact(&mut found.answer, room);
        }
        None => trim(&mut found, diff.budget.max_bytes as usize),
    }
    Ok(found)
}

fn output(answer: Answer<Read<Impact>>, diff: Option<DiffScope>) -> AtlasImpactOutput {
    AtlasImpactOutput { answer, diff }
}

/// The coverage of every per-path read, merged to the least complete: one
/// stale, partial or advancing read makes the whole answer so.
struct Coverage {
    index: IndexSummary,
    advanced: bool,
    retired: bool,
}

impl Coverage {
    fn new(index: IndexSummary) -> Self {
        Self {
            index,
            advanced: false,
            retired: false,
        }
    }

    fn add(&mut self, read: &Answer<Read<Impact>>) {
        let (into, from) = (&mut self.index, &read.index);
        self.advanced |= read.snapshot_advanced || into.generation != from.generation;
        self.retired |= read.epoch_retired;
        if matches!(into.state, IndexState::Current) {
            into.state = from.state.clone();
        }
        let (into, from) = (&mut into.coverage, &from.coverage);
        into.discovery_complete &= from.discovery_complete;
        into.partial_files = into.partial_files.max(from.partial_files);
        into.stale_files = into.stale_files.max(from.stale_files);
        into.failed_files = into.failed_files.max(from.failed_files);
        into.deferred_files = into.deferred_files.max(from.deferred_files);
        for reason in &from.reasons {
            self.index.note(*reason);
        }
    }

    fn answer(self, impact: Impact) -> Answer<Read<Impact>> {
        let mut found = answer(&self.index, Read::Present { value: impact });
        found.snapshot_advanced = self.advanced;
        found.epoch_retired = self.retired;
        found
    }
}

/// Dependents and tests of every changed file, each listed once. A
/// dependent that is itself changed is already in the diff, so it is left
/// out.
struct Combined {
    impact: Impact,
    changed: BTreeSet<String>,
    seen: BTreeSet<(String, u32)>,
    records: BTreeSet<String>,
}

impl Combined {
    /// `changed` is every listed changed path, read or not.
    fn new(changed: &[RelativePath]) -> Self {
        Self {
            impact: Impact {
                dependents: Vec::new(),
                tests: Vec::new(),
                records: Vec::new(),
                omitted_frontier: 0,
                frontier_count_complete: true,
                next: None,
                complete: true,
            },
            changed: changed
                .iter()
                .map(|path| path.as_str().to_owned())
                .collect(),
            seen: BTreeSet::new(),
            records: BTreeSet::new(),
        }
    }

    /// Some changed path's dependents are unknown, so the omitted count is too.
    fn gap(&mut self) {
        self.impact.complete = false;
        self.impact.frontier_count_complete = false;
    }

    fn add(&mut self, value: Impact) {
        let impact = &mut self.impact;
        impact.complete &= value.complete;
        impact.frontier_count_complete &= value.frontier_count_complete;
        impact.omitted_frontier += value.omitted_frontier;
        for (is_test, dependent) in value
            .dependents
            .into_iter()
            .map(|d| (false, d))
            .chain(value.tests.into_iter().map(|d| (true, d)))
        {
            let path = dependent.pointer.path.as_str();
            let line = dependent.pointer.span.map_or(0, |span| span.start.line);
            if self.changed.contains(path) || !self.seen.insert((path.to_owned(), line)) {
                continue;
            }
            if is_test {
                impact.tests.push(dependent);
            } else {
                impact.dependents.push(dependent);
            }
        }
        for record in value.records {
            if self.records.insert(record.pointer.key.as_str().to_owned()) {
                impact.records.push(record);
            }
        }
    }
}

/// Drop the last tests, dependents, then records, and last the listed
/// paths, until the whole JSON answer fits `max` bytes. Each dropped row
/// counts as omitted; a dropped path leaves `more` set. The fewest dropped
/// entries are found by bisection, so the answer is measured a logarithmic
/// number of times however many paths and rows it holds.
fn trim(found: &mut AtlasImpactOutput, max: usize) {
    let Read::Present { value } = &found.answer.data else {
        return;
    };
    if size(found) <= max {
        return;
    }
    let rows = render::impact_rows(value);
    let paths = found.diff.as_ref().map_or(0, |scope| scope.paths.len());
    let trimmed = |count: usize| {
        let mut found = found.clone();
        if let Read::Present { value } = &mut found.answer.data {
            render::drop_impact_rows(value, count.min(rows));
            value.complete = false;
        }
        if let Some(scope) = found.diff.as_mut().filter(|_| count > rows) {
            scope.paths.truncate(paths - (count - rows));
            scope.more = true;
        }
        found
    };
    let count = render::fewest_dropped(rows + paths, |count| size(&trimmed(count)) <= max);
    *found = trimmed(count);
}
