//! Impact of a working-tree diff: the paths Git records as changed against a
//! base revision, read by the library without running Git, then the
//! combined dependents and possible tests of every changed indexed file.
use crate::service::{
    RecordCheck, Root,
    wire::{answer, size},
};
use se_atlas::errors::AtlasResult;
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
        IMPACT_DIFF_PATHS,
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
    let paths: Vec<RelativePath> = changed
        .paths
        .iter()
        .filter_map(|path| RelativePath::new(path.clone()).ok())
        .collect();
    let mut merged = Combined::new(&paths, changed.more || paths.len() < changed.paths.len());
    let started = Instant::now();
    let mut index = index;
    for path in &paths {
        if started.elapsed() >= IMPACT_WORK {
            merged.impact.complete = false;
            break;
        }
        let read = engine.impact(&diff.query(path.clone()), records)?;
        index = read.index;
        match read.data {
            Read::Present { value } => merged.add(value),
            // A changed file the index does not hold (deleted, ignored or not
            // source) has no dependents to report.
            Read::Absent { .. } | Read::Unknown { .. } => {}
            Read::Unreadable { .. } => merged.impact.complete = false,
        }
    }
    let scope = DiffScope {
        base: diff.base.clone(),
        paths,
        more: changed.more,
    };
    let mut found = answer(
        &index,
        Read::Present {
            value: merged.impact,
        },
    );
    match compact_max {
        Some(max) => {
            let room = max.saturating_sub(se_atlas::render::diff_scope(&scope).len());
            se_atlas::render::fit_impact(&mut found, room);
        }
        None => trim(&mut found, diff.budget.max_bytes as usize),
    }
    Ok(output(found, Some(scope)))
}

fn output(answer: Answer<Read<Impact>>, diff: Option<DiffScope>) -> AtlasImpactOutput {
    AtlasImpactOutput { answer, diff }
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
    fn new(paths: &[RelativePath], more: bool) -> Self {
        Self {
            impact: Impact {
                dependents: Vec::new(),
                tests: Vec::new(),
                records: Vec::new(),
                omitted_frontier: 0,
                frontier_count_complete: true,
                next: None,
                complete: !more,
            },
            changed: paths.iter().map(|path| path.as_str().to_owned()).collect(),
            seen: BTreeSet::new(),
            records: BTreeSet::new(),
        }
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

/// Drop the last tests, dependents, then records until the JSON answer fits
/// `max` bytes, counting each dropped entry as omitted.
fn trim(found: &mut Answer<Read<Impact>>, max: usize) {
    while size(found) > max {
        let Read::Present { value } = &mut found.data else {
            return;
        };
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
