//! Impact of a working-tree diff: the paths Git records as changed against a
//! base revision (read by libgit2 first, with a bounded non-interactive CLI Git
//! fallback when needed), then the combined dependents and possible tests of
//! the symbols their changed lines touch, or of the whole file when they touch
//! more than symbols.
use super::{
    beside,
    touched::{self, ChangedFile},
};
use crate::service::{RecordCheck, Root, wire::answer};
use se_atlas::{errors::AtlasResult, index::store::now_unix_ms, query::threads::in_order};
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
/// Targets walked at once. Each walk may read files on threads of its own.
const WALKS: usize = 4;
/// Changed paths listed by the diff read at most. Past the first
/// [`IMPACT_DIFF_PATHS`] they are not read, but they stay out of the
/// dependents: a changed file is in the diff, not downstream of it.
const DIFF_LISTED: usize = 4096;
/// How long another agent's edit counts as recent beside a diff.
const RECENT_EDITS: Duration = Duration::from_secs(24 * 60 * 60);
/// Recent edits listed.
const MAX_EDITS: usize = 5;

pub(super) fn impact(
    engine: &Root,
    diff: &DiffImpact,
    records: &dyn RecordCheck,
    viewer: &AtlasPrincipal,
) -> AtlasResult<AtlasImpactOutput> {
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
            return unread(engine, Read::Unknown { what: what.into() });
        }
        Err(reason) => {
            let data = Read::Unreadable {
                source: "working-tree diff".into(),
                reason,
                error: None,
            };
            return unread(engine, data);
        }
    };
    let excluded = engine.excludes_paths(changed.paths.iter().map(String::as_str));
    let mut visible_total = 0usize;
    let mut listed = Vec::new();
    for (path, skip) in changed.paths.iter().zip(excluded) {
        if skip {
            continue;
        }
        visible_total += 1;
        if let Ok(rel) = RelativePath::new(path.clone()) {
            listed.push(rel);
        }
    }
    let initial_more =
        changed.more || listed.len() < visible_total || listed.len() > IMPACT_DIFF_PATHS;
    let all: Vec<String> = listed.iter().map(|path| path.as_str().to_owned()).collect();
    let scope = touched::scope(engine, &changed, listed)?;
    let initial_more = initial_more || scope.incomplete;
    let index = engine.summary()?;
    let query = |target: &AtlasTarget| diff.query(target.clone());
    let (mut merged, paths, more) = collect_impact(
        scope.files,
        initial_more,
        index,
        IMPACT_WORK,
        |target| engine.walk_impact(&query(target)),
        |target, walk| engine.impact_of(walk, &query(target), records),
    )?;
    if let Read::Present { value } = &mut merged.data {
        let changed = all.iter().map(String::as_str).collect();
        scope.names.reach(value, &changed)?;
    }
    let read = |path: &RelativePath| paths.contains(path);
    let mut diff = DiffScope {
        base: diff.base.clone(),
        symbols: scope.symbols,
        removed: scope.names.removed(),
        more_names: scope.names.more,
        names: scope.names.found,
        changed_tests: scope.tests,
        edits: Vec::new(),
        paths: Vec::new(),
        more,
    };
    // Past the deadline a path was not walked, so nothing in it was either.
    diff.symbols.retain(|symbol| read(&symbol.path));
    diff.removed.retain(|gone| read(&gone.path));
    diff.names.retain(|name| read(&name.path));
    diff.edits = recent_edits(engine, viewer, &paths, &merged)?;
    diff.paths = paths;
    let mut co_changed = beside::companions(
        engine,
        &diff
            .paths
            .iter()
            .map(|path| path.as_str())
            .collect::<Vec<_>>(),
    )?;
    co_changed
        .files
        .retain(|file| !all.iter().any(|path| path == file.path.as_str()));
    Ok(AtlasImpactOutput {
        answer: merged,
        diff: Some(diff),
        co_changed: Some(co_changed),
    })
}

/// The answer when the diff itself could not be read.
fn unread(engine: &Root, data: Read<Impact>) -> AtlasResult<AtlasImpactOutput> {
    Ok(AtlasImpactOutput {
        answer: answer(&engine.summary()?, data),
        diff: None,
        co_changed: None,
    })
}

/// Other agents' recent witnessed edits of the changed files and of what the
/// answer lists as reached: where two agents' work may meet.
fn recent_edits(
    engine: &Root,
    viewer: &AtlasPrincipal,
    changed: &[RelativePath],
    merged: &Answer<Read<Impact>>,
) -> AtlasResult<Vec<RecentEditor>> {
    let own = match viewer {
        AtlasPrincipal::Agent(agent) => Some(agent),
        AtlasPrincipal::Human(_) | AtlasPrincipal::Guest => None,
        AtlasPrincipal::Remote(_) => return Ok(Vec::new()),
    };
    let mut paths: BTreeSet<&str> = changed.iter().map(|path| path.as_str()).collect();
    if let Read::Present { value } = &merged.data {
        let rows = value.dependents.iter().chain(&value.tests);
        paths.extend(rows.map(|row| row.pointer.path.as_str()));
    }
    let window = i64::try_from(RECENT_EDITS.as_millis()).unwrap_or(i64::MAX);
    let since = now_unix_ms().saturating_sub(window);
    let mut found = Vec::new();
    for (path, edit) in engine.recent_edits(&paths, since, own, MAX_EDITS)? {
        found.push(RecentEditor {
            path: RelativePath::new(path)?,
            agent: edit.agent,
            name: edit.name,
            observed_unix_ms: edit.at_unix_ms,
        });
    }
    Ok(found)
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

fn relation_rank(relation: Option<DependentRelation>) -> u8 {
    match relation {
        Some(DependentRelation::Caller) => 0,
        None => 1,
        Some(DependentRelation::PossibleCaller) => 2,
        Some(DependentRelation::Indirect) => 3,
    }
}

fn dependent_rank(dependent: &Dependent) -> (u8, bool, usize) {
    let unverified = dependent.has_name_only_hop();
    let relation = dependent
        .relation
        .or_else(|| unverified.then_some(DependentRelation::PossibleCaller));
    let hops = dependent.hops.len() + dependent.file_hops.len();
    (relation_rank(relation), unverified, hops)
}

/// Dependents and tests of every changed file, each listed once. A
/// dependent that is itself changed is already in the diff, so it is left
/// out; a changed test stays, or a tested change would read as untested.
struct Combined {
    impact: Impact,
    changed: BTreeSet<String>,
    /// Several walks are combined, so rows one omits another may list.
    several: bool,
    seen: BTreeSet<(bool, String, u32)>,
    records: BTreeSet<String>,
}

impl Combined {
    /// `changed` is every listed changed path, read or not.
    fn new(changed: &[ChangedFile]) -> Self {
        Self {
            several: changed.iter().map(|file| file.targets.len()).sum::<usize>() > 1,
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
                .map(|file| file.path.as_str().to_owned())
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
        if self.several && impact.omitted_frontier > 0 {
            impact.frontier_count_complete = false;
        }
        for (is_test, dependent) in value
            .dependents
            .into_iter()
            .map(|d| (false, d))
            .chain(value.tests.into_iter().map(|d| (true, d)))
        {
            let path = dependent.pointer.path.as_str();
            let line = dependent.pointer.span.map_or(0, |span| span.start.line);
            if !is_test && self.changed.contains(path) {
                continue;
            }
            let rows = if is_test {
                &mut impact.tests
            } else {
                &mut impact.dependents
            };
            if !self.seen.insert((is_test, path.to_owned(), line)) {
                if let Some(existing) = rows.iter_mut().find(|d| {
                    d.pointer.path.as_str() == path
                        && d.pointer.span.map_or(0, |span| span.start.line) == line
                }) && dependent_rank(&dependent) < dependent_rank(existing)
                {
                    *existing = dependent;
                }
                continue;
            }
            rows.push(dependent);
        }
        for record in value.records {
            if self.records.insert(record.pointer.key.as_str().to_owned()) {
                impact.records.push(record);
            }
        }
    }
}

/// The impact of every listed file's targets, each in two steps: `walk` runs
/// on several threads, `answer` on this one, in the targets' order.
fn collect_impact<T: Send>(
    listed: Vec<ChangedFile>,
    mut more: bool,
    index: IndexSummary,
    work_limit: Duration,
    walk: impl Fn(&AtlasTarget) -> AtlasResult<T> + Sync,
    mut answer: impl FnMut(&AtlasTarget, T) -> AtlasResult<Answer<Read<Impact>>>,
) -> AtlasResult<(Answer<Read<Impact>>, Vec<RelativePath>, bool)> {
    let mut merged = Combined::new(&listed);
    if more {
        merged.gap();
    }
    let mut paths = Vec::with_capacity(listed.len().min(IMPACT_DIFF_PATHS));
    let mut coverage = Coverage::new(index);
    let read = listed.iter().take(IMPACT_DIFF_PATHS);
    let targets: Vec<AtlasTarget> = read.flat_map(|file| file.targets.clone()).collect();
    let started = Instant::now();
    // `None` for a target the time limit left out.
    let walked = in_order(&targets, WALKS, 1, |target| {
        (started.elapsed() < work_limit).then(|| walk(target))
    });
    let mut walked = walked.into_iter();
    'files: for file in listed.into_iter().take(IMPACT_DIFF_PATHS) {
        for (at, target) in file.targets.iter().enumerate() {
            let Some(walk) = walked.next().flatten() else {
                // Its thread died, so what it reaches is unknown.
                merged.gap();
                continue;
            };
            let Some(walk) = walk else {
                more = true;
                merged.gap();
                coverage.index.note(CoverageReason::TimeLimit);
                if at > 0 {
                    paths.push(file.path);
                }
                break 'files;
            };
            let found = answer(target, walk?)?;
            coverage.add(&found);
            match found.data {
                Read::Present { value } => merged.add(value),
                Read::Absent { .. } => {}
                Read::Unknown { .. } | Read::Unreadable { .. } => merged.gap(),
            }
        }
        paths.push(file.path);
    }
    Ok((coverage.answer(merged.impact), paths, more))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn whole(path: &RelativePath) -> ChangedFile {
        ChangedFile {
            path: path.clone(),
            targets: vec![AtlasTarget::File(path.clone())],
        }
    }

    #[test]
    fn deadline_lists_only_attempted_paths_and_sets_more() -> se_types::Result<()> {
        let index = IndexSummary {
            project: "prj_01890000-0000-7000-8000-000000000001".parse()?,
            root: "aroot_01890000-0000-7000-8000-000000000002".parse()?,
            memory: None,
            worktree: None,
            epoch: None,
            generation: None,
            state: IndexState::Current,
            coverage: se_types::code::Coverage::default(),
        };
        let files = (0..=WALKS).map(|at| RelativePath::new(format!("src/{at}.rs")));
        let files = files.collect::<se_types::Result<Vec<_>>>()?;
        let calls = AtomicUsize::new(0);
        let mut answered = Vec::new();
        let (ans, paths, more) = collect_impact(
            files.iter().map(whole).collect(),
            false,
            index.clone(),
            // Long enough to begin a walk on a busy machine.
            Duration::from_millis(400),
            |target| {
                calls.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(800));
                Ok(target.clone())
            },
            |target, walked| {
                assert_eq!(*target, walked);
                answered.push(walked);
                let checked = "missing".into();
                Ok(answer(&index, Read::Absent { checked }))
            },
        )?;
        assert!((1..=WALKS).contains(&paths.len()) && files.starts_with(&paths));
        assert!((paths.len()..=WALKS).contains(&calls.into_inner()));
        assert!(paths.iter().cloned().map(AtlasTarget::File).eq(answered));
        assert!(more);
        assert!(
            ans.index
                .coverage
                .reasons
                .contains(&CoverageReason::TimeLimit)
        );
        let Read::Present { value } = ans.data else {
            return Err(se_types::SeError::invalid("test impact", "Present"));
        };
        assert!(!value.complete);
        Ok(())
    }

    #[test]
    fn combined_keeps_changed_files_inline_tests_and_exact_frontier_count() -> se_types::Result<()>
    {
        let a = RelativePath::new("src/socket.rs")?;
        let caller = RelativePath::new("src/server.rs")?;
        let ptr = |p: &RelativePath| CodePointer {
            file: FileId([1; 16]),
            path: p.clone(),
            span: None,
            content_hash: None,
            freshness: SnapshotFreshness::Current,
        };
        let mut combined = Combined::new(&[whole(&a)]);
        combined.add(Impact {
            dependents: vec![
                Dependent {
                    pointer: ptr(&a),
                    symbol: None,
                    hops: Vec::new(),
                    file_hops: Vec::new(),
                    definition: None,
                    relation: None,
                },
                Dependent {
                    pointer: ptr(&caller),
                    symbol: None,
                    hops: Vec::new(),
                    file_hops: Vec::new(),
                    definition: None,
                    relation: None,
                },
            ],
            tests: vec![Dependent {
                pointer: ptr(&a),
                symbol: None,
                hops: Vec::new(),
                file_hops: Vec::new(),
                definition: None,
                relation: None,
            }],
            records: Vec::new(),
            omitted_frontier: 0,
            frontier_count_complete: true,
            next: None,
            complete: true,
        });
        assert!(combined.impact.frontier_count_complete);
        assert!(combined.impact.complete);
        assert_eq!(combined.impact.dependents.len(), 1);
        assert_eq!(combined.impact.dependents[0].pointer.path, caller);
        assert_eq!(combined.impact.tests.len(), 1);
        assert_eq!(combined.impact.tests[0].pointer.path, a);
        Ok(())
    }

    #[test]
    fn multi_file_diff_with_omitted_callers_marks_frontier_count_incomplete() -> se_types::Result<()>
    {
        let a = RelativePath::new("src/a.rs")?;
        let b = RelativePath::new("src/b.rs")?;
        let make_dep = |idx: usize| -> se_types::Result<Dependent> {
            Ok(Dependent {
                pointer: CodePointer {
                    file: FileId([idx as u8; 16]),
                    path: RelativePath::new(format!("src/caller_{idx:02}.rs"))?,
                    span: None,
                    content_hash: None,
                    freshness: SnapshotFreshness::Current,
                },
                symbol: None,
                hops: Vec::new(),
                file_hops: Vec::new(),
                definition: None,
                relation: None,
            })
        };
        let shared: Vec<Dependent> = (0..30).map(make_dep).collect::<se_types::Result<_>>()?;
        let mut combined = Combined::new(&[whole(&a), whole(&b)]);
        for _ in 0..2 {
            combined.add(Impact {
                dependents: shared.clone(),
                tests: Vec::new(),
                records: Vec::new(),
                omitted_frontier: 5,
                frontier_count_complete: true,
                next: None,
                complete: false,
            });
        }
        assert_eq!(combined.impact.dependents.len(), 30);
        assert!(
            !combined.impact.frontier_count_complete,
            "overlapping omitted callers across multiple changed files cannot claim exact frontier count"
        );
        assert!(!combined.impact.complete);
        Ok(())
    }

    #[test]
    fn combined_replaces_entire_row_when_stronger_relation_wins() -> se_types::Result<()> {
        let a = RelativePath::new("src/alpha.ts")?;
        let z = RelativePath::new("src/zeta.ts")?;
        let mid = RelativePath::new("src/mid.ts")?;
        let both = RelativePath::new("src/both.ts")?;
        let ptr = |id: u8, p: &RelativePath| CodePointer {
            file: FileId([id; 16]),
            path: p.clone(),
            span: None,
            content_hash: None,
            freshness: SnapshotFreshness::Current,
        };
        let hop = |from: u8, to: u8, site: CodePointer, accuracy: Accuracy| FileImpactHop {
            from: FileId([from; 16]),
            to: FileId([to; 16]),
            site,
            start_byte: 0,
            end_byte: 0,
            accuracy,
        };
        let weak_two_hop = Dependent {
            pointer: ptr(4, &both),
            symbol: None,
            hops: Vec::new(),
            file_hops: vec![
                hop(1, 3, ptr(3, &mid), Accuracy::ImportedFile),
                hop(3, 4, ptr(4, &both), Accuracy::NameOnly),
            ],
            definition: Some(a.clone()),
            relation: Some(DependentRelation::PossibleCaller),
        };
        let strong_one_hop = Dependent {
            pointer: ptr(4, &both),
            symbol: None,
            hops: Vec::new(),
            file_hops: vec![hop(2, 4, ptr(4, &both), Accuracy::ImportedFile)],
            definition: Some(z.clone()),
            relation: Some(DependentRelation::Caller),
        };
        let one_impact = |dep: Dependent| Impact {
            dependents: vec![dep],
            tests: Vec::new(),
            records: Vec::new(),
            omitted_frontier: 0,
            frontier_count_complete: true,
            next: None,
            complete: true,
        };
        let mut combined = Combined::new(&[whole(&a), whole(&z)]);
        combined.add(one_impact(weak_two_hop.clone()));
        combined.add(one_impact(strong_one_hop.clone()));
        assert_eq!(combined.impact.dependents, vec![strong_one_hop.clone()]);

        // Reverse order keeps the stronger 1-hop Caller intact.
        let mut reverse = Combined::new(&[whole(&a), whole(&z)]);
        reverse.add(one_impact(strong_one_hop.clone()));
        reverse.add(one_impact(weak_two_hop));
        assert_eq!(reverse.impact.dependents, vec![strong_one_hop]);

        // Unchecked whole-file dependent (`None`) beats checked `Indirect` so a
        // merged diff never falsely claims indirect for a whole-file change.
        let indirect = Dependent {
            pointer: ptr(4, &both),
            symbol: None,
            hops: Vec::new(),
            file_hops: vec![hop(1, 4, ptr(4, &both), Accuracy::ImportedFile)],
            definition: Some(a.clone()),
            relation: Some(DependentRelation::Indirect),
        };
        let whole_dep = Dependent {
            pointer: ptr(4, &both),
            symbol: None,
            hops: Vec::new(),
            file_hops: vec![hop(2, 4, ptr(4, &both), Accuracy::ImportedFile)],
            definition: None,
            relation: None,
        };
        let mut mixed = Combined::new(&[whole(&a), whole(&z)]);
        mixed.add(one_impact(indirect));
        mixed.add(one_impact(whole_dep.clone()));
        assert_eq!(mixed.impact.dependents, vec![whole_dep]);
        Ok(())
    }
}
