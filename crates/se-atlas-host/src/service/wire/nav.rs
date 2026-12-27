//! `refs` and `impact` on the wire with dirty-file freshness overlay.
use super::{
    Examined, PageBuilder, PageFacts, answer, building, cursor, file_id, note_reasons, pointer,
    present, records, size, unknown,
};
use crate::service::{
    dirty::Change,
    error::index_error,
    read::{RecordCheck, STARTING},
    root::{Dirty, Shared},
};
use se_atlas::index::extract::covers::CoverHow;
use se_atlas::query::{
    Answer as Found, Target,
    impact::{CallerVia, ImpactRequest},
    refs::{RefAccuracy, RefGroup, RefsRequest},
};
use se_types::code::AtlasText as _;
use se_types::{
    Page, Read, Result, SeError,
    code::{
        Accuracy, Answer, AtlasCursor, AtlasTarget, CoverageReason, Dependent, FileImpactHop,
        Impact, ImpactQuery, IndexSummary, Reference, ReferenceHit, RefsQuery, RelativePath,
        SnapshotFreshness, SymbolId, SymbolSelector,
    },
};

pub(crate) fn target(target: &AtlasTarget) -> Result<Target> {
    Ok(match target {
        AtlasTarget::Symbol(SymbolSelector::Name {
            name,
            path,
            container,
            line,
            ..
        }) => {
            if let (Some(p), Some(l)) = (path, line) {
                Target::Auto(format!("{}:{l}", p.as_str()))
            } else if let Some(c) = container {
                in_file(path.as_ref(), format!("{}::{}", c.as_str(), name.as_str()))
            } else {
                in_file(path.as_ref(), name.as_str().to_owned())
            }
        }
        AtlasTarget::Symbol(SymbolSelector::At { path, position }) => Target::At {
            path: path.as_str().to_owned(),
            line: position.line,
        },
        AtlasTarget::File(path) => Target::File(path.as_str().to_owned()),
        AtlasTarget::Auto(text) => Target::Auto(text.as_str().to_owned()),
        AtlasTarget::Symbol(SymbolSelector::Id(_)) => {
            return Err(SeError::invalid(
                "Atlas target",
                "a path, path:line, path::name or symbol name",
            ));
        }
    })
}

fn in_file(path: Option<&RelativePath>, name: String) -> Target {
    match path {
        Some(path) => Target::InFile {
            path: path.as_str().to_owned(),
            name,
        },
        None => Target::Symbol(name),
    }
}

pub(crate) fn unresolved<T, U>(
    index: &IndexSummary,
    found: Found<U>,
    asked: &AtlasTarget,
) -> Result<std::result::Result<U, Answer<Read<T>>>> {
    match found {
        Found::Found(value) => Ok(Ok(value)),
        Found::Refused { path } => Ok(Err(unknown(index, &refused(&path)))),
        Found::NotFound { suggestions } => {
            let hint = if suggestions.is_empty() {
                String::new()
            } else {
                format!("; did you mean: {}", suggestions.join(", "))
            };
            if matches!(asked, AtlasTarget::Auto(_)) && index.negative_complete() {
                let hint = se_types::terminal::line(&hint);
                return Err(SeError::invalid(
                    "Atlas target",
                    &format!("an indexed path, path:line, path::name or exact symbol name{hint}"),
                ));
            }
            Ok(Err(unknown(
                index,
                &format!(
                    "not in the index, which may still be missing files; `se atlas NAME` searches them as well{hint}"
                ),
            )))
        }
    }
}

pub(crate) fn refused(path: &str) -> String {
    format!("{path} is private; Atlas never opens it")
}

fn freshness(dirty: &Dirty, path: &str) -> Option<SnapshotFreshness> {
    match dirty.change(path) {
        None => Some(SnapshotFreshness::Current),
        Some(Change::Modified) => Some(SnapshotFreshness::Stale),
        Some(Change::Removed) => None,
    }
}

pub(crate) fn refs(
    shared: &Shared,
    index: &IndexSummary,
    dirty: &Dirty,
    query: &RefsQuery,
) -> Result<Answer<Read<Page<ReferenceHit>>>> {
    let Some(source) = shared.source() else {
        return Ok(unknown(index, STARTING));
    };
    let (start, start_lines) = match &query.next {
        Some(next) => {
            let (f, l) = position(next)?;
            (Some(f), l)
        }
        None => (None, 0),
    };
    let request = RefsRequest {
        target: target(&query.target)?,
        limit: usize::from(query.budget.max_results),
        cursor: start,
        cursor_lines: start_lines,
        kinds: query.kinds.clone(),
        proven_only: !query.include_name_only,
        deadline: query.budget.work,
    };
    let found = shared.with_reader(|reader| {
        se_atlas::query::refs::refs(reader, &source, &request).map_err(|e| index_error(&e))
    })?;
    let refs = match unresolved(index, found, &query.target)? {
        Ok(refs) => refs,
        Err(answer) => return Ok(answer),
    };
    let resolved = match refs.definitions.as_slice() {
        [only] => super::hash(Some(only.key.clone())).map(SymbolId),
        _ => None,
    };
    let pending = dirty.is_pending();
    let partial = refs.deadline_reached
        || refs.traversal_truncated
        || refs.files_read_failed > 0
        || refs.files_partly_read > 0
        || refs.unfollowed.is_some()
        || refs.open > 0
        || pending;
    let mut index = index.clone();
    note_refs_coverage(&mut index, &refs, pending);
    let facts = |next, deadline, bytes| PageFacts {
        index: &index,
        budget: query.budget,
        after: query.next.as_ref(),
        next,
        examined: Examined::of(partial, deadline),
        bytes,
    };
    let widest = wrap_position(usize::MAX, usize::MAX)?;
    let mut builder =
        PageBuilder::<ReferenceHit, _>::start(facts(Some(widest), refs.deadline_reached, 0))?;
    'groups: for (group_at, group) in refs.groups.iter().enumerate() {
        let Some((accuracy, fresh)) = listed(group, dirty, query.include_name_only) else {
            continue;
        };
        for (line_at, line) in group.lines.iter().enumerate() {
            let hit = ReferenceHit::Code(Reference {
                site: pointer(&group.path, Some((line.line, line.line)), None, fresh)?,
                kind: line.kind,
                spelling: line.text.clone(),
                enclosing: line
                    .enclosing
                    .as_ref()
                    .and_then(|e| super::hash(Some(e.key.clone())))
                    .map(SymbolId),
                enclosing_name: line.enclosing.as_ref().map(|e| e.name.clone()),
                resolved_target: resolved,
                accuracy,
                in_test: line.in_test,
                definition: definition(group.definition.as_deref())?,
            });
            if !builder.try_push(hit, (group_at, line_at))? {
                break 'groups;
            }
        }
    }
    let cut = builder.last.filter(|_| builder.truncated);
    let next = match cut {
        Some((group, line)) => refs.resume_after(group, line),
        None => refs
            .next_cursor
            .map(|file| (file, refs.next_lines))
            .filter(|&(file, lines)| start != Some(file) || start_lines != lines),
    };
    let next = next
        .map(|(file, lines)| wrap_position(file, lines))
        .transpose()?;
    let deadline = refs.deadline_reached && cut.is_none();
    let bytes = builder.bytes;
    builder.finish(&index, facts(next, deadline, bytes))
}

fn listed(
    group: &RefGroup,
    dirty: &Dirty,
    include_name_only: bool,
) -> Option<(Accuracy, SnapshotFreshness)> {
    let accuracy = match group.accuracy {
        RefAccuracy::ImportedFile => Accuracy::ImportedFile,
        RefAccuracy::NameOnly if include_name_only => Accuracy::NameOnly,
        RefAccuracy::NameOnly => return None,
    };
    Some((accuracy, freshness(dirty, &group.path)?))
}

fn wrap_position(file: usize, lines: usize) -> Result<AtlasCursor> {
    cursor::wrap('r', &format!("{file}.{lines}"))
}

fn position(next: &AtlasCursor) -> Result<(usize, usize)> {
    let text = cursor::unwrap('r', next)?;
    let (file, lines) = text.split_once('.').unwrap_or((text.as_str(), "0"));
    match (file.parse(), lines.parse()) {
        (Ok(file), Ok(lines)) => Ok((file, lines)),
        _ => Err(cursor::bad()),
    }
}

pub(crate) struct ImpactWalk {
    index: IndexSummary,
    dirty: Dirty,
    found: Found<se_atlas::query::impact::Impact>,
}

pub(crate) fn walk_impact(shared: &Shared, query: &ImpactQuery) -> Result<ImpactWalk> {
    let (index, dirty) = shared.snapshot()?;
    let request = ImpactRequest {
        target: target(&query.target)?,
        depth: u32::from(query.depth),
        deadline: query.budget.work,
        include_name_only: query.include_name_only,
    };
    let source = shared.source();
    let found = shared.with_reader(|reader| {
        se_atlas::query::impact::impact_with_source(reader, source.as_deref(), &request)
            .map_err(|e| index_error(&e))
    })?;
    Ok(ImpactWalk {
        index,
        dirty,
        found,
    })
}

pub(crate) fn impact(
    shared: &Shared,
    walk: ImpactWalk,
    query: &ImpactQuery,
    checker: &dyn RecordCheck,
) -> Result<Answer<Read<Impact>>> {
    let ImpactWalk {
        mut index,
        dirty,
        found,
    } = walk;
    let found = match unresolved(&index, found, &query.target)? {
        Ok(found) => found,
        Err(answer) => return Ok(answer),
    };
    let (dependents, tests, dropped) =
        collect_impact_nodes(&found, &dirty, query.include_name_only)?;
    // Every visibility is a candidate; only core's check makes a hit.
    let mut targets: Vec<(&str, Vec<u8>)> = found
        .files
        .iter()
        .map(|file| ("file", file.key.clone()))
        .collect();
    targets.extend(found.symbols.iter().map(|s| ("symbol", s.key.clone())));
    let linked = records::linked(shared, checker, &targets)?;
    let pending = dirty.is_pending();
    let floor = found.callers.more_is_floor
        || found.tests.more_is_floor
        || found.deadline_reached
        || found.incomplete.any()
        || found.unfollowed.is_some()
        || linked.limited
        || building(&index)
        || pending;
    let mut value = Impact {
        dependents,
        tests,
        records: linked.hits,
        omitted_frontier: (found.callers.more + found.tests.more) as u64,
        frontier_count_complete: !floor,
        next: None,
        complete: false,
    };
    note_impact_coverage(&mut index, &found, pending, dropped);
    fit_impact(&index, &mut value, query.budget.max_bytes as usize);
    value.complete = value.omitted_frontier == 0
        && value.frontier_count_complete
        && !found.definitions_capped
        && index.negative_complete();
    present(&index, value, query.budget)
}

fn collect_impact_nodes(
    found: &se_atlas::query::impact::Impact,
    dirty: &Dirty,
    include_name_only: bool,
) -> Result<(Vec<Dependent>, Vec<Dependent>, u64)> {
    let defining = found.files.first().map(|file| file.path.as_str());
    let mut dropped = 0u64;
    let mut build = |path: &str,
                     chain: &[String],
                     def: Option<&str>,
                     accuracy: Option<Accuracy>,
                     relation|
     -> Result<Option<Dependent>> {
        let Some(fresh) = freshness(dirty, path) else {
            dropped += 1;
            return Ok(None);
        };
        let file_hops = match accuracy {
            Some(acc) => hops_for(defining, dirty, path, chain, fresh, acc)?,
            None => Vec::new(),
        };
        Ok(Some(Dependent {
            pointer: pointer(path, None, None, fresh)?,
            symbol: None,
            hops: Vec::new(),
            file_hops,
            definition: definition(def)?,
            relation,
        }))
    };
    let mut dependents = Vec::new();
    for caller in &found.callers.items {
        let acc = match caller.via {
            CallerVia::NameOnly if !include_name_only => continue,
            CallerVia::Possible | CallerVia::NameOnly => Accuracy::NameOnly,
            CallerVia::Imports | CallerVia::Dependent => Accuracy::ImportedFile,
        };
        dependents.extend(build(
            &caller.path,
            &caller.chain,
            caller.definition.as_deref(),
            Some(acc),
            caller.relation,
        )?);
    }
    let mut tests = Vec::new();
    for test in &found.tests.items {
        if !test.reaches() && !include_name_only {
            continue;
        }
        let acc = match test.how {
            Some(CoverHow::Inline) => None,
            None | Some(CoverHow::Name) => Some(Accuracy::NameOnly),
            Some(CoverHow::Import | CoverHow::SamePackage) => Some(Accuracy::ImportedFile),
        };
        tests.extend(build(
            &test.path,
            &test.chain,
            test.definition.as_deref(),
            acc,
            None,
        )?);
    }
    Ok((dependents, tests, dropped))
}

fn hops_for(
    defining: Option<&str>,
    dirty: &Dirty,
    path: &str,
    chain: &[String],
    fresh: SnapshotFreshness,
    accuracy: Accuracy,
) -> Result<Vec<FileImpactHop>> {
    if chain.len() >= 2 {
        let mut out = Vec::with_capacity(chain.len() - 1);
        for pair in chain.windows(2) {
            let to_fresh = freshness(dirty, &pair[1]).unwrap_or(SnapshotFreshness::Stale);
            out.push(FileImpactHop {
                from: file_id(&pair[0]),
                to: file_id(&pair[1]),
                site: pointer(&pair[1], None, None, to_fresh)?,
                start_byte: 0,
                end_byte: 0,
                accuracy,
            });
        }
        return Ok(out);
    }
    let Some(defining) = defining else {
        return Ok(Vec::new());
    };
    Ok(vec![FileImpactHop {
        from: file_id(defining),
        to: file_id(path),
        site: pointer(path, None, None, fresh)?,
        start_byte: 0,
        end_byte: 0,
        accuracy,
    }])
}

fn definition(path: Option<&str>) -> Result<Option<RelativePath>> {
    path.map(RelativePath::new).transpose()
}

fn fit_impact(index: &IndexSummary, value: &mut Impact, max_bytes: usize) {
    use se_atlas::render::{drop_impact_rows, fewest_dropped, impact_rows};
    let fits = |value: &Impact| size(&answer(index, Read::Present { value })) <= max_bytes;
    if fits(value) {
        return;
    }
    let count = fewest_dropped(impact_rows(value), |count| {
        let mut trimmed = value.clone();
        drop_impact_rows(&mut trimmed, count);
        fits(&trimmed)
    });
    drop_impact_rows(value, count);
}

fn note_impact_coverage(
    index: &mut IndexSummary,
    found: &se_atlas::query::impact::Impact,
    pending: bool,
    dropped: u64,
) {
    note_reasons(
        index,
        &[
            (found.deadline_reached, CoverageReason::TimeLimit),
            (
                found.incomplete.unreadable_source,
                CoverageReason::ReadFailure,
            ),
            (
                found.incomplete.partial_source,
                CoverageReason::SourceBytesLimit,
            ),
            (found.incomplete.limit_reached, CoverageReason::ResultLimit),
            (found.unfollowed.is_some(), CoverageReason::UnresolvedImport),
            (pending || dropped > 0, CoverageReason::StaleSnapshot),
        ],
    );
}

fn note_refs_coverage(index: &mut IndexSummary, refs: &se_atlas::query::refs::Refs, pending: bool) {
    index.coverage.type_read.clone_from(&refs.type_read);
    index.coverage.untied_lines = Some(refs.loose as u64).filter(|lines| *lines > 0);
    index.coverage.said_lines = refs.said;
    note_reasons(
        index,
        &[
            (refs.deadline_reached, CoverageReason::TimeLimit),
            (refs.traversal_truncated, CoverageReason::ResultLimit),
            (refs.files_read_failed > 0, CoverageReason::ReadFailure),
            (refs.files_partly_read > 0, CoverageReason::SourceBytesLimit),
            (refs.unfollowed.is_some(), CoverageReason::UnresolvedImport),
            (pending, CoverageReason::StaleSnapshot),
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::dirty::DirtyPath;

    #[test]
    fn removed_intermediate_hop_does_not_inherit_final_caller_freshness() -> Result<()> {
        let dirty = Dirty {
            paths: vec![DirtyPath {
                path: "src/barrel.ts".to_owned(),
                change: Change::Removed,
                serial: 1,
                since: std::time::Instant::now(),
            }],
            overflowed: false,
        };
        let chain = vec![
            "src/greet.ts".to_owned(),
            "src/barrel.ts".to_owned(),
            "src/consumer.ts".to_owned(),
        ];
        let hops = hops_for(
            Some("src/greet.ts"),
            &dirty,
            "src/consumer.ts",
            &chain,
            SnapshotFreshness::Current,
            Accuracy::ImportedFile,
        )?;
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].site.path.as_str(), "src/barrel.ts");
        assert_eq!(hops[0].site.freshness, SnapshotFreshness::Stale);
        assert_eq!(hops[1].site.path.as_str(), "src/consumer.ts");
        assert_eq!(hops[1].site.freshness, SnapshotFreshness::Current);
        Ok(())
    }
}
