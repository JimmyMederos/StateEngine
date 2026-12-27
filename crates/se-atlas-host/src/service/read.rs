//! Queries against one root. Each answer carries the root's summary as it
//! stood when the query began, taken together with the dirty paths the
//! answer overlays; the host decides beforehand whether the root can answer.
use crate::service::{
    RecentEdit, authorship,
    error::index_error,
    reconcile,
    root::Root,
    wire::{find, history, nav, outline, trace},
};
use se_atlas::query::{
    Answer as Found, Resolved, SymbolRef, Target,
    hooks::hooks,
    outline::OutlineRequest,
    target::{Namesakes, namesakes},
};
use se_types::code::AtlasText as _;
use se_types::{
    AgentId, EventId, Page, Read, Result,
    code::{
        Answer, AtlasActor, AtlasPrincipal, AtlasTarget, ChangesQuery, CodeChange, CoverageReason,
        FindQuery, Impact, ImpactQuery, IndexState, Outline, OutlineQuery, QueryText, RecordHit,
        RecordPointer, ReferenceHit, RefsQuery, RelativePath, RepoHub, RepoMap, ResumeCode,
        ResumeRequest, SearchResults, Trace, TraceQuery,
    },
};
use std::time::Instant;

/// The refusal while a root has no store to read yet.
pub const STARTING: &str = "Atlas indexing is queued or starting; retry this query in 1 second, or use se status to watch progress";

const HOOK_OUTLINE_BYTES: i64 = 4 * 1024;
const HOOK_OUTLINE_ENTRIES: usize = 40;

pub trait RecordCheck {
    fn hit(&self, pointer: &RecordPointer, query: Option<&QueryText>) -> Result<Read<RecordHit>>;
}

/// Index-backed context for a hook naming a symbol (plus guarded same-file callers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookSymbol {
    pub name: String,
    pub path: String,
    pub line: u32,
    pub callers: Vec<String>,
    pub local_callers: Vec<String>,
    pub local_complete: bool,
    pub mentions: usize,
}

pub struct HookRead {
    viewer: AtlasPrincipal,
    editor: Option<AgentId>,
    deadline: Instant,
}

impl HookRead {
    pub fn new(viewer: AtlasPrincipal, deadline: Instant) -> Self {
        Self {
            viewer,
            editor: None,
            deadline,
        }
    }

    pub(crate) fn for_editor(self, editor: Option<AgentId>) -> Self {
        Self { editor, ..self }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookOutline {
    pub path: String,
    pub symbols: Vec<(String, u32)>,
    pub mentions: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HookEdit {
    pub(crate) path: String,
    pub(crate) importers: Vec<String>,
    pub(crate) importer_total: usize,
    pub(crate) importer_total_is_floor: bool,
    pub(crate) tests: Vec<String>,
    pub(crate) test_total: usize,
    pub(crate) message_mentions: usize,
    pub(crate) edits: Vec<RecentEdit>,
    pub(crate) others: Vec<(String, i64)>,
}

impl Root {
    fn begin_read(&self) -> Result<(se_types::code::IndexSummary, crate::service::root::Dirty)> {
        self.shared.maybe_refresh_tracked();
        self.shared.snapshot()
    }

    pub fn find(
        &self,
        query: &FindQuery,
        records: &dyn RecordCheck,
    ) -> Result<Answer<Read<SearchResults>>> {
        let (index, dirty) = self.begin_read()?;
        find::find(&self.shared, &index, &dirty, query, records)
    }

    pub fn refs(&self, query: &RefsQuery) -> Result<Answer<Read<Page<ReferenceHit>>>> {
        let (index, dirty) = self.begin_read()?;
        nav::refs(&self.shared, &index, &dirty, query)
    }

    pub fn impact(
        &self,
        query: &ImpactQuery,
        records: &dyn RecordCheck,
    ) -> Result<Answer<Read<Impact>>> {
        self.impact_of(self.walk_impact(query)?, query, records)
    }

    pub(crate) fn walk_impact(&self, query: &ImpactQuery) -> Result<nav::ImpactWalk> {
        self.shared.maybe_refresh_tracked();
        nav::walk_impact(&self.shared, query)
    }

    pub(crate) fn impact_of(
        &self,
        walk: nav::ImpactWalk,
        query: &ImpactQuery,
        records: &dyn RecordCheck,
    ) -> Result<Answer<Read<Impact>>> {
        nav::impact(&self.shared, walk, query, records)
    }

    pub fn trace(&self, query: &TraceQuery) -> Result<Answer<Read<Trace>>> {
        let (index, dirty) = self.begin_read()?;
        trace::trace(&self.shared, &index, &dirty, query)
    }

    pub fn outline(
        &self,
        query: &OutlineQuery,
        records: &dyn RecordCheck,
    ) -> Result<Answer<Read<Outline>>> {
        let (index, dirty) = self.begin_read()?;
        outline::outline(&self.shared, &index, &dirty, query, records)
    }

    pub fn changes(
        &self,
        query: &ChangesQuery,
        viewer: &AtlasPrincipal,
    ) -> Result<Answer<Read<Page<CodeChange>>>> {
        history::changes(&self.shared, &self.summary()?, query, viewer)
    }

    pub fn resume(&self, request: &ResumeRequest) -> Result<ResumeCode> {
        history::resume(&self.shared, &self.summary()?, request)
    }

    pub fn feed_cursor(&self) -> Result<Option<EventId>> {
        Ok(crate::service::engine::feed_state(&self.shared)?.0)
    }

    pub fn feed_degraded(&self) -> Result<bool> {
        Ok(crate::service::engine::feed_state(&self.shared)?.1)
    }

    pub fn has_file(&self, path: &str) -> Result<bool> {
        let Some(source) = self.shared.source() else {
            return Ok(false);
        };
        Ok(reconcile::stat(&source, path)
            .map_err(|e| index_error(&e))?
            .is_some())
    }

    pub(crate) fn read_index<T>(
        &self,
        f: impl FnOnce(&mut se_atlas::index::store::Reader) -> se_atlas::index::Result<T>,
    ) -> Result<T> {
        self.shared
            .with_reader(|r| f(r).map_err(|e| index_error(&e)))
    }

    pub fn resolve(&self, target: &AtlasTarget) -> Result<Resolved> {
        let target = nav::target(target)?;
        self.read_index(|r| se_atlas::query::resolve(r, &target))
    }

    pub fn namesakes(&self, symbols: &[SymbolRef]) -> Result<Namesakes> {
        self.read_index(|r| namesakes(r, symbols))
    }

    #[cfg(feature = "listener")]
    pub fn paths_ending(&self, ending: &str, limit: usize) -> Result<(Vec<String>, bool)> {
        self.read_index(|r| se_atlas::query::paths_ending(r, ending, limit))
    }

    #[cfg(feature = "listener")]
    pub fn paths_inside(&self, folder: &str, limit: usize) -> Result<(Vec<String>, bool)> {
        self.read_index(|r| se_atlas::query::paths_inside(r, folder, limit))
    }

    pub fn repo_map(&self, deadline: std::time::Instant) -> Result<Option<RepoMap>> {
        let (index, dirty) = self.shared.snapshot()?;
        let Some(map) = self.read_index(|r| se_atlas::query::map::map(r, deadline))? else {
            return Ok(None);
        };
        let hubs = map
            .hubs
            .into_iter()
            .map(|h| RepoHub {
                path: h.path,
                importers: h.importers,
                declarations: h.declarations,
            })
            .collect();
        Ok(Some(RepoMap {
            files: map.files,
            current: map_is_current(&index, &dirty),
            areas: map.areas,
            hubs,
            complete: map.more_areas == 0 && !map.more_hubs,
        }))
    }

    pub fn repo_coverage(
        &self,
        deadline: std::time::Instant,
    ) -> Result<Option<se_types::code::RepoCoverage>> {
        let Some(source) = self.shared.source() else {
            return Ok(None);
        };
        let (index, dirty) = self.begin_read()?;
        let current = map_is_current(&index, &dirty);
        self.read_index(|r| {
            se_atlas::query::coverage::coverage(r, &source, current, deadline).map(Some)
        })
    }

    pub fn hook_symbol(&self, name: &str, hook: &HookRead) -> Result<Option<HookSymbol>> {
        let target = Target::Symbol(name.to_owned());
        let source = self.shared.source();
        self.read_index(|reader| {
            se_atlas::query::within(reader, hook.deadline, |reader| {
                let Found::Found(found) = hooks(reader, &target, Some(&hook.viewer))? else {
                    return Ok(None);
                };
                // One defining file; a type and its impl blocks are one target.
                let ([symbol, ..], [file]) = (&found.definitions[..], &found.files[..]) else {
                    return Ok(None);
                };
                let local = match &source {
                    Some(src) if !found.definitions_capped => se_atlas::query::same_file_callers(
                        reader,
                        src,
                        &found.definitions,
                        hook.deadline,
                    )?,
                    _ => se_atlas::query::SameFileCallers::default(),
                };
                Ok(Some(HookSymbol {
                    name: symbol.name.clone(),
                    path: file.path.clone(),
                    line: found.definitions.iter().map(|s| s.line).min().unwrap_or(1),
                    callers: found.importers.items.clone(),
                    local_callers: local.names,
                    local_complete: local.complete,
                    mentions: found.mentions,
                }))
            })
        })
    }

    /// Note that `agent` is about to edit `path`. It names an author only if
    /// the file then really changes; a private or excluded path is not noted.
    pub(crate) fn expect_edit(
        &self,
        path: &str,
        agent: &AgentId,
        name: Option<String>,
    ) -> Result<()> {
        let Ok(path) = RelativePath::new(path) else {
            return Ok(());
        };
        if crate::service::classify(path.as_str()) != crate::service::Reported::Source {
            return Ok(());
        }
        authorship::expect(&self.shared, path.as_str(), agent, name)
    }

    /// What an edit to an indexed file reaches and who else edited it since
    /// `recent` (Unix milliseconds; `None` leaves edits out), or `None` for an
    /// unknown, replaced, or non-exact file.
    pub(crate) fn hook_edit(
        &self,
        path: &str,
        recent: Option<i64>,
        hook: &HookRead,
    ) -> Result<Option<HookEdit>> {
        let Some(source) = self.shared.source() else {
            return Ok(None);
        };
        let facts = reconcile::stat(&source, path).map_err(|e| index_error(&e))?;
        // Until the index catches up, a link here still has the rows of the
        // file it replaced.
        if facts.is_none_or(|facts| facts == reconcile::LINK_FACTS) {
            return Ok(None);
        }
        let target = Target::File(path.to_owned());
        self.read_index(|reader| {
            se_atlas::query::within(reader, hook.deadline, |reader| {
                let Found::Found(found) = hooks(reader, &target, Some(&hook.viewer))? else {
                    return Ok(None);
                };
                let [file] = &found.files[..] else {
                    return Ok(None);
                };
                if file.path != path {
                    return Ok(None);
                }
                let editor = hook.editor.as_ref();
                let edits = match recent {
                    Some(since) => {
                        authorship::recent(reader.connection(), &file.path, since, editor)?
                    }
                    None => Vec::new(),
                };
                let named = |principal: &AtlasPrincipal| match principal {
                    AtlasPrincipal::Agent(agent) => {
                        editor == Some(agent) || edits.iter().any(|edit| edit.agent == *agent)
                    }
                    AtlasPrincipal::Human(_)
                    | AtlasPrincipal::Guest
                    | AtlasPrincipal::Remote(_) => false,
                };
                let mut others: Vec<(String, i64)> =
                    found
                        .activity
                        .iter()
                        .map(|item| (item.actor.as_str(), item.at_unix_ms))
                        .chain(found.changes.items.iter().filter_map(|change| {
                            Some((change.actor.as_deref()?, change.at_unix_ms))
                        }))
                        .filter_map(|(raw, at)| {
                            let actor: AtlasActor = serde_json::from_str(raw).ok()?;
                            (actor.principal != hook.viewer && !named(&actor.principal))
                                .then_some((actor.name, at))
                        })
                        .collect();
                others.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                Ok(Some(HookEdit {
                    path: file.path.clone(),
                    importer_total: found.importers.items.len() + found.importers.more,
                    importer_total_is_floor: found.importers.more_is_floor,
                    importers: found.importers.items.clone(),
                    test_total: found.tests.items.len() + found.tests.more,
                    tests: found.tests.items.iter().map(|t| t.path.clone()).collect(),
                    message_mentions: found.message_mentions,
                    edits,
                    others,
                }))
            })
        })
    }

    pub fn hook_outline(&self, path: &str, hook: &HookRead) -> Result<Option<HookOutline>> {
        let Some(source) = self.shared.source() else {
            return Ok(None);
        };
        match reconcile::stat(&source, path).map_err(|e| index_error(&e))? {
            Some((size, _)) if size >= HOOK_OUTLINE_BYTES => {}
            _ => return Ok(None),
        }
        let target = Target::File(path.to_owned());
        let request = OutlineRequest {
            target: target.clone(),
            limit: HOOK_OUTLINE_ENTRIES,
        };
        self.read_index(|reader| {
            se_atlas::query::within(reader, hook.deadline, |reader| {
                let Found::Found(outline) = se_atlas::query::outline::outline(reader, &request)?
                else {
                    return Ok(None);
                };
                let mentions = match hooks(reader, &target, Some(&hook.viewer))? {
                    Found::Found(found) => found.mentions,
                    _ => 0,
                };
                let symbols = outline.entries.iter().map(|e| (e.name.clone(), e.line));
                Ok(Some(HookOutline {
                    path: outline.file.path.clone(),
                    symbols: symbols.collect(),
                    mentions,
                }))
            })
        })
    }
}

fn map_is_current(
    index: &se_types::code::IndexSummary,
    dirty: &crate::service::root::Dirty,
) -> bool {
    let coverage = &index.coverage;
    let settled = matches!(
        index.state,
        IndexState::Current | IndexState::Partial { .. }
    ) && coverage.discovery_complete
        && coverage.watch_discovery_complete
        && coverage.failed_files == 0
        && !coverage.reasons.contains(&CoverageReason::StaleSnapshot)
        && !coverage.reasons.contains(&CoverageReason::ReadFailure);
    settled && dirty.paths.is_empty() && !dirty.overflowed && coverage.stale_files == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::root::Dirty;
    use se_types::code::{Coverage, IndexSummary};

    fn summary(state: IndexState, coverage: Coverage) -> Result<IndexSummary> {
        Ok(IndexSummary {
            project: "prj_01890000-0000-7000-8000-000000000001".parse()?,
            root: "aroot_01890000-0000-7000-8000-000000000002".parse()?,
            memory: None,
            worktree: None,
            epoch: None,
            generation: None,
            state,
            coverage,
        })
    }

    #[test]
    fn repo_map_is_never_current_when_files_failed_to_read() -> Result<()> {
        let clean = Dirty {
            paths: Vec::new(),
            overflowed: false,
        };
        let base = Coverage {
            discovery_complete: true,
            watch_discovery_complete: true,
            ..Coverage::default()
        };
        assert!(map_is_current(
            &summary(IndexState::Current, base.clone())?,
            &clean
        ));

        let mut capped = base.clone();
        capped.partial_files = 1;
        capped.reasons.push(CoverageReason::SourceBytesLimit);
        let partial_cap = IndexState::Partial {
            error: se_types::SeError::new(se_types::Detail::AtlasPartialCoverage(
                se_types::details::AtlasPartialCoverage {
                    reason: "cap".into(),
                    next_step: "split".into(),
                },
            ))
            .body,
        };
        assert!(map_is_current(&summary(partial_cap, capped)?, &clean));

        let mut unreadable = base;
        unreadable.failed_files = 1;
        unreadable.reasons.push(CoverageReason::ReadFailure);
        let partial_unreadable = IndexState::Partial {
            error: se_types::SeError::new(se_types::Detail::SourceUnreadable(
                se_types::details::SourceUnreadable {
                    subject: "part".into(),
                    reason: "1 file unreadable".into(),
                    next_step: "restore".into(),
                },
            ))
            .body,
        };
        assert!(!map_is_current(
            &summary(partial_unreadable, unreadable)?,
            &clean
        ));
        Ok(())
    }
}
