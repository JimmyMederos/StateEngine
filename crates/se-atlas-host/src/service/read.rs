//! Queries against one root. Each answer carries the root's summary as it
//! stood when the query began, taken together with the dirty paths the
//! answer overlays; the host decides beforehand whether the root can answer.
use crate::service::{
    error::index_error,
    reconcile,
    root::Root,
    wire::{find, history, nav, outline},
};
use se_atlas::query::{Answer as Found, Resolved, Target, hooks::hooks, outline::OutlineRequest};
use se_types::{
    EventId, Page, Read, Result,
    code::{
        Answer, AtlasActor, AtlasPrincipal, AtlasTarget, ChangesQuery, CodeChange, FindQuery,
        Impact, ImpactQuery, IndexState, Outline, OutlineQuery, QueryText, RecordHit,
        RecordPointer, ReferenceHit, RefsQuery, RepoHub, RepoMap, ResumeCode, ResumeRequest,
        SearchResults,
    },
};
use std::time::Instant;

/// The refusal while a root has no store to read yet.
pub const STARTING: &str = "Atlas indexing is queued or starting; retry this query in 1 second, or use se status to watch progress";

/// Smallest file an edit hook outlines; smaller files are read whole anyway.
const HOOK_OUTLINE_BYTES: i64 = 32 * 1024;
/// Outline entries a hook lists.
const HOOK_OUTLINE_ENTRIES: usize = 40;

/// Core's check of one record for the admitted viewer. The store only holds
/// candidates; a record becomes a hit only through this check.
pub trait RecordCheck {
    fn hit(&self, pointer: &RecordPointer, query: Option<&QueryText>) -> Result<Read<RecordHit>>;
}

/// Index-only context for an edit hook naming a symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookSymbol {
    pub name: String,
    pub path: String,
    pub line: u32,
    /// Files importing the defining file and holding the name.
    pub callers: Vec<String>,
    /// Records the viewer may read that mention the symbol or its file.
    pub mentions: usize,
}

/// Who an edit hook reads for, and when its answer stops being useful.
pub struct HookRead {
    /// Restricted records count toward mentions only where it may read them.
    viewer: AtlasPrincipal,
    /// Store reads are interrupted, and lock waits cut short, here.
    deadline: Instant,
}

impl HookRead {
    pub fn new(viewer: AtlasPrincipal, deadline: Instant) -> Self {
        Self { viewer, deadline }
    }
}

/// Index-only outline of a large file for an edit hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookOutline {
    pub path: String,
    pub symbols: Vec<(String, u32)>,
    pub mentions: usize,
}

/// Index-only reach of one indexed file for a hook before it changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HookEdit {
    pub(crate) path: String,
    /// Files importing it as listed, then the total including unlisted ones.
    pub(crate) importers: Vec<String>,
    pub(crate) importer_total: usize,
    /// Test files covering it as listed, then the total.
    pub(crate) tests: Vec<String>,
    pub(crate) test_total: usize,
    /// Message records the viewer may read that mention it.
    pub(crate) message_mentions: usize,
    /// Authorized touches by anyone but the viewer, newest first: the
    /// actor's name and when, in Unix milliseconds.
    pub(crate) others: Vec<(String, i64)>,
}

impl Root {
    pub fn find(
        &self,
        query: &FindQuery,
        records: &dyn RecordCheck,
    ) -> Result<Answer<Read<SearchResults>>> {
        let (index, dirty) = self.shared.snapshot()?;
        find::find(&self.shared, &index, &dirty, query, records)
    }

    pub fn refs(&self, query: &RefsQuery) -> Result<Answer<Read<Page<ReferenceHit>>>> {
        let (index, dirty) = self.shared.snapshot()?;
        nav::refs(&self.shared, &index, &dirty, query)
    }

    pub fn impact(
        &self,
        query: &ImpactQuery,
        records: &dyn RecordCheck,
    ) -> Result<Answer<Read<Impact>>> {
        let (index, dirty) = self.shared.snapshot()?;
        nav::impact(&self.shared, &index, &dirty, query, records)
    }

    pub fn outline(
        &self,
        query: &OutlineQuery,
        records: &dyn RecordCheck,
    ) -> Result<Answer<Read<Outline>>> {
        let (index, dirty) = self.shared.snapshot()?;
        outline::outline(&self.shared, &index, &dirty, query, records)
    }

    /// Changes for `viewer`; a resume range cursor is bound to its viewer.
    pub fn changes(
        &self,
        query: &ChangesQuery,
        viewer: &AtlasPrincipal,
    ) -> Result<Answer<Read<Page<CodeChange>>>> {
        history::changes(&self.shared, &self.summary()?, query, viewer)
    }

    /// The resume digest; building it never moves the viewer's cursor.
    pub fn resume(&self, request: &ResumeRequest) -> Result<ResumeCode> {
        history::resume(&self.shared, &self.summary()?, request)
    }

    /// The last core event folded into the store's records.
    pub fn feed_cursor(&self) -> Result<Option<EventId>> {
        Ok(crate::service::engine::feed_state(&self.shared)?.0)
    }

    /// Whether any unreadable record event was skipped in this store.
    pub fn feed_degraded(&self) -> Result<bool> {
        Ok(crate::service::engine::feed_state(&self.shared)?.1)
    }

    /// Whether `path` names a regular file in this worktree now, checked
    /// through custody without reading it.
    pub fn has_file(&self, path: &str) -> Result<bool> {
        let Some(source) = self.shared.source() else {
            return Ok(false);
        };
        Ok(reconcile::stat(source, path)
            .map_err(|e| index_error(&e))?
            .is_some())
    }

    /// The files that define `target`, in index order: one for a file or a
    /// symbol declared once, several for a name declared in many places,
    /// none for a refused or unknown target. `true` when the name has more
    /// definitions than the index lists, so more files may define it.
    pub fn defining_files(&self, target: &AtlasTarget) -> Result<(Vec<String>, bool)> {
        let target = nav::target(target)?;
        self.shared.with_reader(|reader| {
            Ok(
                match se_atlas::query::resolve(reader, &target).map_err(|e| index_error(&e))? {
                    Resolved::File(file) => (vec![file.path], false),
                    Resolved::Symbols { symbols, capped } => {
                        let mut paths: Vec<String> = Vec::new();
                        for symbol in symbols {
                            if !paths.contains(&symbol.file.path) {
                                paths.push(symbol.file.path);
                            }
                        }
                        (paths, capped)
                    }
                    Resolved::Refused { .. } | Resolved::NotFound { .. } => (Vec::new(), false),
                },
            )
        })
    }

    /// The orientation map of this root, from SQL alone. `current` is false
    /// while the index builds, catches up or holds files changed since.
    /// `None` when the map could not be read before `deadline`.
    pub fn repo_map(&self, deadline: std::time::Instant) -> Result<Option<RepoMap>> {
        let (index, dirty) = self.shared.snapshot()?;
        let Some(map) = self.shared.with_reader(|reader| {
            se_atlas::query::map::map(reader, deadline).map_err(|e| index_error(&e))
        })?
        else {
            return Ok(None);
        };
        let coverage = &index.coverage;
        Ok(Some(RepoMap {
            files: map.files,
            current: index.state == IndexState::Current
                && dirty.paths.is_empty()
                && !dirty.overflowed
                && coverage.stale_files == 0,
            areas: map.areas,
            hubs: map
                .hubs
                .into_iter()
                .map(|hub| RepoHub {
                    path: hub.path,
                    importers: hub.importers,
                    declarations: hub.declarations,
                })
                .collect(),
            complete: map.more_areas == 0 && !map.more_hubs,
        }))
    }

    /// A unique definition of `name`, with its importers, from SQL alone.
    pub fn hook_symbol(&self, name: &str, hook: &HookRead) -> Result<Option<HookSymbol>> {
        let target = Target::Symbol(name.to_owned());
        self.shared.with_reader(|reader| {
            se_atlas::query::within(reader, hook.deadline, |reader| {
                let Found::Found(found) = hooks(reader, &target, Some(&hook.viewer))? else {
                    return Ok(None);
                };
                // One defining file; a type and its impl blocks are one target.
                let ([symbol, ..], [file]) = (&found.definitions[..], &found.files[..]) else {
                    return Ok(None);
                };
                Ok(Some(HookSymbol {
                    name: symbol.name.clone(),
                    path: file.path.clone(),
                    line: found.definitions.iter().map(|s| s.line).min().unwrap_or(1),
                    callers: found.importers.items.clone(),
                    mentions: found.mentions,
                }))
            })
            .map_err(|e| index_error(&e))
        })
    }

    /// What an edit to an indexed file reaches, or `None` for an unknown,
    /// replaced, or non-exact file.
    pub(crate) fn hook_edit(&self, path: &str, hook: &HookRead) -> Result<Option<HookEdit>> {
        let Some(source) = self.shared.source() else {
            return Ok(None);
        };
        if reconcile::stat(source, path)
            .map_err(|e| index_error(&e))?
            .is_none()
        {
            return Ok(None);
        }
        let target = Target::File(path.to_owned());
        self.shared.with_reader(|reader| {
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
                            (actor.principal != hook.viewer).then_some((actor.name, at))
                        })
                        .collect();
                others.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                Ok(Some(HookEdit {
                    path: file.path.clone(),
                    importer_total: found.importers.items.len() + found.importers.more,
                    importers: found.importers.items.clone(),
                    test_total: found.tests.items.len() + found.tests.more,
                    tests: found.tests.items.iter().map(|t| t.path.clone()).collect(),
                    message_mentions: found.message_mentions,
                    others,
                }))
            })
            .map_err(|e| index_error(&e))
        })
    }

    /// The outline of a large indexed file, or `None` for a small one.
    pub fn hook_outline(&self, path: &str, hook: &HookRead) -> Result<Option<HookOutline>> {
        let Some(source) = self.shared.source() else {
            return Ok(None);
        };
        match reconcile::stat(source, path).map_err(|e| index_error(&e))? {
            Some((size, _)) if size >= HOOK_OUTLINE_BYTES => {}
            _ => return Ok(None),
        }
        let target = Target::File(path.to_owned());
        let request = OutlineRequest {
            target: target.clone(),
            limit: HOOK_OUTLINE_ENTRIES,
        };
        self.shared.with_reader(|reader| {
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
            .map_err(|e| index_error(&e))
        })
    }
}
