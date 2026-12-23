//! From changed lines to what impact walks: the symbols they touch, when the
//! index describes the very text the diff read, or else the whole file.
use super::names;
use crate::service::Root;
use se_atlas::{
    errors::AtlasResult,
    index::policy::file_denied,
    query::{
        names::Texts,
        outlines::Outlines,
        touched::{Edit, TouchedSymbol, touched},
    },
};
use se_core::ops::IMPACT_DIFF_PATHS;
use se_repository::{ChangedPaths, FileHunks};
use se_types::code::*;
use std::{
    thread,
    time::{Duration, Instant},
};

/// How long an answer waits for the writer to index the edits it is about.
/// The writer holds a burst for at most half a second before it writes it.
const SETTLE: Duration = Duration::from_millis(900);

/// One changed path and the targets that stand for its change.
pub(super) struct ChangedFile {
    pub path: RelativePath,
    pub targets: Vec<AtlasTarget>,
}

/// The changed files in listed order, and what their lines touch.
#[derive(Default)]
pub(super) struct Scope {
    pub files: Vec<ChangedFile>,
    pub symbols: Vec<InspectCandidate>,
    pub names: names::Names,
    pub tests: Vec<RelativePath>,
}

/// Scope every listed path; those past the read cap stay unread. `ahead` is
/// given the targets as they become known: those the lines alone tell while
/// the names are looked for, then the rest.
pub(super) fn scope(
    engine: &Root,
    changed: &ChangedPaths,
    listed: Vec<RelativePath>,
    ahead: impl Fn(&[AtlasTarget]) + Sync,
) -> AtlasResult<Scope> {
    let mut scope = Scope::default();
    if listed.is_empty() {
        return Ok(scope);
    }
    let deadline = Instant::now() + SETTLE;
    engine.settle(deadline)?;
    let mut read = Vec::new();
    for path in listed.iter().take(IMPACT_DIFF_PATHS) {
        let deleted = changed.deleted.contains_key(path.as_str());
        let text = match deleted {
            true => None,
            false => engine.settled_text(path.as_str(), deadline)?,
        };
        read.push(text);
    }
    let texts: Vec<Texts<'_>> = listed
        .iter()
        .zip(&read)
        .filter(|(path, _)| !file_denied(path.as_str()))
        .filter_map(|(path, current)| {
            let path = path.as_str();
            let base = match (changed.hunks.get(path), changed.deleted.get(path)) {
                (Some(hunks), _) => Some(hunks.base.as_slice()),
                (None, Some(text)) => return Some(texts(path, Some(text), None)),
                (None, None) if changed.added.contains(path) => None,
                // Changed as a whole: what it declared before is not known.
                (None, None) => return None,
            };
            Some(texts(path, base, Some(current.as_deref()?)))
        })
        .collect();
    let outlines = Outlines::read(&texts);
    let mut narrowed: Vec<Option<Narrowed>> = Vec::with_capacity(listed.len());
    for (at, path) in listed.iter().enumerate() {
        let hunks = changed.hunks.get(path.as_str());
        let current = read.get(at).and_then(Option::as_deref);
        narrowed.push(match (hunks, current) {
            (Some(hunks), Some(current)) => narrow(path, hunks, current, &outlines),
            _ => None,
        });
    }
    let likely = narrowed.iter().flatten();
    let likely: Vec<AtlasTarget> = likely.flat_map(|one| one.targets.clone()).collect();
    thread::scope(|threads| {
        let walks = threads.spawn(|| ahead(&likely));
        let placed = scope.place(engine, (&listed, narrowed), &texts, &outlines);
        if placed.is_ok() {
            let read = scope.files.iter().take(IMPACT_DIFF_PATHS);
            let targets = read.flat_map(|file| &file.targets);
            let rest = targets.filter(|target| !likely.contains(target));
            ahead(&rest.cloned().collect::<Vec<_>>());
        }
        // What a walk that died leaves out is walked when it is asked for.
        drop(walks.join());
        placed
    })?;
    Ok(scope)
}

impl Scope {
    /// Look for what became of the names, and with that settle each file's
    /// targets.
    fn place(
        &mut self,
        engine: &Root,
        (listed, narrowed): (&[RelativePath], Vec<Option<Narrowed>>),
        texts: &[Texts<'_>],
        outlines: &Outlines<'_>,
    ) -> AtlasResult<()> {
        self.names = names::names(engine, texts, outlines)?;
        for (path, narrowed) in listed.iter().zip(narrowed) {
            let tested = narrowed.as_ref().is_some_and(|one| one.tested);
            let test = self.files.len() < IMPACT_DIFF_PATHS
                && se_atlas::index::extract::covers::is_test_path(path.as_str())
                && engine.has_file(path.as_str())?;
            if tested || test {
                self.tests.push(path.clone());
            }
            let targets = match narrowed {
                // A name that is gone here is no target any more. When not
                // every file that may still say it was read, only the whole
                // file reaches its users.
                Some(one) if !one.gone || self.names.checked(path.as_str()) => {
                    self.symbols.extend(one.symbols);
                    one.targets
                }
                // Nothing is left to walk from, and what named it is listed.
                None if self.names.settles(path.as_str()) => Vec::new(),
                _ => vec![AtlasTarget::File(path.clone())],
            };
            self.files.push(ChangedFile {
                path: path.clone(),
                targets,
            });
        }
        Ok(())
    }
}

fn texts<'a>(path: &'a str, base: Option<&'a [u8]>, current: Option<&'a [u8]>) -> Texts<'a> {
    Texts {
        path,
        base,
        current,
    }
}

/// What one file's changed lines touch.
struct Narrowed {
    targets: Vec<AtlasTarget>,
    symbols: Vec<InspectCandidate>,
    /// An inline test is among them.
    tested: bool,
    /// A name of the base is no longer declared here.
    gone: bool,
}

/// What one file's hunks touch, or `None` when that is the whole file.
fn narrow(
    path: &RelativePath,
    hunks: &FileHunks,
    current: &[u8],
    outlines: &Outlines<'_>,
) -> Option<Narrowed> {
    let edit = Edit {
        path: path.as_str(),
        base: &hunks.base,
        current,
        removed: &hunks.removed,
        added: &hunks.added,
    };
    let found = touched(&edit, outlines)?;
    // Nothing outside the file can depend on its inline tests.
    let walked = found.symbols.iter().filter(|symbol| !symbol.test);
    Some(Narrowed {
        targets: walked.map(|symbol| at(path, symbol)).collect(),
        tested: found.symbols.iter().any(|symbol| symbol.test),
        gone: !found.gone.is_empty(),
        symbols: found
            .symbols
            .into_iter()
            .map(|symbol| InspectCandidate {
                name: symbol.name,
                kind: Some(crate::service::wire::kind(symbol.kind)),
                path: path.clone(),
                lines: (symbol.line, symbol.end_line),
                sig: None,
                container: None,
                uses: None,
                blocks: Vec::new(),
                more_blocks: 0,
                apart: None,
            })
            .collect(),
    })
}

fn at(path: &RelativePath, symbol: &TouchedSymbol) -> AtlasTarget {
    AtlasTarget::Symbol(SymbolSelector::At {
        path: path.clone(),
        position: Position {
            line: symbol.line,
            byte_column: 0,
        },
    })
}
