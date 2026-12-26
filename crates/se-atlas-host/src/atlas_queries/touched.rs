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
use std::time::{Duration, Instant};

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
    pub incomplete: bool,
}

/// Live texts read for diff settlement, plus whether any file was skipped.
pub(super) struct LiveTexts {
    pub texts: Vec<Option<Vec<u8>>>,
    pub incomplete: bool,
}

/// Scope every listed path; those past the read cap stay unread.
pub(super) fn scope(
    engine: &Root,
    changed: &ChangedPaths,
    listed: Vec<RelativePath>,
) -> AtlasResult<Scope> {
    let mut scope = Scope::default();
    if listed.is_empty() {
        return Ok(scope);
    }
    let read = live(engine, changed, &listed, Instant::now() + SETTLE)?;
    scope.incomplete = read.incomplete;
    let texts = compared(changed, &listed, &read.texts);
    let outlines = Outlines::read(&texts);
    let deadline = Instant::now() + names::NAME_WORK;
    scope.names = names::names(engine, &texts, &outlines, deadline)?;
    for (at, path) in listed.iter().enumerate() {
        let hunks = changed.hunks.get(path.as_str());
        let current = read.texts.get(at).and_then(Option::as_deref);
        let targets = match (hunks, current) {
            (Some(hunks), Some(current)) => narrowed(path, hunks, current, &outlines, &mut scope)?,
            _ => None,
        };
        if at < IMPACT_DIFF_PATHS
            && se_atlas::index::extract::covers::is_test_path(path.as_str())
            && !scope.tests.contains(path)
            && engine.has_file(path.as_str())?
        {
            scope.tests.push(path.clone());
        }
        scope.files.push(ChangedFile {
            targets: targets.unwrap_or_else(|| vec![AtlasTarget::File(path.clone())]),
            path: path.clone(),
        });
    }
    Ok(scope)
}

/// The text each of the first listed files has now, once the index knows it
/// or `deadline` passes; `None` for one that is gone or not indexed so.
pub(super) fn live(
    engine: &Root,
    changed: &ChangedPaths,
    listed: &[RelativePath],
    deadline: Instant,
) -> AtlasResult<LiveTexts> {
    engine.settle(deadline)?;
    let paths = listed.iter().take(IMPACT_DIFF_PATHS);
    let paths: Vec<&str> = paths.map(RelativePath::as_str).collect();
    let mut settled = engine.shared.settled_texts(&paths, deadline)?;
    for (text, path) in settled.texts.iter_mut().zip(&paths) {
        text.take_if(|_| changed.deleted.contains_key(*path));
    }
    Ok(LiveTexts {
        texts: settled.texts,
        incomplete: settled.incomplete,
    })
}

/// Each listed file's text before and after, where both are known.
pub(super) fn compared<'a>(
    changed: &'a ChangedPaths,
    listed: &'a [RelativePath],
    read: &'a [Option<Vec<u8>>],
) -> Vec<Texts<'a>> {
    listed
        .iter()
        .zip(read)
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
        .collect()
}

fn texts<'a>(path: &'a str, base: Option<&'a [u8]>, current: Option<&'a [u8]>) -> Texts<'a> {
    Texts {
        path,
        base,
        current,
    }
}

/// The targets one file's hunks touch, or `None` for the whole file.
fn narrowed(
    path: &RelativePath,
    hunks: &FileHunks,
    current: &[u8],
    outlines: &Outlines<'_>,
    scope: &mut Scope,
) -> AtlasResult<Option<Vec<AtlasTarget>>> {
    let edit = Edit {
        path: path.as_str(),
        base: &hunks.base,
        current,
        removed: &hunks.removed,
        added: &hunks.added,
    };
    let Some(found) = touched(&edit, outlines) else {
        return Ok(None);
    };
    if found.symbols.iter().any(|symbol| symbol.test) {
        scope.tests.push(path.clone());
    }
    // A name that is gone here is no target any more. When not every file
    // that may still say it was read, only the whole file reaches its users.
    if !found.gone.is_empty() && !scope.names.checked(path.as_str()) {
        return Ok(None);
    }
    // Nothing outside the file can depend on its inline tests.
    let walked = found.symbols.iter().filter(|symbol| !symbol.test);
    let targets = walked.map(|symbol| at(path, symbol)).collect();
    let listed = found.symbols.into_iter().map(|symbol| InspectCandidate {
        name: symbol.name,
        kind: Some(crate::service::wire::kind(symbol.kind)),
        path: path.clone(),
        lines: (symbol.line, symbol.end_line),
        sig: None,
        container: None,
        uses: None,
        blocks: Vec::new(),
        more_blocks: 0,
        apart: false,
    });
    scope.symbols.extend(listed);
    Ok(Some(targets))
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
