//! From changed lines to what impact walks: the symbols they touch, when the
//! index describes the very text the diff read, or else the whole file.
use crate::service::Root;
use se_atlas::{
    errors::AtlasResult,
    query::touched::{Edit, TouchedSymbol, touched},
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
    pub removed: Vec<RemovedSymbol>,
    pub tests: Vec<RelativePath>,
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
    let deadline = Instant::now() + SETTLE;
    engine.settle(deadline)?;
    for (at, path) in listed.into_iter().enumerate() {
        let hunks = changed.hunks.get(path.as_str());
        let targets = match hunks.filter(|_| at < IMPACT_DIFF_PATHS) {
            Some(hunks) => narrowed(engine, &path, hunks, deadline, &mut scope)?,
            None => None,
        };
        if at < IMPACT_DIFF_PATHS
            && se_atlas::index::extract::covers::is_test_path(path.as_str())
            && !scope.tests.contains(&path)
            && engine.has_file(path.as_str())?
        {
            scope.tests.push(path.clone());
        }
        scope.files.push(ChangedFile {
            targets: targets.unwrap_or_else(|| vec![AtlasTarget::File(path.clone())]),
            path,
        });
    }
    Ok(scope)
}

/// The targets one file's hunks touch, or `None` for the whole file.
fn narrowed(
    engine: &Root,
    path: &RelativePath,
    hunks: &FileHunks,
    deadline: Instant,
    scope: &mut Scope,
) -> AtlasResult<Option<Vec<AtlasTarget>>> {
    let Some(current) = engine.settled_text(path.as_str(), deadline)? else {
        return Ok(None);
    };
    let Some(found) = touched(&Edit {
        path: path.as_str(),
        base: &hunks.base,
        current: &current,
        removed: &hunks.removed,
        added: &hunks.added,
    }) else {
        return Ok(None);
    };
    if found.symbols.iter().any(|symbol| symbol.test) {
        scope.tests.push(path.clone());
    }
    let mut held = false;
    for name in found.gone {
        let named_elsewhere = engine.named_elsewhere(&name, path.as_str())?;
        held |= named_elsewhere;
        scope.removed.push(RemovedSymbol {
            path: path.clone(),
            name,
            named_elsewhere,
        });
    }
    // A name that is gone here and still used elsewhere is what broke, and it
    // is no target any more: only the whole file reaches its users.
    if held {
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
