//! What a diff renamed, moved or removed, and every line that still uses it: the edit's unfinished work, read from the files
//! as they are now.
use crate::service::{
    Root,
    wire::{kind, size},
};
use se_atlas::{
    errors::AtlasResult,
    index::extract::{SymbolKind as V5Kind, covers::is_test_path},
    query::{
        Resolved,
        leftovers::{Leftovers, Place, Total},
        names::{Change, NameDelta, Texts},
        outlines::Outlines,
    },
};
use se_types::{Read, code::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

/// How long looking for uses may take, all names together.
const NAME_WORK: Duration = Duration::from_millis(1_500);
/// JSON bytes of all names together, so an answer still fits one remote
/// reply beside what the diff reaches.
const MAX_BYTES: usize = 64 * 1024;

/// The changed names, and whether some were left unchecked.
#[derive(Default)]
pub(super) struct Names {
    pub found: Vec<ChangedName>,
    pub more: bool,
}

impl Names {
    /// Whether every use of what `path` lost is known.
    pub fn checked(&self, path: &str) -> bool {
        let lost = |name: &&ChangedName| name.path.as_str() == path;
        !self.more && self.found.iter().filter(lost).all(|name| name.complete)
    }

    /// The names that are gone, as older readers know them.
    pub fn removed(&self) -> Vec<RemovedSymbol> {
        self.found
            .iter()
            .map(|name| RemovedSymbol {
                path: name.path.clone(),
                name: name.name.clone(),
                named_elsewhere: name.others.lines > 0
                    || !name.complete
                    || (name.uses.len() as u64)
                        < u64::from(name.code.lines) + u64::from(name.text.lines)
                    || name.uses.iter().any(|one| one.path != name.path),
            })
            .collect()
    }

    /// Add each unchanged file whose code still says a lost name to what the
    /// diff reaches, unless it is there already.
    pub fn reach(&self, impact: &mut Impact, changed: &BTreeSet<&str>) -> AtlasResult<()> {
        for one in self.found.iter().flat_map(|name| &name.uses) {
            let path = one.path.as_str();
            let known = |rows: &[Dependent]| rows.iter().any(|row| row.pointer.path == one.path);
            if one.place != UsePlace::Code
                || changed.contains(path)
                || known(&impact.dependents)
                || known(&impact.tests)
            {
                continue;
            }
            let line = Some((one.line, one.line));
            let fresh = SnapshotFreshness::Current;
            let row = Dependent {
                pointer: crate::service::wire::pointer(path, line, None, fresh)?,
                symbol: None,
                hops: Vec::new(),
                file_hops: Vec::new(),
                definition: None,
                // Like a whole file's dependent: connected, not verified.
                relation: None,
            };
            if is_test_path(path) {
                impact.tests.push(row);
            } else {
                impact.dependents.push(row);
            }
        }
        Ok(())
    }
}

/// Every name the changed files lost, with what still uses it.
pub(super) fn names(
    engine: &Root,
    texts: &[Texts<'_>],
    outlines: &Outlines<'_>,
) -> AtlasResult<Names> {
    let deadline = Instant::now() + NAME_WORK;
    let (deltas, more) = engine.changed_names(texts, outlines)?;
    let mut out = Names {
        found: Vec::with_capacity(deltas.len()),
        more,
    };
    for delta in deltas {
        if Instant::now() >= deadline {
            out.more = true;
            break;
        }
        let change = wire_change(&delta.change)?;
        let found = named(&delta.path, engine.leftovers(&delta, deadline)?)?;
        out.found.push(ChangedName {
            name: delta.name,
            kind: Some(kind(delta.kind)),
            container: delta.container,
            change,
            ..found
        });
    }
    // Every name keeps some; the totals count what is not listed.
    let longest = out.found.iter().map(|name| name.uses.len());
    let mut most = longest.max().unwrap_or(0);
    while most > 1 && size(&out.found) > MAX_BYTES {
        most /= 2;
        for name in &mut out.found {
            name.uses.truncate(most);
        }
    }
    Ok(out)
}

fn wire_change(change: &Change) -> AtlasResult<NameChange> {
    Ok(match change {
        Change::Removed => NameChange::Removed,
        Change::Renamed { to, path, line } => NameChange::Renamed {
            to: to.clone(),
            path: RelativePath::new(path)?,
            line: *line,
        },
        Change::Moved { path, line } => NameChange::Moved {
            path: RelativePath::new(path)?,
            line: *line,
        },
    })
}

fn total(total: Total) -> UseTotal {
    UseTotal {
        lines: total.lines,
        files: total.files,
    }
}

/// The uses of a name `path` lost; the caller names it.
fn named(path: &str, found: Leftovers) -> AtlasResult<ChangedName> {
    let uses = found.uses.into_iter().map(|one| {
        Ok(NameUse {
            path: RelativePath::new(one.path)?,
            line: one.line,
            text: one.text,
            enclosing: one.enclosing,
            place: match one.place {
                Place::Code => UsePlace::Code,
                Place::Comment => UsePlace::Comment,
                Place::String => UsePlace::String,
                Place::Docs => UsePlace::Docs,
                Place::Config => UsePlace::Config,
            },
            more_in_file: one.more_in_file,
        })
    });
    Ok(ChangedName {
        path: RelativePath::new(path)?,
        name: String::new(),
        kind: None,
        container: None,
        change: NameChange::Removed,
        uses: uses.collect::<AtlasResult<_>>()?,
        code: total(found.code),
        text: total(found.text),
        others: total(found.others),
        complete: found.complete,
    })
}
