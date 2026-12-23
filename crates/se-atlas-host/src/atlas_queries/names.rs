//! What a diff renamed, moved, removed or declared differently, and every
//! line that still uses it: the edit's unfinished work, read from the files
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
        names::{Change, NameDelta, Texts, changed_names, gone_files},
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
/// How long counting the lines one redeclared name leaves out may take.
const COUNT_WORK: Duration = Duration::from_millis(300);
/// Uses of one redeclared name listed.
const MAX_USES: usize = 200;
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
        let lost = |name: &&ChangedName| name.path.as_str() == path && is_lost(name);
        !self.more && self.found.iter().filter(lost).all(|name| name.complete)
    }

    /// Whether `path` is a deleted file whose every use is known.
    pub fn settles(&self, path: &str) -> bool {
        let file = |name: &ChangedName| {
            name.kind == Some(SymbolKind::Module) && name.path.as_str() == path
        };
        self.found.iter().any(file) && self.checked(path)
    }

    /// The names that are gone, as older readers know them.
    pub fn removed(&self) -> Vec<RemovedSymbol> {
        let gone = self.found.iter().filter(|name| is_lost(name));
        gone.filter(|name| name.kind != Some(SymbolKind::Module))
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
        let lost = self.found.iter().filter(|name| is_lost(name));
        for one in lost.flat_map(|name| &name.uses) {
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

fn is_lost(name: &ChangedName) -> bool {
    match name.change {
        NameChange::Removed | NameChange::Renamed { .. } | NameChange::Moved { .. } => true,
        NameChange::Redeclared { .. } => false,
    }
}

/// Every name the changed files lost or declare differently, with its uses.
pub(super) fn names(
    engine: &Root,
    texts: &[Texts<'_>],
    outlines: &Outlines<'_>,
) -> AtlasResult<Names> {
    let deadline = Instant::now() + NAME_WORK;
    let files = gone_files(texts);
    let (mut deltas, more) = changed_names(texts, outlines);
    // A file that moved whole took its names along.
    deltas.retain(|delta| {
        let Change::Moved { path, .. } = &delta.change else {
            return true;
        };
        !files
            .iter()
            .any(|file| file.path == delta.path && file.to.as_ref() == Some(path))
    });
    let mut out = Names {
        found: Vec::with_capacity(files.len() + deltas.len()),
        more,
    };
    for file in files {
        let found = engine.file_leftovers(&file.path, deadline)?;
        let name = file.path.rsplit('/').next().unwrap_or(&file.path);
        let change = match file.to {
            Some(to) => NameChange::Renamed {
                to: to.rsplit('/').next().unwrap_or(&to).to_owned(),
                path: RelativePath::new(to)?,
                line: 1,
            },
            None => NameChange::Removed,
        };
        out.found.push(ChangedName {
            name: name.to_owned(),
            kind: Some(SymbolKind::Module),
            change,
            ..named(&file.path, found)?
        });
    }
    for delta in deltas {
        if Instant::now() >= deadline {
            out.more = true;
            break;
        }
        let change = wire_change(&delta.change)?;
        let found = match &delta.change {
            Change::Redeclared { line, .. } => users(engine, &delta, *line, deadline)?,
            Change::Removed | Change::Renamed { .. } | Change::Moved { .. } => {
                named(&delta.path, engine.leftovers(&delta, deadline)?)?
            }
        };
        out.found.push(ChangedName {
            name: delta.name,
            kind: Some(kind(delta.kind)),
            container: delta.container,
            change,
            ..found
        });
    }
    // Every name keeps some; the totals count what is not listed.
    let mut most = MAX_USES;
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
        Change::Redeclared { line, was, now } => NameChange::Redeclared {
            line: *line,
            was: was.clone(),
            now: now.clone(),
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
        imports: UseTotal::default(),
        counts_cut: false,
        complete: found.complete,
    })
}

/// The lines that use a declaration whose signature or value changed: its
/// verified callers, and those told by name alone when no other declaration
/// has the name. Every other line that says the name is counted by what it is.
fn users(
    engine: &Root,
    delta: &NameDelta,
    line: u32,
    deadline: Instant,
) -> AtlasResult<ChangedName> {
    let path = RelativePath::new(&delta.path)?;
    let same = engine.resolve(&AtlasTarget::Symbol(SymbolSelector::Name {
        name: QueryText::new(&delta.name)?,
        path: None,
        container: None,
        kind: None,
        line: None,
    }))?;
    let alone = match same {
        Resolved::Symbols { symbols, .. } => {
            let mut others = symbols.iter().filter(|one| one.kind != Some(V5Kind::Impl));
            others.all(|one| one.file.path == delta.path)
        }
        Resolved::File(_) | Resolved::Refused { .. } | Resolved::NotFound { .. } => true,
    };
    let mut query = RefsQuery {
        target: AtlasTarget::Symbol(SymbolSelector::At {
            path,
            position: Position {
                line,
                byte_column: 0,
            },
        }),
        kinds: Vec::new(),
        include_name_only: true,
        next: None,
        budget: QueryBudget {
            max_results: 100,
            max_bytes: ATLAS_MAX_BYTES,
            work: ATLAS_SOFT_WORK,
        },
    };
    let mut found = named(&delta.path, Leftovers::default())?;
    // By file, the lines that use it and all known to mean it.
    let (mut code, mut imported) = (BTreeSet::new(), BTreeSet::new());
    let mut known: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    loop {
        let page = match engine.refs(&query)?.data {
            Read::Present { value } => value,
            Read::Absent { .. } | Read::Unknown { .. } | Read::Unreadable { .. } => break,
        };
        for hit in page.items() {
            let ReferenceHit::Code(site) = hit else {
                continue;
            };
            let (path, line) = (&site.site.path, site.site.span.map_or(0, |s| s.start.line));
            if site.accuracy == Accuracy::NameOnly && !alone {
                continue;
            }
            let lines = known.entry(path.as_str().to_owned()).or_default();
            if !lines.insert(line) {
                continue;
            }
            if site.kind == ReferenceKind::Import {
                found.imports.lines += 1;
                imported.insert(path.as_str().to_owned());
                continue;
            }
            found.code.lines += 1;
            code.insert(path.as_str().to_owned());
            if found.uses.len() < MAX_USES {
                found.uses.push(NameUse {
                    path: path.clone(),
                    line,
                    text: site.spelling.clone(),
                    enclosing: site.enclosing_name.clone(),
                    place: UsePlace::Code,
                    more_in_file: 0,
                });
            }
        }
        let next = page.next().map(|next| AtlasCursor::new(next.as_str()));
        query.next = match next.transpose()? {
            None => {
                found.complete = page.window().complete();
                break;
            }
            Some(_) if Instant::now() >= deadline => break,
            next => next,
        };
    }
    found.code.files = u32::try_from(code.len()).unwrap_or(u32::MAX);
    found.imports.files = u32::try_from(imported.len()).unwrap_or(u32::MAX);
    let deadline = deadline.min(Instant::now() + COUNT_WORK);
    let rest = engine.mentions(delta, line, &known, deadline)?;
    found.text = total(rest.text);
    found.others = total(rest.others);
    found.counts_cut = !rest.complete;
    Ok(found)
}
