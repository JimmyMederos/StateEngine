//! The one reader of a typed target, before any query runs: a name, a path,
//! the end of a path, or a place in a file, however it is spelled. Every
//! command that takes a target reads it here, so all accept the same ones.
use crate::service::Root;
use se_atlas::{errors::AtlasResult, query::Resolved};
use se_core::ops::{AtlasRead, Missing, Reading, path_like, read};
use se_types::{Detail, SeError, code::*, details, terminal};
use std::{borrow::Cow, collections::BTreeSet};

/// Files or places listed when a target stands for several, unless the call
/// says otherwise.
pub(super) const LISTED: usize = 20;
/// Files looked into for a name that more places define than are listed.
const SEARCHED: usize = 200;
/// Most of a target or path repeated in a refusal.
const SHOWN: usize = 160;

/// What a typed target turned out to be.
pub(super) enum Meant {
    /// In the index, under this spelling.
    Known {
        target: String,
        found: Resolved,
    },
    /// The files a path ending stands for.
    Files {
        paths: Vec<String>,
        more: bool,
    },
    /// The files inside a folder.
    Folder {
        paths: Vec<String>,
        more: bool,
    },
    /// The file it was said to be in has no such name; other files do.
    Elsewhere {
        name: String,
        file: String,
        found: Resolved,
    },
    /// A file Atlas never opens, under the spelling that is refused.
    Private(String),
    Unknown(Unknown),
}

/// A name or path the index does not have.
pub(super) struct Unknown {
    pub missing: Missing,
    /// It is spelled as a path.
    pub path: bool,
}

impl Unknown {
    fn name(name: &str, file: Option<String>, close: Vec<String>) -> Self {
        let name = name.to_owned();
        Self {
            missing: Missing { name, file, close },
            path: false,
        }
    }

    fn refusal(self, engine: &Root) -> SeError {
        let Missing { name, file, close } = self.missing;
        let near = match close.as_slice() {
            [] => String::new(),
            close => format!("Close names: {}. ", close.join(", ")),
        };
        let name = shown(&name);
        if !self.path {
            let next_step = format!("{near}`se atlas \"{name}\"` searches the files for it.");
            let place = file.map_or_else(|| "here".into(), |file| format!("in {}", shown(&file)));
            return SeError::new(Detail::AtlasSymbolUnknown(details::AtlasSymbolUnknown {
                symbol: name,
                place,
                close,
                next_step,
            }));
        }
        let (place, next_step) = if engine.has_file(&name).unwrap_or(false) {
            let next = "Open it directly; `se atlas coverage` says what is left out and why.";
            ("in the index, though it is on disk", next.into())
        } else {
            let file = name.rsplit(['/', '\\']).next().unwrap_or(&name);
            let next = format!("{near}`se atlas {file}` looks for it in every folder.");
            ("here", next)
        };
        SeError::new(Detail::AtlasPathUnknown(details::AtlasPathUnknown {
            path: name,
            place: place.into(),
            close,
            next_step,
        }))
    }
}

pub(super) fn auto(text: &str) -> AtlasResult<AtlasTarget> {
    Ok(AtlasTarget::Auto(QueryText::new(text)?))
}

/// Read `text` as whatever the index knows it by, listing `most` files when it
/// stands for several.
pub(super) fn meant(engine: &Root, text: &str, most: usize) -> AtlasResult<Meant> {
    let text = relative(engine, text.trim());
    let tidied = match read(&text) {
        Reading::Target(target) => Some(target),
        Reading::Text(_) | Reading::Regex(_) | Reading::Words(_) => None,
    };
    let mut close = Vec::new();
    for target in spellings(engine, &text, tidied.as_deref()) {
        match engine.resolve(&auto(&target)?)? {
            Resolved::Refused { .. } => return Ok(Meant::Private(target)),
            Resolved::NotFound { suggestions } if close.is_empty() => close = suggestions,
            Resolved::NotFound { .. } => {}
            found => return Ok(Meant::Known { target, found }),
        }
    }
    let target = tidied.unwrap_or(text);
    let (path, place) = placed(&target);
    if let Some(name) = place.filter(|place| !numbered(place)) {
        return within(engine, &target, (path, name), close, most);
    }
    let (mut paths, more) = engine.paths_ending(path, most)?;
    if let (1, false, Some(one)) = (paths.len(), more, paths.first()) {
        let target = place.map_or_else(|| one.clone(), |line| format!("{one}:{line}"));
        let found = engine.resolve(&auto(&target)?)?;
        return Ok(Meant::Known { target, found });
    }
    if !paths.is_empty() {
        return Ok(Meant::Files { paths, more });
    }
    let more;
    (paths, more) = engine.paths_inside(path, most)?;
    if !paths.is_empty() {
        return Ok(Meant::Folder { paths, more });
    }
    Ok(Meant::Unknown(Unknown {
        path: place.is_some() || path_like(path) || path.contains(['/', '\\']),
        missing: Missing {
            name: path.to_owned(),
            file: None,
            close,
        },
    }))
}

/// `name` in the file that `path` is, or ends: the one such file that
/// declares it, else wherever it is declared.
fn within(
    engine: &Root,
    target: &str,
    (path, name): (&str, &str),
    close: Vec<String>,
    most: usize,
) -> AtlasResult<Meant> {
    let homes = homes(engine, path, name)?;
    if let [home] = homes.as_slice() {
        let target = format!("{home}::{name}");
        let found = engine.resolve(&auto(&target)?)?;
        return Ok(Meant::Known { target, found });
    }
    if !homes.is_empty() {
        let more = homes.len() > most;
        let paths = homes.into_iter().take(most).collect();
        return Ok(Meant::Files { paths, more });
    }
    let (files, more) = engine.paths_ending(path, 1)?;
    let mut file = files.into_iter().next();
    if file.is_none() && !path_like(path) && !path.contains(['/', '\\']) {
        // `Type::name`: a scope, not a file.
        return Ok(Meant::Unknown(Unknown::name(target, None, close)));
    }
    if more {
        file = Some(path.to_owned());
    }
    match engine.resolve(&auto(name)?)? {
        found @ Resolved::Symbols { .. } => Ok(Meant::Elsewhere {
            name: name.to_owned(),
            file: file.unwrap_or_else(|| path.to_owned()),
            found,
        }),
        Resolved::NotFound { suggestions } => {
            Ok(Meant::Unknown(Unknown::name(name, file, suggestions)))
        }
        Resolved::File(_) | Resolved::Refused { .. } => {
            Ok(Meant::Unknown(Unknown::name(name, file, close)))
        }
    }
}

/// Every file `path` is or ends that declares `name`.
fn homes(engine: &Root, path: &str, name: &str) -> AtlasResult<Vec<String>> {
    let path = path.replace('\\', "/");
    let ending = path.trim_start_matches("./").trim_start_matches('/');
    let Resolved::Symbols { symbols, capped } = engine.resolve(&auto(name)?)? else {
        return Ok(Vec::new());
    };
    let ends = |path: &str| {
        path.strip_suffix(ending)
            .is_some_and(|folder| folder.is_empty() || folder.ends_with('/'))
    };
    if !capped {
        let files: BTreeSet<String> = symbols
            .into_iter()
            .map(|symbol| symbol.file.path)
            .filter(|path| ends(path))
            .collect();
        return Ok(files.into_iter().collect());
    }
    let (mut files, _) = engine.paths_ending(ending, SEARCHED)?;
    files.retain(|file| declared(engine, &format!("{file}::{name}")));
    Ok(files)
}

/// The spellings to look up, best first: as typed, with `::` for the `/` that
/// Clojure parts a namespace with, and without the marks around it.
pub(super) fn spellings(engine: &Root, text: &str, tidied: Option<&str>) -> Vec<String> {
    let tidied = tidied.filter(|tidied| *tidied != text);
    let file = tidied.filter(|path| {
        path.contains('/')
            && auto(path)
                .and_then(|target| engine.resolve(&target))
                .is_ok_and(|found| matches!(found, Resolved::File(_)))
    });
    let mut spellings = vec![text.to_owned()];
    let others = [
        file.map(str::to_owned),
        in_namespace(text),
        tidied.and_then(in_namespace),
        tidied.map(str::to_owned),
    ];
    for other in others.into_iter().flatten() {
        if !spellings.contains(&other) {
            spellings.push(other);
        }
    }
    spellings
}

/// `shop.core/pay` as `shop.core::pay`.
fn in_namespace(target: &str) -> Option<String> {
    let (scope, name) = target.split_once('/')?;
    let plain = !scope.is_empty() && !name.is_empty() && !name.contains(['/', '.', ':']);
    plain.then(|| format!("{scope}::{name}"))
}

/// A path and what follows its first `:` or `::`.
fn placed(target: &str) -> (&str, Option<&str>) {
    match target.split_once(':') {
        Some((path, place)) if !path.is_empty() => {
            let place = place.strip_prefix(':').unwrap_or(place);
            (path, Some(place).filter(|place| !place.is_empty()))
        }
        _ => (target, None),
    }
}

fn numbered(place: &str) -> bool {
    place.chars().all(|c| c.is_ascii_digit())
}

fn declared(engine: &Root, target: &str) -> bool {
    let found = auto(target).and_then(|target| engine.resolve(&target));
    matches!(found, Ok(Resolved::Symbols { .. }))
}

/// `text` without the project folder in front, when it is an absolute path
/// inside it.
pub(super) fn relative(engine: &Root, text: &str) -> String {
    std::path::Path::new(text)
        .strip_prefix(&engine.spec().source)
        .ok()
        .and_then(std::path::Path::to_str)
        .filter(|rest| !rest.is_empty())
        .unwrap_or(text)
        .to_owned()
}

/// `request` with each target spelled as the index knows it, or why none
/// could be. What an unfinished index lacks is left to the query, which says
/// what is still missing.
pub(super) fn settled<'a>(
    engine: &Root,
    request: &'a AtlasRead,
) -> AtlasResult<Cow<'a, AtlasRead>> {
    let mut request = Cow::Borrowed(request);
    let read = |target: &AtlasTarget| settle(engine, target);
    match &*request {
        AtlasRead::Inspect(input) => {
            if let Some(target) = read(&input.target)? {
                let mut input = input.clone();
                input.target = target;
                request = Cow::Owned(AtlasRead::Inspect(input));
            }
        }
        AtlasRead::Refs(input) => {
            if let Some(target) = read(&input.target)? {
                let mut input = input.clone();
                input.target = target;
                request = Cow::Owned(AtlasRead::Refs(input));
            }
        }
        AtlasRead::Impact(input) => {
            if let Some(target) = input.target.as_ref().map(read).transpose()?.flatten() {
                let mut input = input.clone();
                input.target = Some(target);
                request = Cow::Owned(AtlasRead::Impact(input));
            }
        }
        AtlasRead::Trace(input) => {
            let end = |end: &Option<Box<AtlasTarget>>| {
                let read = end.as_deref().map(read).transpose();
                read.map(|read| read.flatten().map(Box::new))
            };
            let (from, to) = (end(&input.from)?, end(&input.to)?);
            if from.is_some() || to.is_some() {
                let mut input = input.clone();
                input.from = from.or(input.from);
                input.to = to.or(input.to);
                request = Cow::Owned(AtlasRead::Trace(input));
            }
        }
        AtlasRead::Outline(input) => {
            let path = outlined(engine, input.path.as_str())?;
            if path != input.path.as_str() {
                let mut input = input.clone();
                input.path = QueryText::new(path)?;
                request = Cow::Owned(AtlasRead::Outline(input));
            }
        }
        AtlasRead::Ask(_)
        | AtlasRead::Find(_)
        | AtlasRead::Changes(_)
        | AtlasRead::Map(_)
        | AtlasRead::Coverage(_) => {}
    }
    Ok(request)
}

/// The better spelling of one target, `None` to take it as it is.
fn settle(engine: &Root, target: &AtlasTarget) -> AtlasResult<Option<AtlasTarget>> {
    Ok(match target {
        AtlasTarget::Auto(text) => one(engine, text.as_str())?
            .map(|target| auto(&target))
            .transpose()?,
        AtlasTarget::File(path) => file(engine, path, None)?.map(AtlasTarget::File),
        AtlasTarget::Symbol(SymbolSelector::At { path, position }) => file(engine, path, None)?
            .map(|path| {
                AtlasTarget::Symbol(SymbolSelector::At {
                    path,
                    position: *position,
                })
            }),
        AtlasTarget::Symbol(SymbolSelector::Name {
            name,
            path,
            container,
            kind,
            line,
        }) => {
            let found = match path {
                Some(path) => file(engine, path, Some(name.as_str()))?,
                None => None,
            };
            let better = found.is_some().then(|| {
                AtlasTarget::Symbol(SymbolSelector::Name {
                    name: name.clone(),
                    path: found.clone(),
                    container: container.clone(),
                    kind: *kind,
                    line: *line,
                })
            });
            let resolved = engine.resolve(better.as_ref().unwrap_or(target))?;
            if matches!(resolved, Resolved::NotFound { .. })
                && engine.summary()?.negative_complete()
            {
                let place = found.as_ref().or(path.as_ref()).map(|path| path.as_str());
                let container = container.as_ref().map(|container| container.as_str());
                return Err(undeclared(engine, name.as_str(), container, place)?);
            }
            better
        }
        AtlasTarget::Symbol(SymbolSelector::Id(_)) => None,
    })
}

/// The refusal of a tagged `name` that its file, or the index, does not have.
fn undeclared(
    engine: &Root,
    name: &str,
    container: Option<&str>,
    file: Option<&str>,
) -> AtlasResult<SeError> {
    let name = container.map_or_else(|| name.to_owned(), |scope| format!("{scope}::{name}"));
    let close = match (engine.resolve(&auto(&name)?)?, file) {
        (found @ Resolved::Symbols { .. }, Some(file)) => {
            return Ok(elsewhere(&name, file, &found));
        }
        (Resolved::NotFound { suggestions }, _) => suggestions,
        _ => Vec::new(),
    };
    Ok(Unknown::name(&name, file.map(str::to_owned), close).refusal(engine))
}

/// The file a tagged target means by the end of its path: with a `name`, the
/// one that declares it.
fn file(
    engine: &Root,
    path: &RelativePath,
    name: Option<&str>,
) -> AtlasResult<Option<RelativePath>> {
    let whole = AtlasTarget::File(path.clone());
    if !matches!(engine.resolve(&whole)?, Resolved::NotFound { .. }) {
        return Ok(None);
    }
    if let Some(name) = name
        && let [home] = homes(engine, path.as_str(), name)?.as_slice()
    {
        return Ok(Some(RelativePath::new(home.as_str())?));
    }
    one(engine, path.as_str())?
        .map(RelativePath::new)
        .transpose()
}

/// The one thing `text` means, else the refusal that says what it could be.
fn one(engine: &Root, text: &str) -> AtlasResult<Option<String>> {
    match meant(engine, text, LISTED)? {
        // The query itself refuses a private file, in one line.
        Meant::Known { target, .. } | Meant::Private(target) => Ok(Some(target)),
        Meant::Files { paths, more } => Err(several(text, "more than one file", paths, more)),
        Meant::Folder { paths, more } => Err(several(text, "a folder", paths, more)),
        Meant::Elsewhere { name, file, found } => match only(&found) {
            true => Ok(Some(name)),
            false => Err(elsewhere(&name, &file, &found)),
        },
        Meant::Unknown(_) if !engine.summary()?.negative_complete() => Ok(None),
        Meant::Unknown(unknown) => Err(unknown.refusal(engine)),
    }
}

/// The file `text` is, ends or names something in.
fn outlined(engine: &Root, text: &str) -> AtlasResult<String> {
    let Some(target) = one(engine, text)? else {
        return Ok(relative(engine, text));
    };
    let symbols = match engine.resolve(&auto(&target)?)? {
        Resolved::File(file) => return Ok(file.path),
        Resolved::Symbols { symbols, .. } => symbols,
        Resolved::Refused { .. } | Resolved::NotFound { .. } => return Ok(target),
    };
    let files: BTreeSet<String> = symbols.into_iter().map(|symbol| symbol.file.path).collect();
    let more = files.len() > LISTED;
    let mut files: Vec<String> = files.into_iter().take(LISTED).collect();
    match (files.pop(), files.is_empty()) {
        (Some(file), true) => Ok(file),
        (last, _) => {
            files.extend(last);
            Err(several(text, "defined in more than one file", files, more))
        }
    }
}

/// Whether one file holds every definition found.
fn only(found: &Resolved) -> bool {
    let Resolved::Symbols {
        symbols,
        capped: false,
    } = found
    else {
        return false;
    };
    let mut files = symbols.iter().map(|symbol| &symbol.file.path);
    let first = files.next();
    first.is_some() && files.all(|file| Some(file) == first)
}

fn several(asked: &str, what: &str, files: Vec<String>, more: bool) -> SeError {
    let and_more = if more { " and more" } else { "" };
    let next_step = format!("Ask for one of them: {}{and_more}.", files.join(", "));
    SeError::new(Detail::AtlasPathAmbiguous(details::AtlasPathAmbiguous {
        path: shown(asked),
        what: what.into(),
        files,
        next_step,
    }))
}

fn elsewhere(name: &str, file: &str, found: &Resolved) -> SeError {
    let (symbols, capped) = match found {
        Resolved::Symbols { symbols, capped } => (symbols.as_slice(), *capped),
        Resolved::File(_) | Resolved::Refused { .. } | Resolved::NotFound { .. } => {
            (&[][..], false)
        }
    };
    let places = symbols.iter().take(LISTED);
    let places: Vec<String> = places
        .map(|symbol| format!("{}:{}", symbol.file.path, symbol.line))
        .collect();
    let more = if capped || symbols.len() > LISTED {
        " and more"
    } else {
        ""
    };
    let next_step = format!(
        "It is defined at {}{more}; ask for one of them.",
        places.join(", ")
    );
    SeError::new(Detail::AtlasSymbolUnknown(details::AtlasSymbolUnknown {
        symbol: shown(name),
        place: format!("in {}", shown(file)),
        close: places,
        next_step,
    }))
}

/// `text` as a refusal repeats it: on one line, and no longer than a name is.
fn shown(text: &str) -> String {
    terminal::preview_line(text, SHOWN, "…")
}
