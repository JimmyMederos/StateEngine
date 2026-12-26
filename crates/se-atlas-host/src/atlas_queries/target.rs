//! The one reader of a typed target, before any query runs: a name, a path,
//! the end of a path, or a place in a file, however it is spelled. Every
//! command that takes a target reads it here, so all accept the same ones.
use crate::service::Root;
use se_atlas::{errors::AtlasResult, query::Resolved};
use se_core::ops::{AtlasRead, Missing, Reading, path_like, read};
use se_types::code::*;
use std::collections::BTreeSet;

/// Files or places listed when a target stands for several, unless the call
/// says otherwise.
pub(super) const LISTED: usize = 20;
/// Files looked into for a name that more places define than are listed.
const SEARCHED: usize = 200;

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
    let (homes, homes_more) = homes(engine, path, name)?;
    if !homes_more && let [home] = homes.as_slice() {
        let target = format!("{home}::{name}");
        let found = engine.resolve(&auto(&target)?)?;
        return Ok(Meant::Known { target, found });
    }
    if !homes.is_empty() || homes_more {
        let more = homes_more || homes.len() > most;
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

/// Every file `path` is or ends that declares `name`, and whether more files
/// matching `path` were left unchecked past `SEARCHED`.
fn homes(engine: &Root, path: &str, name: &str) -> AtlasResult<(Vec<String>, bool)> {
    let path = path.replace('\\', "/");
    let ending = path.trim_start_matches("./").trim_start_matches('/');
    let Resolved::Symbols { symbols, capped } = engine.resolve(&auto(name)?)? else {
        return Ok((Vec::new(), false));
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
        return Ok((files.into_iter().collect(), false));
    }
    let (mut files, more) = engine.paths_ending(ending, SEARCHED)?;
    files.retain(|file| declared(engine, &format!("{file}::{name}")));
    Ok((files, more))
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

/// `request` with each typed target spelled as the index knows it. One that
/// stands for nothing, or for several things, is left to the query to refuse.
pub(super) fn settled(engine: &Root, request: &AtlasRead) -> AtlasResult<AtlasRead> {
    let mut request = request.clone();
    let settle = |target: &mut AtlasTarget| -> AtlasResult<()> {
        let AtlasTarget::Auto(text) = target else {
            return Ok(());
        };
        match meant(engine, text.as_str(), 1)? {
            Meant::Known { target, .. } => *text = QueryText::new(target)?,
            // Only one file declares it, so a wrong file is no matter.
            Meant::Elsewhere { name, found } if home(&found).is_some() => {
                *text = QueryText::new(name)?;
            }
            _ => {}
        }
        Ok(())
    };
    match &mut request {
        AtlasRead::Inspect(input) => settle(&mut input.target)?,
        AtlasRead::Refs(input) => settle(&mut input.target)?,
        AtlasRead::Impact(input) => input.target.iter_mut().try_for_each(settle)?,
        AtlasRead::Trace(input) => {
            let ends = input.from.iter_mut().chain(&mut input.to);
            ends.map(Box::as_mut).try_for_each(settle)?;
        }
        AtlasRead::Outline(input) => {
            if let Meant::Known { found, .. } | Meant::Elsewhere { found, .. } =
                meant(engine, input.path.as_str(), 1)?
                && let Some(path) = home(&found)
            {
                input.path = QueryText::new(path)?;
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

/// The one file that `found` is, or that holds every definition of it.
fn home(found: &Resolved) -> Option<&str> {
    match found {
        Resolved::File(file) => Some(&file.path),
        Resolved::Symbols {
            symbols,
            capped: false,
        } => {
            let first = symbols.first()?.file.path.as_str();
            let same = symbols.iter().all(|symbol| symbol.file.path == first);
            same.then_some(first)
        }
        Resolved::Symbols { .. } | Resolved::Refused { .. } | Resolved::NotFound { .. } => None,
    }
}
