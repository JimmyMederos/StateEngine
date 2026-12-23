//! What a diff did to the names its files declare: removed, renamed, moved to
//! another changed file, or declared differently. Read from the two texts of
//! each file alone, whatever lines the diff touched, so a rename is seen even
//! beside an edit that makes the whole file count as changed.
use super::{
    made::{Judge, settled_symbol},
    outlines::Outlines,
};
use crate::index::{
    Result, decode,
    extract::{
        Extracted, Grammar, Symbol, SymbolKind, find_words, flags, is_module_source,
        tokens::split_parts,
    },
    store::Reader,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
};

/// Vanished names compared with new ones; past it the answer says so.
const MAX_GONE: usize = 200;
/// Lines of a declaration read for its header.
const HEADER_LINES: usize = 16;
/// Bytes of a header shown around what changed in it.
const SHOWN_BYTES: usize = 160;
/// The least two declarations must share to be one that was renamed.
const SAME: f64 = 0.5;

/// Both texts of one changed file; a side it does not have is `None`.
#[derive(Clone, Copy, Debug)]
pub struct Texts<'a> {
    pub path: &'a str,
    pub base: Option<&'a [u8]>,
    pub current: Option<&'a [u8]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Removed,
    Renamed { to: String, path: String, line: u32 },
    Moved { path: String, line: u32 },
    Redeclared { line: u32, was: String, now: String },
}

/// One name the base revision declared in `path` and what became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameDelta {
    pub path: String,
    pub name: String,
    pub kind: SymbolKind,
    /// The type or impl that held it.
    pub container: Option<String>,
    /// Its header lets no code outside its own module name it.
    pub private: bool,
    pub change: Change,
}

/// What several names have in common when one may have become the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Callable,
    Type,
    Value,
    Macro,
    Member,
}

/// Kinds that other code refers to by name. An impl block has its type's name
/// and a test is named by nobody; the rest outline data and prose.
fn family(kind: SymbolKind) -> Option<Family> {
    Some(match kind {
        SymbolKind::Function | SymbolKind::Method => Family::Callable,
        SymbolKind::Struct
        | SymbolKind::Enum
        | SymbolKind::Interface
        | SymbolKind::Class
        | SymbolKind::Type => Family::Type,
        SymbolKind::Const | SymbolKind::Variable => Family::Value,
        SymbolKind::Macro => Family::Macro,
        SymbolKind::Variant | SymbolKind::Field => Family::Member,
        SymbolKind::Module
        | SymbolKind::Namespace
        | SymbolKind::Impl
        | SymbolKind::Section
        | SymbolKind::Table
        | SymbolKind::Key
        | SymbolKind::Item
        | SymbolKind::Target
        | SymbolKind::Stage
        | SymbolKind::Test => return None,
    })
}

/// One declaration on one side of the diff.
struct Declared<'a> {
    path: &'a str,
    name: String,
    kind: SymbolKind,
    family: Family,
    container: Option<String>,
    private: bool,
    line: u32,
    /// Its place among the declarations of its container.
    place: usize,
    header: String,
    sig: String,
    sig_hash: i64,
    /// Its own lines, trimmed, with its name and container blanked.
    lines: Vec<String>,
}

type Id = (Option<String>, String);

/// A changed file the working tree no longer has, and the new one it became.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoneFile {
    pub path: String,
    pub to: Option<String>,
}

/// The deleted files, each paired with the new file that reads most like it.
pub fn gone_files(files: &[Texts<'_>]) -> Vec<GoneFile> {
    let lines = |bytes: &[u8]| -> Vec<u64> {
        let lines = bytes.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii);
        lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                let mut hasher = std::hash::DefaultHasher::new();
                std::hash::Hash::hash(line, &mut hasher);
                std::hash::Hasher::finish(&hasher)
            })
            .collect()
    };
    let new: Vec<(&str, Vec<u64>)> = files
        .iter()
        .filter(|file| file.base.is_none())
        .filter_map(|file| Some((file.path, lines(file.current?))))
        .collect();
    let gone = files.iter().filter(|file| file.current.is_none());
    gone.filter_map(|file| {
        let old = lines(file.base?);
        let to = new
            .iter()
            .map(|(path, new)| (shared(&old, new), *path))
            .filter(|(alike, _)| *alike >= SAME && !old.is_empty())
            .max_by(|a, b| a.0.total_cmp(&b.0));
        Some(GoneFile {
            path: file.path.to_owned(),
            to: to.map(|(_, path)| path.to_owned()),
        })
    })
    .collect()
}

/// The names that vanished or changed between the two sides, in file order,
/// and whether more vanished than were compared.
/// A name passed to a macro call counts only when the index knows the macro
/// to declare it: taking `Name` out of `impl_display!(Name)` removes nothing.
pub fn changed_names(
    reader: &Reader,
    files: &[Texts<'_>],
    outlines: &Outlines<'_>,
) -> Result<(Vec<NameDelta>, bool)> {
    let snapshot = reader.snapshot()?;
    let mut judge = Judge::default();
    let mut failed = None;
    let found = changed_among(files, outlines, &mut |path, symbol| {
        settled_symbol(&mut judge, snapshot.connection(), path, symbol).unwrap_or_else(|error| {
            failed = Some(error);
            None
        })
    });
    failed.map_or(Ok(found), Err)
}

/// The kind a symbol of a path really has, or `None` when it declares nothing.
type KindOf<'k> = dyn FnMut(&str, &Symbol) -> Option<SymbolKind> + 'k;

fn changed_among(
    files: &[Texts<'_>],
    outlines: &Outlines<'_>,
    kind_of: &mut KindOf<'_>,
) -> (Vec<NameDelta>, bool) {
    let (mut out, mut gone, mut fresh) = (Vec::new(), Vec::new(), Vec::new());
    for file in files.iter().filter(|file| is_module_source(file.path)) {
        let mut side = |text: Option<&[u8]>, outlines: &HashMap<&str, Extracted>| match text {
            Some(text) => declared(file.path, text, outlines.get(file.path)?, kind_of),
            // A missing side declares nothing.
            None => Some(Vec::new()),
        };
        // A side that cannot be outlined whole says nothing about its names.
        let (Some(base), Some(current)) = (
            side(file.base, &outlines.base),
            side(file.current, &outlines.current),
        ) else {
            continue;
        };
        split(base, current, &mut out, &mut gone, &mut fresh);
    }
    let more = gone.len() > MAX_GONE;
    gone.truncate(MAX_GONE);
    pair(gone, fresh, &mut out);
    let order: HashMap<&str, usize> = files
        .iter()
        .enumerate()
        .map(|(at, file)| (file.path, at))
        .collect();
    out.sort_by_key(|(line, delta)| (order.get(delta.path.as_str()).copied(), *line));
    (out.into_iter().map(|(_, delta)| delta).collect(), more)
}

/// Pair one file's sides: what both declare is compared here, the rest waits
/// for the other files.
fn split<'a>(
    base: Vec<Declared<'a>>,
    current: Vec<Declared<'a>>,
    out: &mut Vec<(u32, NameDelta)>,
    gone: &mut Vec<Declared<'a>>,
    fresh: &mut Vec<Declared<'a>>,
) {
    let mut now: BTreeMap<Id, Vec<Declared<'a>>> = BTreeMap::new();
    for one in current {
        let id = (one.container.clone(), one.name.clone());
        now.entry(id).or_default().push(one);
    }
    let mut was: BTreeMap<Id, Vec<Declared<'a>>> = BTreeMap::new();
    for one in base {
        let id = (one.container.clone(), one.name.clone());
        was.entry(id).or_default().push(one);
    }
    for (id, before) in was {
        let Some(after) = now.remove(&id) else {
            gone.extend(before);
            continue;
        };
        // Several of one name (overloads, platform variants) are the same
        // while any of them still reads as it did.
        let ([before], [after]) = (before.as_slice(), after.as_slice()) else {
            continue;
        };
        if let Some((was, now)) = redeclared(before, after) {
            let line = after.line;
            out.push((
                before.line,
                delta(before, Change::Redeclared { line, was, now }),
            ));
        }
    }
    fresh.extend(now.into_values().flatten());
}

fn delta(one: &Declared<'_>, change: Change) -> NameDelta {
    NameDelta {
        path: one.path.to_owned(),
        name: one.name.clone(),
        kind: one.kind,
        container: one.container.clone(),
        private: one.private,
        change,
    }
}

/// Give each vanished name the new one it most likely became.
fn pair(gone: Vec<Declared<'_>>, fresh: Vec<Declared<'_>>, out: &mut Vec<(u32, NameDelta)>) {
    let mut scored: Vec<(f64, usize, usize)> = Vec::new();
    for (g, old) in gone.iter().enumerate() {
        for (f, new) in fresh.iter().enumerate() {
            if let Some(score) = likeness(old, new) {
                scored.push((score, g, f));
            }
        }
    }
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then((a.1, a.2).cmp(&(b.1, b.2))));
    let mut became: Vec<Option<usize>> = vec![None; gone.len()];
    let mut taken = vec![false; fresh.len()];
    for (_, g, f) in scored {
        if became[g].is_none() && !taken[f] {
            became[g] = Some(f);
            taken[f] = true;
        }
    }
    // The members of a renamed type are only reached through its new name.
    let renamed: HashMap<(&str, &str), &str> = gone
        .iter()
        .zip(&became)
        .filter(|(old, _)| old.family == Family::Type)
        .filter_map(|(old, new)| {
            let new = fresh.get((*new)?)?;
            Some(((old.path, old.name.as_str()), new.name.as_str()))
        })
        .collect();
    for (old, new) in gone.iter().zip(&became) {
        let holder = old.container.as_deref();
        let change = match new.and_then(|at| fresh.get(at)) {
            None => Change::Removed,
            Some(new) if new.name == old.name => {
                let followed = holder.is_some_and(|holder| {
                    renamed.get(&(old.path, holder)).copied() == new.container.as_deref()
                });
                if old.path == new.path || followed {
                    continue;
                }
                Change::Moved {
                    path: new.path.to_owned(),
                    line: new.line,
                }
            }
            Some(new) => Change::Renamed {
                to: new.name.clone(),
                path: new.path.to_owned(),
                line: new.line,
            },
        };
        out.push((old.line, delta(old, change)));
    }
}

/// How alike a vanished and a new declaration are, when that is enough to
/// call them one: mostly by what they hold, then by name and place.
fn likeness(old: &Declared<'_>, new: &Declared<'_>) -> Option<f64> {
    if old.family != new.family {
        return None;
    }
    let same_file = old.path == new.path;
    let same_holder = same_file && old.container == new.container;
    let name = shared(&parts(&old.name), &parts(&new.name));
    let one_line = old.lines.len().max(new.lines.len()) <= 1;
    let (words_old, words_new);
    let body = if one_line {
        (words_old, words_new) = (words(&old.lines), words(&new.lines));
        shared(&words_old, &words_new)
    } else {
        shared(&old.lines, &new.lines)
    };
    let bare = |one: &Declared<'_>| words(&one.lines).len() <= 1;
    let alike = if old.name == new.name {
        // The same name elsewhere moved there; nothing else is a safe guess.
        body >= SAME || one_line
    } else if bare(old) && bare(new) {
        // An enum value has nothing but its name and its place.
        same_holder && (old.place == new.place || name >= SAME)
    } else if one_line {
        body >= SAME && (name > 0.0 || old.lines == new.lines) && (same_file || name >= SAME)
    } else {
        body >= SAME || (name >= SAME && body > 0.2) || (same_holder && name >= SAME)
    };
    alike.then_some(
        body * 0.5
            + name * 0.3
            + if same_holder { 0.15 } else { 0.0 }
            + if same_file { 0.05 } else { 0.0 },
    )
}

/// The share of items two lists have in common, counting repeats.
fn shared<T: std::hash::Hash + Eq>(a: &[T], b: &[T]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let mut counts: HashMap<&T, usize> = HashMap::new();
    for item in a {
        *counts.entry(item).or_default() += 1;
    }
    let common = b.iter().filter(|item| {
        counts
            .get_mut(*item)
            .filter(|left| **left > 0)
            .is_some_and(|left| {
                *left -= 1;
                true
            })
    });
    2.0 * common.count() as f64 / (a.len() + b.len()) as f64
}

fn parts(name: &str) -> Vec<String> {
    let parts = split_parts(name).into_iter();
    parts.map(str::to_lowercase).collect()
}

fn words(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .flat_map(|line| line.split(|c: char| !c.is_alphanumeric() && c != '_'))
        .filter(|word| !word.is_empty())
        .collect()
}

/// A changed header as its users see it: another signature or value, not a
/// wider visibility, an attribute or a line break.
fn redeclared(before: &Declared<'_>, after: &Declared<'_>) -> Option<(String, String)> {
    if before.sig_hash == after.sig_hash {
        return None;
    }
    let pick = |full: bool| match full {
        true => (before.header.as_str(), after.header.as_str()),
        false => (before.sig.as_str(), after.sig.as_str()),
    };
    let (was, now) = if before.header == after.header {
        pick(false)
    } else {
        pick(true)
    };
    let (seen, bare) = (visible(now), visible(was));
    if was == now || (seen.1 == bare.1 && seen.0 && !bare.0) {
        return None;
    }
    Some(around(was, now))
}

/// Whether a header starts with a visibility word, and the rest of it.
fn visible(header: &str) -> (bool, &str) {
    for word in ["pub", "export default", "export", "public"] {
        let Some(rest) = header.strip_prefix(word) else {
            continue;
        };
        let rest = match rest.strip_prefix('(') {
            Some(scope) => scope.split_once(')').map_or(rest, |(_, rest)| rest),
            None => rest,
        };
        if let Some(rest) = rest.strip_prefix(' ') {
            return (true, rest);
        }
    }
    (false, header)
}

/// Both headers cut to the part around their first difference.
fn around(was: &str, now: &str) -> (String, String) {
    let same = was
        .char_indices()
        .zip(now.chars())
        .find(|((_, a), b)| a != b)
        .map_or(was.len().min(now.len()), |((at, _), _)| at);
    let start = if was.len().max(now.len()) <= SHOWN_BYTES {
        0
    } else {
        was.floor_char_boundary(same.saturating_sub(SHOWN_BYTES / 4))
    };
    let cut = |text: &str| {
        let end = text.floor_char_boundary(start.saturating_add(SHOWN_BYTES));
        let head = if start > 0 { "…" } else { "" };
        let tail = if end < text.len() { "…" } else { "" };
        format!("{head}{}{tail}", text.get(start..end).unwrap_or_default())
    };
    (cut(was), cut(now))
}

/// Every declaration of one side that other code can name, or `None` when the
/// text has no reliable outline.
fn declared<'a>(
    path: &'a str,
    bytes: &[u8],
    extracted: &Extracted,
    kind_of: &mut KindOf<'_>,
) -> Option<Vec<Declared<'a>>> {
    let unreliable = flags::BINARY | flags::MINIFIED | flags::TRUNCATED | flags::EXTRACT_FAILED;
    if extracted.flags & unreliable != 0 {
        return None;
    }
    let text = decode::text(bytes)?;
    let lines: Vec<&str> = text.lines().collect();
    let symbols = &extracted.symbols;
    let mut places: HashMap<Option<usize>, usize> = HashMap::new();
    let mut out = Vec::new();
    for symbol in symbols {
        let place = places.entry(symbol.parent).or_default();
        *place += 1;
        let Some((kind, family)) =
            kind_of(path, symbol).and_then(|kind| Some((kind, family(kind)?)))
        else {
            continue;
        };
        if in_tests(symbols, symbol) {
            continue;
        }
        let container = symbol.parent.and_then(|at| holder(symbols, at));
        let first = (symbol.line as usize).saturating_sub(1);
        let last = (symbol.end_line as usize).min(lines.len());
        let own = lines.get(first..last).unwrap_or_default();
        let header = header(own);
        out.push(Declared {
            path,
            name: symbol.name.clone(),
            kind,
            family,
            line: symbol.line,
            place: *place,
            private: container.is_none() && private(path, &text, symbol, &header),
            header,
            sig: symbol.sig.clone(),
            sig_hash: symbol.sig_hash,
            lines: masked(own, &symbol.name, container.as_deref()),
            container,
        });
    }
    Some(out)
}

/// Whether a declaration that stands on its own is closed to other modules:
/// in Rust without `pub`, in a JavaScript module without an `export` of it.
/// Where a language does not say so on the declaration, it is open.
fn private(path: &str, text: &str, symbol: &Symbol, header: &str) -> bool {
    let free = matches!(
        symbol.kind,
        SymbolKind::Function
            | SymbolKind::Const
            | SymbolKind::Variable
            | SymbolKind::Struct
            | SymbolKind::Enum
            | SymbolKind::Type
            | SymbolKind::Interface
            | SymbolKind::Class
    );
    if !free || visible(header).0 {
        return false;
    }
    match Grammar::detect(path) {
        Grammar::Rust => true,
        Grammar::JavaScript | Grammar::TypeScript if !path.ends_with(".d.ts") => {
            let exports = |line: &str| line.contains("export");
            text.lines()
                .any(|line| exports(line) || line.starts_with("import "))
                && !text
                    .lines()
                    .any(|line| exports(line) && !find_words(line, &symbol.name, true).is_empty())
        }
        _ => false,
    }
}

/// The nearest enclosing type or impl, by name. Modules hold names without
/// changing how a nearby file spells them.
fn holder(symbols: &[Symbol], mut at: usize) -> Option<String> {
    for _ in 0..8 {
        let symbol = symbols.get(at)?;
        if !matches!(symbol.kind, SymbolKind::Module | SymbolKind::Namespace) {
            return Some(symbol.name.clone());
        }
        at = symbol.parent?;
    }
    None
}

/// Whether a declaration is a test's own, which no other file can name.
fn in_tests(symbols: &[Symbol], symbol: &Symbol) -> bool {
    let mut at = Some(symbol);
    for _ in 0..8 {
        let Some(one) = at else { return false };
        let module = one.kind == SymbolKind::Module;
        if one.kind == SymbolKind::Test || (module && matches!(one.name.as_str(), "test" | "tests"))
        {
            return true;
        }
        at = one.parent.and_then(|parent| symbols.get(parent));
    }
    false
}

/// A declaration up to where its body opens, on one line.
fn header(lines: &[&str]) -> String {
    let mut out = String::new();
    for line in lines.iter().take(HEADER_LINES) {
        let line = line.trim();
        let end = line.find('{').map_or(line, |at| &line[..at]).trim_end();
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(end);
        if end.len() < line.len() || line.ends_with([';', ':']) || line.ends_with("=>") {
            break;
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The non-empty lines of a declaration without the names a rename changes.
fn masked(lines: &[&str], name: &str, container: Option<&str>) -> Vec<String> {
    lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .map(|line| {
            let line = blanked(line, name);
            match container {
                Some(container) => blanked(&line, container).into_owned(),
                None => line.into_owned(),
            }
        })
        .collect()
}

fn blanked<'l>(line: &'l str, name: &str) -> Cow<'l, str> {
    let found = find_words(line, name, true);
    if found.is_empty() {
        return Cow::Borrowed(line);
    }
    let (mut out, mut from) = (String::with_capacity(line.len()), 0);
    for (start, end) in found {
        out.push_str(&line[from..start]);
        out.push('_');
        from = end;
    }
    out.push_str(&line[from..]);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::fixture::{Repo, TestResult};

    fn names_of(files: &[Texts<'_>]) -> Vec<NameDelta> {
        let kind_of = &mut |_: &str, symbol: &Symbol| Some(symbol.kind);
        changed_among(files, &Outlines::read(files), kind_of).0
    }

    fn deltas(path: &str, base: &str, current: &str) -> Vec<(String, Change)> {
        let file = Texts {
            path,
            base: Some(base.as_bytes()),
            current: Some(current.as_bytes()),
        };
        let found = names_of(&[file]);
        found.into_iter().map(|d| (d.name, d.change)).collect()
    }

    fn renamed(to: &str, path: &str, line: u32) -> Change {
        Change::Renamed {
            to: to.into(),
            path: path.into(),
            line,
        }
    }

    /// `show!` only writes impls for the names it is given; `id!` makes them.
    #[test]
    fn a_name_taken_out_of_a_macro_call_is_removed_only_if_the_macro_made_it() -> TestResult {
        let base = "id!(UserId, TeamId);\nshow!(UserId, TeamId, Other);\n";
        let current = "id!(UserId, GroupId);\nshow!(UserId);\n";
        let macros = "macro_rules! id { ($($n:ident),*) => { $(pub struct $n(String);)* } }\n\
             macro_rules! show { ($($n:ident),*) => { $(impl Show for $n {})* } }\n";
        let repo = Repo::build(&[("src/ids.rs", current), ("src/macros.rs", macros)])?;
        let file = Texts {
            path: "src/ids.rs",
            base: Some(base.as_bytes()),
            current: Some(current.as_bytes()),
        };
        let found = changed_names(&repo.reader()?, &[file], &Outlines::read(&[file]))?.0;
        let names: Vec<(&str, SymbolKind)> =
            found.iter().map(|d| (d.name.as_str(), d.kind)).collect();
        assert_eq!(names, [("TeamId", SymbolKind::Struct)], "{found:?}");
        Ok(())
    }

    const BASE: &str = "pub const LIMIT: usize = 25;\n\npub fn load(path: &str) -> u32 {\n    let text = read(path);\n    count(text)\n}\n\npub fn count(text: &str) -> u32 {\n    text.len() as u32\n}\n";

    #[test]
    fn a_rename_is_paired_by_what_it_holds_and_a_removal_is_not() {
        let path = "src/a.rs";
        let edited = BASE.replace("fn load", "fn open_file");
        let expected = [("load".to_owned(), renamed("open_file", path, 3))];
        assert_eq!(deltas(path, BASE, &edited), expected);
        // Another line outside every declaration hides nothing.
        let beside = format!("pub use crate::b::*;\n{edited}");
        let expected = [("load".to_owned(), renamed("open_file", path, 4))];
        assert_eq!(deltas(path, BASE, &beside), expected);
        let cut = BASE.find("pub fn count").unwrap_or(0);
        let expected = [("count".to_owned(), Change::Removed)];
        assert_eq!(deltas(path, BASE, &BASE[..cut]), expected);
        let swapped = format!("{}pub fn unrelated() {{\n    loop {{}}\n}}\n", &BASE[..cut]);
        assert_eq!(deltas(path, BASE, &swapped), expected);
    }

    #[test]
    fn a_new_signature_or_value_shows_both_and_a_wider_visibility_is_neither() {
        let path = "src/a.rs";
        let edited = BASE.replace("text: &str) -> u32", "text: &str, max: usize) -> u32");
        let expected = Change::Redeclared {
            line: 8,
            was: "pub fn count(text: &str) -> u32".into(),
            now: "pub fn count(text: &str, max: usize) -> u32".into(),
        };
        assert_eq!(deltas(path, BASE, &edited), [("count".into(), expected)]);
        let value = deltas(path, BASE, &BASE.replace("= 25", "= 50"));
        assert!(
            matches!(&value[..], [(name, Change::Redeclared { now, .. })] if name == "LIMIT" && now.contains("50")),
            "{value:?}"
        );
        let private = BASE.replace("pub fn count", "fn count");
        assert_eq!(deltas(path, &private, BASE), []);
        assert_eq!(deltas(path, BASE, &private).len(), 1);
        assert_eq!(deltas(path, BASE, &BASE.replace("len()", "chars()")), []);
    }

    #[test]
    fn a_rename_is_seen_in_any_language_and_text_encoding() {
        let ruby = "def load(path)\n  text = read(path)\n  count(text)\nend\n";
        let unlisted = "fun load(path) {\n    text = read(path)\n    count(text)\n}\n\nfun keep(a) {\n    emit(a)\n}\n";
        for (path, base) in [("lib/a.rb", ruby), ("lib/a.newlang", unlisted)] {
            let edited = base.replace("load", "open_file");
            let expected = [("load".to_owned(), renamed("open_file", path, 1))];
            assert_eq!(deltas(path, base, &edited), expected, "{path}");
        }
        let wide = |text: &str| -> Vec<u8> {
            let units = text.encode_utf16().flat_map(u16::to_le_bytes);
            [0xff, 0xfe].into_iter().chain(units).collect()
        };
        let (base, current) = (wide(BASE), wide(&BASE.replace("= 25", "= 50")));
        let file = Texts {
            path: "src/a.rs",
            base: Some(&base),
            current: Some(&current),
        };
        let found = names_of(&[file]);
        let [NameDelta { change, .. }] = &found[..] else {
            panic!("{found:?}");
        };
        assert!(
            matches!(change, Change::Redeclared { was, .. } if was.contains("LIMIT: usize = 25")),
            "{change:?}"
        );
    }

    #[test]
    fn a_name_that_moved_files_is_moved_and_a_renamed_type_keeps_its_methods() {
        let whole = |path, base, current| Texts {
            path,
            base,
            current,
        };
        let found = names_of(&[
            whole("src/a.rs", Some(BASE.as_bytes()), None),
            whole("src/b.rs", None, Some(BASE.as_bytes())),
        ]);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(
            found.iter().all(
                |delta| matches!(&delta.change, Change::Moved { path, .. } if path == "src/b.rs")
            ),
            "{found:?}"
        );
        let shape = "pub struct Shape {\n    side: u32,\n}\n\nimpl Shape {\n    pub fn area(&self) -> u32 {\n        self.side * self.side\n    }\n}\n";
        let found = deltas("src/s.rs", shape, &shape.replace("Shape", "Square"));
        assert_eq!(found, [("Shape".into(), renamed("Square", "src/s.rs", 1))]);
    }
}
