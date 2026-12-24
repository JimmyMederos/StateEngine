//! Every line that still says a name its file no longer declares, found by
//! reading each indexed file that holds the word and split into code and the
//! prose around it. A line that says the word for something else is counted
//! apart, never mixed in and never dropped without a count.
mod old;
mod spot;

use super::{
    SymbolRef, WalkBounds, imports_by_name,
    names::{Change, NameDelta},
    symbol_importers,
    target::{file_by_path, file_symbols, symbols_named, tightest_enclosing},
    trace::other_name,
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{
        Grammar, SymbolKind, find_words, flags, generic, is_module_source, lex, same_family,
        tokens::{MAX_TOKEN_BYTES, is_name_char, split_parts},
    },
    store::{ReadSnapshot, Reader},
};
use crate::search::{Budget, confirm::hit_text, ref_lines::said_at};
pub use old::OldImports;
pub use se_types::code::{UsePlace as Place, UseTotal as Total};
use spot::Meaning;
use std::{
    cell::Cell,
    collections::{BTreeSet, HashSet},
    time::Instant,
};

/// Lines kept for one name; every line found is still counted.
const MAX_KEPT: usize = 200;
/// Lines shown of those that only say the word, and of a common one at all.
const NEAR: usize = 5;
/// The lines past which half the project says a member's name.
const COMMON: u32 = 100;
/// Files whose outline is read to name the function around a line.
const MAX_OUTLINED: usize = 64;
/// Lines of one data file worth listing: one shows how the rest say it.
pub(crate) const DATA_ROWS: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Use {
    pub path: String,
    pub line: u32,
    pub text: String,
    pub enclosing: Option<String>,
    pub place: Place,
    /// Further lines of this file that say the name, counted but not kept.
    pub more_in_file: u32,
}

fn add(total: &mut Total, lines: u32) {
    total.lines = total.lines.saturating_add(lines);
    total.files = total.files.saturating_add(u32::from(lines > 0));
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Leftovers {
    /// Code first, then the nearest: the file itself, those that import it.
    pub uses: Vec<Use>,
    pub code: Total,
    pub text: Total,
    /// Every further line that says the word, whatever it means there.
    pub others: Total,
    /// The nearest of those: in the file itself, then where it is imported.
    pub near: Vec<Use>,
    /// Files that import the old file without a line of code in `uses`.
    pub importers: Vec<String>,
    /// Every file that may hold the name was read whole.
    pub complete: bool,
}

/// What still says the name `delta` lost, as the files read now. `old` keeps
/// what imports its file for the next name of the same one.
pub fn leftovers(
    reader: &Reader,
    root: &IndexSourceRoot,
    delta: &NameDelta,
    old: &mut OldImports,
    deadline: Instant,
) -> Result<Leftovers> {
    if old.path != delta.path {
        *old = OldImports::read(reader, root, &delta.path)?;
    }
    let snapshot = reader.snapshot()?;
    let judge = Judge::new(&snapshot, root, (delta, old), deadline)?;
    let mut importers = old.importers(delta);
    let mut out = Leftovers {
        // What else it may be written as is not looked for.
        complete: other_name(&delta.path, &delta.name).is_none(),
        ..Leftovers::default()
    };
    let Some(mut files) = holders(&snapshot, &delta.name)? else {
        // The index does not keep this spelling as one word.
        out.complete = false;
        return Ok(out);
    };
    if delta.alias.as_ref() == Some(&delta.name) {
        // `default` is every file's word; those who import this one are known.
        files.clear();
    }
    // The changed file first, then those that import it.
    let far = |(id, path): &(i64, String)| (*path != delta.path, !old.files.contains_key(id));
    files.sort_unstable_by(|a, b| (far(a), &a.1).cmp(&(far(b), &b.1)));
    let (mut outlined, mut near) = (0, Vec::new());
    for (file, path) in &files {
        if Instant::now() >= deadline {
            out.complete = false;
            break;
        }
        let bytes = match root.read_guarded_file(path) {
            Ok(GuardedRead::Source(source)) => {
                out.complete &= !source.prefix_only;
                source.bytes
            }
            // Gone since it was indexed: it says nothing any more.
            Ok(GuardedRead::Absent) => continue,
            Ok(GuardedRead::Denied | GuardedRead::Refused) | Err(_) => {
                out.complete = false;
                continue;
            }
        };
        let (said, others) = judge.read(*file, path, &bytes)?;
        let lost = |(meant, _): &(Meaning, Use)| *meant == Meaning::Lost;
        let (uses, rest): (Vec<_>, Vec<_>) = said.into_iter().partition(lost);
        let mut uses: Vec<Use> = uses.into_iter().map(|(_, one)| one).collect();
        let code = uses.iter().filter(|one| one.place == Place::Code).count();
        let lines = |lines: usize| u32::try_from(lines).unwrap_or(u32::MAX);
        if judge.moved != Some(path) {
            add(&mut out.others, others);
            near.extend(rest);
            near.sort_by_key(|(meant, _)| *meant);
            near.truncate(NEAR);
        }
        add(&mut out.code, lines(code));
        add(&mut out.text, lines(uses.len() - code));
        // A file whose text turned out to be code keeps every line.
        let settled = uses.iter().all(|one| one.place == Place::Config);
        if settled && data(path) && uses.len() > DATA_ROWS {
            let more = uses.len() - DATA_ROWS;
            uses.truncate(DATA_ROWS);
            if let Some(last) = uses.last_mut() {
                last.more_in_file = lines(more);
            }
        }
        if code > 0 {
            importers.remove(path.as_str());
        }
        if code > 0 && outlined < MAX_OUTLINED {
            outlined += 1;
            let symbols = file_symbols(&snapshot, *file)?;
            for one in uses.iter_mut().filter(|one| one.place == Place::Code) {
                let around = tightest_enclosing(&symbols, one.line);
                one.enclosing = around.map(|symbol| symbol.name.clone());
            }
        }
        out.uses.append(&mut uses);
    }
    out.uses.sort_by_key(|one| one.place);
    out.uses.truncate(MAX_KEPT);
    let lines = out.code.lines.max(out.text.lines).max(out.others.lines);
    if delta.container.is_some() && lines > COMMON {
        // No telling whose they all are: a few of both kinds, the nearest.
        out.uses.truncate(NEAR - 2);
        near.truncate(NEAR - out.uses.len());
    }
    // The number says enough of lines that rightly say a moved name.
    near.retain(|(meant, _)| judge.moved.is_none() || *meant == Meaning::Unclear);
    out.importers = importers.into_iter().map(str::to_owned).collect();
    out.near = near.into_iter().map(|(_, one)| one).collect();
    Ok(out)
}

/// `(id, path)` of every indexed file that holds `name`, or may because its
/// word list was cut short, or `None` when the index cannot say.
fn holders(snapshot: &ReadSnapshot<'_>, name: &str) -> Result<Option<Vec<(i64, String)>>> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    if name.is_empty() || name.len() > MAX_TOKEN_BYTES || !name.chars().all(word) {
        return Ok(None);
    }
    let mut holders = match snapshot.token_id(&name.to_lowercase())? {
        Some(token) => snapshot.read_postings(token)?,
        None => Vec::new(),
    }
    .into_iter()
    .map(|(file, _)| file)
    .collect::<BTreeSet<i64>>();
    let mut cut = snapshot
        .connection()
        .prepare_cached("SELECT id FROM files WHERE flags & ?1 <> 0")?;
    for file in cut.query_map([flags::TRUNCATED | flags::EXTRACT_FAILED], |row| row.get(0))? {
        holders.insert(file?);
    }
    let mut path_of = snapshot
        .connection()
        .prepare_cached("SELECT path FROM files WHERE id=?1")?;
    let files = holders.into_iter();
    files
        .map(|file| Ok((file, path_of.query_row([file], |row| row.get(0))?)))
        .collect::<Result<_>>()
        .map(Some)
}

/// Tells a line that uses the lost name from one that uses the same word.
struct Judge<'a> {
    delta: &'a NameDelta,
    /// Files that import the name from the file that lost it, when another
    /// declaration of the same name exists to be confused with.
    bound: Option<HashSet<i64>>,
    /// Where the name and the others like it can be had from, to tell them
    /// apart by line. A call through a re-export that already says the new
    /// name reaches neither, and is stale all the same.
    sources: Option<spot::Sources<'a>>,
    /// The word is no plain English word, so prose that says it means it.
    distinct: bool,
    rust: bool,
    /// Where a moved name went.
    moved: Option<&'a str>,
}

impl<'a> Judge<'a> {
    fn new(
        snapshot: &'a ReadSnapshot<'a>,
        root: &'a IndexSourceRoot,
        (delta, old): (&'a NameDelta, &'a OldImports),
        deadline: Instant,
    ) -> Result<Self> {
        let went = match &delta.change {
            Change::Moved { path, .. } | Change::Renamed { path, .. } => Some(path.as_str()),
            Change::Removed => None,
        };
        let (same, capped) = symbols_named(snapshot, &delta.name)?;
        let own = |path: &str| path == delta.path || Some(path) == went;
        // Values and fields are always told apart by the type before them.
        let confusable = !delta.kind.is_member()
            && !delta.private
            && same
                .iter()
                .any(|symbol| !own(&symbol.file.path) && symbol.kind != Some(SymbolKind::Test));
        let file = file_by_path(snapshot, &delta.path)?.filter(|_| confusable);
        let bound = match &file {
            Some(file) => {
                let left = deadline.saturating_duration_since(Instant::now());
                let budget = Budget::start(left);
                let bounds = WalkBounds::new(Some(&budget));
                let (found, _) = symbol_importers(snapshot, file.id, &delta.name, bounds)?;
                let mut found: HashSet<i64> = found.into_keys().collect();
                found.insert(file.id);
                Some(found)
            }
            None => confusable.then(|| old.files.keys().copied().collect()),
        };
        let moved = went.filter(|_| matches!(delta.change, Change::Moved { .. }));
        let free = delta.container.is_none() && spot::Sources::free(delta.kind);
        let held = if (confusable || moved.is_some()) && free && !capped {
            holders(snapshot, &delta.name)?
        } else {
            None
        };
        let sources = match held {
            Some(holders) => {
                // Where a moved name went, it is right.
                let others: Vec<&SymbolRef> = same
                    .iter()
                    .filter(|one| one.file.path != delta.path)
                    .filter(|one| one.kind.is_some_and(spot::Sources::free))
                    .collect();
                spot::Sources::read(
                    (snapshot, root),
                    &delta.name,
                    old,
                    &others,
                    holders.into_iter().map(|(file, _)| file).collect(),
                    deadline,
                )?
            }
            None => None,
        };
        let first = delta.name.chars().next();
        let parts = split_parts(&delta.name).len();
        Ok(Self {
            delta,
            bound,
            sources,
            distinct: parts > 1
                || delta.name.contains('_')
                || first.is_some_and(char::is_uppercase),
            rust: Grammar::detect(&delta.path) == Grammar::Rust,
            moved,
        })
    }

    /// The lines of one file that use the name, and the others that say it.
    fn read(&self, file: i64, path: &str, bytes: &[u8]) -> Result<(Vec<(Meaning, Use)>, u32)> {
        // Prose and configuration import nothing, so they are never told
        // apart by what they import.
        let foreign = is_module_source(path)
            && match &self.bound {
                _ if self.delta.private => !self.within(path),
                Some(bound) => !bound.contains(&file),
                None => false,
            };
        let text = decode::text(bytes).unwrap_or_default();
        // No import brings a private name to a file outside its module.
        let closed = foreign && self.delta.private;
        let sources = self.sources.as_ref().filter(|_| !closed);
        let sources = sources.filter(|_| same_family(&self.delta.path, path));
        let reach = match sources {
            Some(sources) => sources.reach(file, path, &text)?,
            None => None,
        };
        let listed = Cell::new(false);
        // Whether a line says the old module, looked up once a line: generated
        // data says a name a million times in one.
        let module = module_of(&self.delta.path).unwrap_or_default();
        let known = Cell::new((0, false));
        Ok(each_line(path, bytes, self.delta, |place, spot, line| {
            let reach = reach.as_ref().filter(|_| place == Place::Code);
            let meaning = reach.map(|reach| {
                let (before, rest) = line.bare.split_at_checked(spot.0).unwrap_or_default();
                let after = rest.get(self.delta.name.len()..).unwrap_or_default();
                reach.meaning(before, after.trim_start())
            });
            let other = |known| known == Meaning::Other || known == Meaning::Unclear && foreign;
            if other(meaning.unwrap_or(Meaning::Unclear)) {
                return Meaning::Other;
            }
            let stale = |to| {
                if known.get().0 != line.number {
                    let named = !find_words(line.quoted, module, true).is_empty();
                    known.set((line.number, named));
                }
                let named = known.get().1;
                // A moved name is still right wherever it is not imported.
                if place != Place::Code || self.delta.container.is_some() {
                    return named && path != to;
                }
                // One line where the import does not name its module beside it.
                meaning.is_some_and(|known| known == Meaning::Lost || named)
                    && (!listed.replace(true) || named)
            };
            // Where a name comes by an import, no other line needs the old file.
            let settled = place != Place::Code || imports_by_name(path);
            match self.means(place, line.of(place), spot) && self.moved.is_none_or(stale) {
                true => Meaning::Lost,
                false if self.moved.is_some() && settled => Meaning::Other,
                false => Meaning::Unclear,
            }
        }))
    }

    /// Whether `path` is in the module that declared the name, which in Rust
    /// goes on in the files below it.
    fn within(&self, path: &str) -> bool {
        let own = self.delta.path.as_str();
        let below = own.strip_suffix(".rs").map(|stem| {
            let root = ["mod", "lib", "main"].iter().find_map(|root| {
                let dir = stem.strip_suffix(root)?;
                (dir.is_empty() || dir.ends_with('/')).then_some(dir)
            });
            root.map_or_else(|| format!("{stem}/"), str::to_owned)
        });
        path == own || below.is_some_and(|below| path.starts_with(&below))
    }

    /// Whether the word at `spot` can be the lost name rather than another
    /// thing called the same.
    fn means(&self, place: Place, line: &str, (start, end): (usize, usize)) -> bool {
        let before = line.get(..start).unwrap_or_default().trim_end();
        let after = line.get(end..).unwrap_or_default().trim_start();
        let member = before.ends_with('.') || before.ends_with("?.");
        let scoped = before.ends_with("::");
        if self.delta.kind.is_member() {
            return self.means_member(line, before, after, member || scoped);
        }
        if place != Place::Code {
            // A plain word in prose is a word; written as code it is the name.
            return self.distinct
                || member
                || scoped
                || before.ends_with('`')
                || after.starts_with(['(', '`'])
                || after.starts_with("::");
        }
        if declares(before, after) {
            return false;
        }
        match self.delta.kind {
            // Rust calls a method on something and a function on nothing.
            SymbolKind::Method if self.rust => scoped || member && after.starts_with(['(', ':']),
            SymbolKind::Function if self.rust => !member,
            // What stands on its own is no attribute of an object.
            _ if self.delta.container.is_none() => {
                let object = before.trim_end_matches(['?', '.']);
                let own = ["self", "this", "cls"].iter().any(|own| {
                    let rest = object.strip_suffix(own);
                    rest.is_some_and(|rest| !rest.ends_with(|c: char| c.is_alphanumeric()))
                });
                !(member && own)
            }
            _ => true,
        }
    }

    /// An enum value or field, known by the type written before it, or as a
    /// field by the dot before or the colon after it.
    fn means_member(&self, line: &str, before: &str, after: &str, reached: bool) -> bool {
        let holder = self.delta.container.as_deref();
        let named = holder.is_some_and(|holder| {
            let before = before.trim_end_matches(['.', ':']);
            before.ends_with(holder) || before.ends_with("Self") || before.ends_with("self")
        });
        if self.delta.kind == SymbolKind::Variant {
            return reached && named;
        }
        let near = |holder: &str| !find_words(line, holder, true).is_empty();
        reached && !after.starts_with('(') || after.starts_with(':') && holder.is_some_and(near)
    }
}

/// Whether the code before a name declares it. For a lost name that is another
/// declaration, as its own is gone. An import's `type` declares nothing, and
/// `let Name { .. }` takes a value apart.
pub(crate) fn declares(before: &str, after: &str) -> bool {
    const WORDS: &str = "fn def mod function func fun class struct enum interface trait type \
                         const static let var val";
    let word = before.split_whitespace().next_back().unwrap_or_default();
    let pattern = ["let", "var", "val", "const"].contains(&word)
        && (after.starts_with(['{', '(']) || after.starts_with("::"));
    WORDS.split(' ').any(|known| known == word) && !pattern && !before.contains(['{', ',', '='])
}

/// One line as written, without comments, and without comments and strings.
#[derive(Clone, Copy)]
struct Masks<'l> {
    number: u32,
    raw: &'l str,
    quoted: &'l str,
    bare: &'l str,
}

impl<'l> Masks<'l> {
    fn of(self, place: Place) -> &'l str {
        match place {
            Place::Code => self.bare,
            Place::String => self.quoted,
            Place::Comment | Place::Docs | Place::Config => self.raw,
        }
    }
}

/// The lines of one file that say the lost name as a whole word, with what
/// `meaning` makes of them, and how many do not mean it; only the first of
/// those are given. Binary content has no lines.
fn each_line(
    path: &str,
    bytes: &[u8],
    delta: &NameDelta,
    meaning: impl Fn(Place, (usize, usize), Masks<'_>) -> Meaning,
) -> (Vec<(Meaning, Use)>, u32) {
    let name = delta.name.as_str();
    let says =
        |raw: &str| !find_words(raw, name, true).is_empty() || with_dollar(raw, name).is_some();
    let Some(raw) = decode::text(bytes).filter(|raw| says(raw)) else {
        return (Vec::new(), 0);
    };
    let grammar = Grammar::detect_in(path, &raw);
    let bare = lex::mask_for(grammar, &raw);
    let quoted = lex::mask_comments_for(grammar, &raw);
    let (mut out, mut others) = (Vec::new(), 0u32);
    let masked = quoted.split('\n').zip(bare.split('\n'));
    let lines = raw.split('\n').zip(masked).enumerate();
    for (number, (raw, (quoted, bare))) in lines.filter(|(_, (raw, _))| raw.contains(name)) {
        let line = Masks {
            number: u32::try_from(number + 1).unwrap_or(u32::MAX),
            raw,
            quoted,
            bare,
        };
        let place = match grammar {
            Grammar::Markdown => Place::Docs,
            Grammar::Text if prose(path) => Place::Docs,
            Grammar::Listed(spec) if spec.role == generic::Role::Data => Place::Config,
            _ if records(grammar, path) => Place::Config,
            _ if !find_words(bare, name, true).is_empty() => Place::Code,
            _ if !find_words(quoted, name, true).is_empty() => Place::String,
            _ if with_dollar(quoted, name).is_some() => Place::String,
            _ => Place::Comment,
        };
        let spots = said_at(line.of(place), name, delta.kind.is_member());
        let said = spots.iter().map(|at| (meaning(place, *at, line), at.0));
        let value = || with_dollar(raw, name).map(|at| (Meaning::Unclear, at));
        let Some((meant, at)) = said.min().or_else(value) else {
            continue;
        };
        others = others.saturating_add(u32::from(meant != Meaning::Lost));
        if meant == Meaning::Lost || others as usize <= NEAR {
            let one = Use {
                path: path.to_owned(),
                line: line.number,
                text: hit_text(raw, at),
                enclosing: None,
                place,
                more_in_file: 0,
            };
            out.push((meant, one));
        }
    }
    (out, others)
}

/// Where a line says `$name`, which is `name` in the strings of Kotlin, Dart
/// and shells and a name of its own in JavaScript.
fn with_dollar(line: &str, name: &str) -> Option<usize> {
    let named = format!("${name}");
    let mut places = line.match_indices(&named).map(|(at, _)| at);
    let ends = |at: &usize| {
        let rest = line.get(at + named.len()..).unwrap_or_default();
        !rest.starts_with(is_name_char)
    };
    places.find(ends).map(|at| at + 1)
}

/// A file's module name as an import spells it.
pub(super) fn module_of(path: &str) -> Option<&str> {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = name.split('.').next().filter(|stem| !stem.is_empty())?;
    if matches!(stem, "mod" | "lib" | "index" | "__init__" | "main") {
        return dir.rsplit('/').next().filter(|name| !name.is_empty());
    }
    Some(stem)
}

/// A file of data or settings, which may say one name on every line.
pub(crate) fn data(path: &str) -> bool {
    records(Grammar::detect(path), path)
}

/// Whether a file in `grammar` holds records or settings. Styles and typeset
/// documents call nothing either, but people write them line by line.
fn records(grammar: Grammar, path: &str) -> bool {
    const WRITTEN: [&str; 5] = ["css", "scss", "less", "sass", "latex"];
    const ENDINGS: &str = "csv tsv psv lock jsonl ndjson geojson har snap svg po pot xliff";
    match grammar {
        Grammar::Json | Grammar::Toml | Grammar::Yaml => true,
        Grammar::Listed(spec) => spec.role == generic::Role::Data && !WRITTEN.contains(&spec.tag),
        Grammar::Text => {
            let name = path.rsplit('/').next().unwrap_or(path);
            let mut known = ENDINGS.split_whitespace();
            name.rsplit_once('.')
                .is_some_and(|(_, kind)| known.any(|known| known.eq_ignore_ascii_case(kind)))
        }
        _ => false,
    }
}

/// A plain-text file people read, rather than code in a language that has no
/// grammar here.
fn prose(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').is_none_or(|(_, kind)| {
        let kind = kind.to_ascii_lowercase();
        matches!(
            kind.as_str(),
            "txt" | "rst" | "adoc" | "org" | "tex" | "log"
        )
    })
}
