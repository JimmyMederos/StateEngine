//! Every line that still says a name its file no longer declares, found by
//! reading each indexed file that holds the word and split into code and the
//! prose around it. A line that says the word for something else is counted
//! apart, never mixed in and never dropped without a count.
mod spot;

use super::{
    SymbolRef, WalkBounds, dir_of,
    names::{Change, NameDelta},
    symbol_importers,
    target::{file_by_path, file_symbols, symbols_named, tightest_enclosing},
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{
        Grammar, SymbolKind, find_words, flags, generic, is_module_source, lex, same_family,
        tokens::{MAX_TOKEN_BYTES, split_parts},
    },
    store::{ReadSnapshot, Reader},
};
use crate::search::{Budget, confirm::hit_text};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    time::Instant,
};

/// Lines kept for one name; every line found is still counted.
const MAX_KEPT: usize = 200;
/// Files whose outline is read to name the function around a line.
const MAX_OUTLINED: usize = 64;
/// Lines of one data file worth listing: one shows how the rest say it.
pub(crate) const DATA_ROWS: usize = 2;

/// Where on its line a name stands, in the order an editor needs them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
    Code,
    Comment,
    String,
    Docs,
    Config,
}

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

/// Lines, and the files they are in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Total {
    pub lines: u32,
    pub files: u32,
}

impl Total {
    fn add(&mut self, lines: u32) {
        self.lines = self.lines.saturating_add(lines);
        self.files = self.files.saturating_add(u32::from(lines > 0));
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Leftovers {
    /// Code first, then by path and line.
    pub uses: Vec<Use>,
    pub code: Total,
    pub text: Total,
    /// Lines whose word is another declaration's, or may be.
    pub others: Total,
    /// Every file that may hold the name was read whole.
    pub complete: bool,
}

/// What still says the name `delta` lost, as the files read now.
pub fn leftovers(
    reader: &Reader,
    root: &IndexSourceRoot,
    delta: &NameDelta,
    deadline: Instant,
) -> Result<Leftovers> {
    let snapshot = reader.snapshot()?;
    let judge = Judge::new(&snapshot, root, delta, deadline)?;
    let scan = Scan {
        snapshot: &snapshot,
        root,
        own: &delta.path,
        deadline,
    };
    scan.run(&delta.name, |file, path, bytes| {
        judge.read(file, path, bytes)
    })
}

/// The lines that say a name declared differently now, past its `known` ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mentions {
    /// In comments, strings, docs and data.
    pub text: Total,
    /// In code that is not known to mean this declaration, and as a plain
    /// word anywhere.
    pub others: Total,
    pub complete: bool,
}

/// Count what else says the name of `delta`, declared at `line`: every line
/// outside `known`, the lines by file that use or import it.
pub fn mentions(
    reader: &Reader,
    root: &IndexSourceRoot,
    delta: &NameDelta,
    line: u32,
    known: &BTreeMap<String, BTreeSet<u32>>,
    deadline: Instant,
) -> Result<Mentions> {
    let snapshot = reader.snapshot()?;
    let judge = Judge::new(&snapshot, root, delta, deadline)?;
    let scan = Scan {
        snapshot: &snapshot,
        root,
        own: &delta.path,
        deadline,
    };
    let found = scan.run(&delta.name, |_, path, bytes| {
        let known = |at: u32| known.get(path).is_some_and(|lines| lines.contains(&at));
        let (mut uses, mut others) = each_line(path, bytes, &delta.name, |place, spot, line| {
            place == Place::Code || known(line.number) || judge.means(place, line.of(place), spot)
        });
        let mut declared = path != delta.path;
        uses.retain(|one| {
            let own = !declared && one.place == Place::Code && one.line >= line;
            declared |= own;
            let other = one.place == Place::Code && !own && !known(one.line);
            others = others.saturating_add(u32::from(other));
            one.place != Place::Code && !known(one.line)
        });
        Ok((uses, others))
    })?;
    Ok(Mentions {
        text: found.text,
        others: found.others,
        complete: found.complete,
    })
}

/// What still names a file that is gone from `path`: imports of its module,
/// and its file name in scripts, docs and configuration.
pub fn file_leftovers(
    reader: &Reader,
    root: &IndexSourceRoot,
    path: &str,
    deadline: Instant,
) -> Result<Leftovers> {
    let snapshot = reader.snapshot()?;
    let named = NamedFile::new(&snapshot, path)?;
    let scan = Scan {
        snapshot: &snapshot,
        root,
        own: path,
        deadline,
    };
    // One word of the name finds the files; the whole name is checked there.
    let words = split_words(named.module.unwrap_or(named.stem));
    let word = words.max_by_key(|word| word.len()).unwrap_or_default();
    scan.run(word, |_, path, bytes| Ok((named.read(path, bytes), 0)))
}

/// One bounded read of every indexed file that holds a word.
struct Scan<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    root: &'a IndexSourceRoot,
    /// The changed file, read first.
    own: &'a str,
    deadline: Instant,
}

impl Scan<'_> {
    /// `judge` answers the uses in one file and how many of its lines say the
    /// word for something else.
    fn run(
        &self,
        word: &str,
        judge: impl Fn(i64, &str, &[u8]) -> Result<(Vec<Use>, u32)>,
    ) -> Result<Leftovers> {
        let mut out = Leftovers {
            complete: true,
            ..Leftovers::default()
        };
        let Some(mut files) = holders(self.snapshot, word)? else {
            // The index does not keep this spelling as one word.
            out.complete = false;
            return Ok(out);
        };
        files.sort_unstable_by(|a, b| (a.1 != self.own, &a.1).cmp(&(b.1 != self.own, &b.1)));
        let mut outlined = 0;
        for (file, path) in &files {
            if Instant::now() >= self.deadline {
                out.complete = false;
                break;
            }
            let bytes = match self.root.read_guarded_file(path) {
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
            let (mut uses, others) = judge(*file, path, &bytes)?;
            let code = uses.iter().filter(|one| one.place == Place::Code).count();
            out.others.add(others);
            out.code.add(u32::try_from(code).unwrap_or(u32::MAX));
            out.text
                .add(u32::try_from(uses.len() - code).unwrap_or(u32::MAX));
            // A file whose text turned out to be code keeps every line.
            let settled = uses.iter().all(|one| one.place == Place::Config);
            if settled && data(path) && uses.len() > DATA_ROWS {
                let more = uses.len() - DATA_ROWS;
                uses.truncate(DATA_ROWS);
                if let Some(last) = uses.last_mut() {
                    last.more_in_file = u32::try_from(more).unwrap_or(u32::MAX);
                }
            }
            if code > 0 && outlined < MAX_OUTLINED {
                outlined += 1;
                self.enclose(*file, &mut uses)?;
            }
            out.uses.append(&mut uses);
        }
        out.uses
            .sort_by(|a, b| (a.place, &a.path, a.line).cmp(&(b.place, &b.path, b.line)));
        out.uses.truncate(MAX_KEPT);
        Ok(out)
    }

    /// Name the function or type around each line of code.
    fn enclose(&self, file: i64, uses: &mut [Use]) -> Result<()> {
        let symbols = file_symbols(self.snapshot, file)?;
        for one in uses.iter_mut().filter(|one| one.place == Place::Code) {
            let around = tightest_enclosing(&symbols, one.line);
            one.enclosing = around.map(|symbol| symbol.name.clone());
        }
        Ok(())
    }
}

/// The parts of a file name the index keeps as words.
fn split_words(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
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
    /// The old file's module name, which a moved name is imported by.
    module: Option<&'a str>,
}

impl<'a> Judge<'a> {
    fn new(
        snapshot: &'a ReadSnapshot<'a>,
        root: &'a IndexSourceRoot,
        delta: &'a NameDelta,
        deadline: Instant,
    ) -> Result<Self> {
        let moved = match &delta.change {
            Change::Moved { path, .. } | Change::Renamed { path, .. } => Some(path.as_str()),
            Change::Removed | Change::Redeclared { .. } => None,
        };
        let (same, capped) = symbols_named(snapshot, &delta.name)?;
        let own = |path: &str| path == delta.path || Some(path) == moved;
        // Values and fields are always told apart by the type before them.
        let confusable = !delta.kind.is_member()
            && !delta.private
            && same
                .iter()
                .any(|symbol| !own(&symbol.file.path) && symbol.kind != Some(SymbolKind::Test));
        let bound = match file_by_path(snapshot, &delta.path)? {
            Some(file) if confusable => {
                let left = deadline.saturating_duration_since(Instant::now());
                let budget = Budget::start(left);
                let bounds = WalkBounds::new(Some(&budget));
                let (found, _) = symbol_importers(snapshot, file.id, &delta.name, bounds)?;
                let mut found: HashSet<i64> = found.into_keys().collect();
                found.insert(file.id);
                Some(found)
            }
            None if confusable => Some(HashSet::new()),
            Some(_) | None => None,
        };
        let gone = !matches!(delta.change, Change::Redeclared { .. });
        let free = delta.container.is_none() && spot::Sources::free(delta.kind);
        let sources = match file_by_path(snapshot, &delta.path)? {
            Some(file) if confusable && gone && free && !capped => {
                match holders(snapshot, &delta.name)? {
                    Some(holders) => {
                        // Where a moved name went, it is right.
                        let others: Vec<&SymbolRef> = same
                            .iter()
                            .filter(|one| one.file.path != delta.path)
                            .filter(|one| one.kind.is_some_and(spot::Sources::free))
                            .collect();
                        let holders = holders.into_iter().map(|(file, _)| file).collect();
                        let home = (file.id, delta.path.as_str());
                        spot::Sources::read(
                            (snapshot, root),
                            &delta.name,
                            home,
                            &others,
                            holders,
                            deadline,
                        )?
                    }
                    None => None,
                }
            }
            Some(_) | None => None,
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
            module: match &delta.change {
                Change::Moved { .. } => module_of(&delta.path),
                Change::Removed | Change::Renamed { .. } | Change::Redeclared { .. } => None,
            },
        })
    }

    /// The lines of one file that use the name, and how many others say it.
    fn read(&self, file: i64, path: &str, bytes: &[u8]) -> Result<(Vec<Use>, u32)> {
        // Prose and configuration import nothing, so they are never told
        // apart by what they import.
        let foreign = is_module_source(path)
            && match &self.bound {
                _ if self.delta.private => !self.within(path),
                Some(bound) => !bound.contains(&file),
                None => false,
            };
        let text = decode::text(bytes).unwrap_or_default();
        let sources = self.sources.as_ref();
        let sources = sources.filter(|_| same_family(&self.delta.path, path));
        let reach = match sources {
            Some(sources) => sources.reach(file, path, &text)?,
            None => None,
        };
        let (uses, others) = each_line(path, bytes, &self.delta.name, |place, spot, line| {
            let here = match &reach {
                Some(reach) if place == Place::Code => {
                    let (before, rest) = line.bare.split_at_checked(spot.0).unwrap_or_default();
                    let after = rest.get(self.delta.name.len()..).unwrap_or_default();
                    match reach.meaning(before, after.trim_start()) {
                        spot::Meaning::Lost => true,
                        spot::Meaning::Other => false,
                        spot::Meaning::Unclear => !foreign,
                    }
                }
                Some(_) | None => !foreign,
            };
            here && self.means(place, line.of(place), spot)
                && self
                    .module
                    .is_none_or(|module| !find_words(line.quoted, module, true).is_empty())
        });
        // A moved name is still right wherever it is not imported.
        Ok((uses, if self.module.is_none() { others } else { 0 }))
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
        let near = holder.is_some_and(|holder| !find_words(line, holder, true).is_empty());
        reached && !after.starts_with('(') || (after.starts_with(':') && near)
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

/// The lines of one file that say `name` as a whole word and `keep` accepts
/// at one of its places, and how many it refuses. Binary content has no lines.
fn each_line(
    path: &str,
    bytes: &[u8],
    name: &str,
    keep: impl Fn(Place, (usize, usize), Masks<'_>) -> bool,
) -> (Vec<Use>, u32) {
    let Some(raw) = decode::text(bytes).filter(|raw| !find_words(raw, name, true).is_empty())
    else {
        return (Vec::new(), 0);
    };
    let grammar = Grammar::detect_in(path, &raw);
    let bare = lex::mask_for(grammar, &raw);
    let quoted = lex::mask_comments_for(grammar, &raw);
    let (mut uses, mut others) = (Vec::new(), 0u32);
    let masked = quoted.split('\n').zip(bare.split('\n'));
    for (number, (raw, (quoted, bare))) in raw.split('\n').zip(masked).enumerate() {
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
            _ => Place::Comment,
        };
        let said = find_words(line.of(place), name, true);
        others = others.saturating_add(u32::from(!said.is_empty()));
        if let Some((at, _)) = said.into_iter().find(|spot| keep(place, *spot, line)) {
            others -= 1;
            uses.push(Use {
                path: path.to_owned(),
                line: line.number,
                text: hit_text(raw, at),
                enclosing: None,
                place,
                more_in_file: 0,
            });
        }
    }
    (uses, others)
}

/// How other files spell one that is gone.
struct NamedFile<'a> {
    /// The file name with its extension.
    name: &'a str,
    stem: &'a str,
    /// What an import calls it, for source code.
    module: Option<&'a str>,
    dir: &'a str,
    /// Other files answer to the same module name, so only an import that
    /// names this one's folder too, or stands in it, is surely this one.
    shared: bool,
}

impl<'a> NamedFile<'a> {
    fn new(snapshot: &ReadSnapshot<'_>, path: &'a str) -> Result<Self> {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let module = is_module_source(path).then(|| module_of(path)).flatten();
        let mut shared = false;
        if let Some(module) = module {
            let mut paths = snapshot
                .connection()
                .prepare_cached("SELECT path FROM files WHERE path LIKE '%' || ?1 || '%'")?;
            let mut rows = paths.query([module])?;
            while let Some(row) = rows.next()? {
                let other: String = row.get(0)?;
                shared |= other != path && module_of(&other) == Some(module);
            }
        }
        Ok(Self {
            name,
            stem: name.split('.').next().unwrap_or(name),
            module,
            dir,
            shared,
        })
    }

    fn read(&self, path: &str, bytes: &[u8]) -> Vec<Use> {
        let near = dir_of(path) == self.dir;
        let folder = self.dir.rsplit('/').next().unwrap_or_default();
        let (mut uses, _) = each_line(path, bytes, self.stem, |_, (start, _), line| {
            // The spot is in one of three masks, all as long as the line.
            let rest = line.raw.get(start..).unwrap_or_default();
            rest.starts_with(self.name)
                && (!self.shared
                    || near
                    || folder.is_empty()
                    || !find_words(line.raw, folder, true).is_empty())
        });
        let Some(module) = self.module else {
            return uses;
        };
        let grammar = Grammar::detect(path);
        let (imports, _) = each_line(path, bytes, module, |place, (start, end), line| {
            let text = line.quoted;
            let before = text.get(..start).unwrap_or_default();
            let after = text.get(end..).unwrap_or_default();
            let quoted = place == Place::String
                && before.ends_with('/')
                && after.starts_with(['"', '\'', '.', '/']);
            let coded = place == Place::Code
                && (after.starts_with("::")
                    || before.trim_end().ends_with("mod")
                    || super::touched::imports(grammar, line.raw, line.bare));
            (quoted || coded)
                && (!self.shared || near || !find_words(text, folder, true).is_empty())
        });
        for mut one in imports {
            let says = |word| !find_words(&one.text, word, true).is_empty();
            if ["import", "from", "require", "export"]
                .into_iter()
                .any(says)
            {
                one.place = Place::Code;
            }
            if !uses.iter().any(|known| known.line == one.line) {
                uses.push(one);
            }
        }
        uses
    }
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
    const WRITTEN: [&str; 6] = ["css", "scss", "less", "sass", "latex", "roff"];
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
