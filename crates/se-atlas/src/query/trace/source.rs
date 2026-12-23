//! Files one trace reads: each once, through custody, with comments and
//! strings masked, beside the declarations the index holds for it. Reads run
//! on a few threads; the store is only ever read by the caller's. Nothing
//! outlives the query, so nothing here can go stale.
use super::{
    defs::test_file,
    names::renames,
    text::{byte_at, byte_before, close_of, ident_byte, skip_ws, word_end},
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{Grammar, SymbolKind, display_name, lex},
    store::ReadSnapshot,
};
use crate::search::Budget;
use std::{
    cell::OnceCell,
    collections::HashMap,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

/// Files one trace reads at most.
pub(super) const MAX_FILES: usize = 4_000;
/// Source bytes one trace reads at most.
const MAX_BYTES: usize = 96 << 20;
const MAX_READERS: usize = 8;
/// Fewer files than this are read without another thread.
const FILES_PER_READER: usize = 4;

/// One declaration of a read file, as the index holds it.
#[derive(Clone, Debug)]
pub(super) struct FileSymbol {
    pub id: i64,
    pub parent: Option<i64>,
    pub name: String,
    pub kind: SymbolKind,
    pub line: u32,
    pub end_line: u32,
}

impl FileSymbol {
    fn spans(&self, line: u32) -> bool {
        self.line <= line && line <= self.end_line
    }
}

pub(super) struct Source {
    pub id: i64,
    pub path: Rc<str>,
    pub grammar: Grammar,
    /// A test file, whose own helpers no other package can call.
    pub test: bool,
    pub symbols: Vec<FileSymbol>,
    text: Text,
}

/// What a reader thread brings back.
struct Text {
    raw: String,
    language: Grammar,
    /// The language whose rules its code follows: a component file's is that
    /// of its script.
    grammar: Grammar,
    /// Worked out when something first needs it: most files that hold a
    /// common word hold no call of it.
    code: OnceCell<Coded>,
    /// Names looked for and not in it as a call would write them.
    absent: Vec<String>,
    /// The bytes are not the revision the index took its lines from.
    moved: bool,
    partial: bool,
}

/// Whether code, comments and strings blank, uses a name in a way that
/// matters to who asks.
pub(super) type Used<'a> = dyn Fn(Grammar, &str, &str) -> bool + Sync + 'a;

/// A file's text as code.
struct Coded {
    /// Comments and strings blank.
    masked: String,
    /// Byte offset of each line's start.
    starts: Vec<usize>,
    /// Import and re-export statements, whose names are not uses.
    imports: Vec<(usize, usize)>,
}

impl Text {
    fn new(path: &str, raw: String) -> Self {
        let language = Grammar::detect_in(path, &raw);
        Self {
            raw,
            language,
            grammar: language.base(),
            code: OnceCell::new(),
            absent: Vec::new(),
            moved: false,
            partial: false,
        }
    }

    fn code(&self) -> &Coded {
        self.code.get_or_init(|| {
            let masked = lex::mask_for(self.language, &self.raw);
            let mut starts = vec![0];
            starts.extend(masked.match_indices('\n').map(|(at, _)| at + 1));
            let imports = import_spans(self.grammar, &masked, &starts);
            Coded {
                masked,
                starts,
                imports,
            }
        })
    }

    /// The names of `names` it does not use as `used` asks. Its code is ready
    /// afterwards unless none of them is even written in it.
    fn look_for(&mut self, names: Vec<String>, used: &Used<'_>) -> Vec<String> {
        if names.is_empty() {
            self.code();
        }
        let written = |name: &String| mentions(self.grammar, &self.raw, name);
        let (written, absent): (Vec<_>, Vec<_>) = names.into_iter().partition(written);
        self.absent = absent;
        let idle = |name: &String| !used(self.grammar, &self.code().masked, name);
        let mut unused: Vec<String> = written.into_iter().filter(idle).collect();
        unused.extend(self.absent.iter().cloned());
        unused
    }

    fn may_hold(&self, name: &str) -> bool {
        !self.absent.iter().any(|absent| absent == name)
    }
}

/// Whether the text has `name` where a call, a value or a rename could stand,
/// comments and strings not told apart.
fn mentions(grammar: Grammar, raw: &str, name: &str) -> bool {
    const JOINS: &str = "and as else for if in instanceof is not or satisfies";
    let known = matches!(
        grammar,
        Grammar::Rust | Grammar::Python | Grammar::TypeScript | Grammar::JavaScript
    );
    raw.match_indices(name).any(|(at, _)| {
        let end = at + name.len();
        if ident_byte(byte_before(raw, at)) || ident_byte(byte_at(raw, end)) {
            return false;
        }
        if !known || byte_before(raw, at) == b'<' {
            return true;
        }
        let next = skip_ws(raw, end);
        let word = raw.get(next..word_end(raw, next)).unwrap_or("");
        let broken = raw.get(end..next).is_some_and(|gap| gap.contains('\n'));
        match byte_at(raw, next) {
            _ if broken => true,
            b'=' | b'"' | b'\'' | b'{' | b'-' => false,
            b':' => byte_at(raw, next + 1) == b':',
            _ => word.is_empty() || JOINS.split(' ').any(|join| join == word),
        }
    })
}

/// How the files a trace asked for were met.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reads {
    pub read: usize,
    pub unreadable: usize,
    /// Edited since the index took their declarations' lines.
    pub moved: usize,
    /// Larger than the read limit, so only their start was read.
    pub partly: usize,
    /// Left unread by the file or byte cap.
    pub unread: usize,
}

impl Source {
    pub fn masked(&self) -> &str {
        &self.text.code().masked
    }

    /// The 1-based line holding byte `at`.
    pub fn line_of(&self, at: usize) -> u32 {
        let index = self
            .text
            .code()
            .starts
            .partition_point(|start| *start <= at);
        u32::try_from(index.max(1)).unwrap_or(u32::MAX)
    }

    /// The bytes of lines `first..=last`.
    pub fn range(&self, first: u32, last: u32) -> (usize, usize) {
        let start = self.start_of(first);
        let end = match self.text.code().starts.get(last as usize) {
            Some(next) => *next,
            None => self.masked().len(),
        };
        (start, end.max(start))
    }

    pub fn start_of(&self, line: u32) -> usize {
        let index = (line as usize).saturating_sub(1);
        let starts = &self.text.code().starts;
        starts.get(index).copied().unwrap_or(self.masked().len())
    }

    /// A line as written.
    pub fn line(&self, line: u32) -> &str {
        let (start, end) = self.range(line, line);
        self.text.raw.get(start..end).unwrap_or("").trim_end()
    }

    pub fn in_import(&self, at: usize) -> bool {
        let spans = &self.text.code().imports;
        let index = spans.partition_point(|(start, _)| *start <= at);
        index
            .checked_sub(1)
            .and_then(|index| spans.get(index))
            .is_some_and(|(_, end)| at < *end)
    }

    /// Where every import statement starts, and its text with comments and
    /// strings blank.
    pub fn imports(&self) -> impl Iterator<Item = (usize, &str)> {
        let text = self.text.code();
        text.imports
            .iter()
            .filter_map(|&(start, end)| Some((start, text.masked.get(start..end)?)))
    }

    /// The text as it is on disk.
    pub fn raw(&self) -> &str {
        &self.text.raw
    }

    /// Whether the file holds a `mod name { .. }` or `namespace` block.
    pub fn has_inline(&self, name: &str) -> bool {
        self.symbols.iter().any(|symbol| {
            matches!(symbol.kind, SymbolKind::Module | SymbolKind::Namespace)
                && symbol.name == name
                && symbol.end_line > symbol.line
        })
    }

    /// The inline `mod name { .. }` blocks around `line`, outermost first,
    /// each with the line it starts on.
    pub fn inline_modules(&self, line: u32) -> Vec<(&str, u32)> {
        let mut around: Vec<_> = self
            .symbols
            .iter()
            .filter(|symbol| symbol.kind == SymbolKind::Module)
            .filter(|symbol| symbol.end_line > symbol.line && symbol.spans(line))
            .collect();
        around.sort_by_key(|symbol| std::cmp::Reverse(symbol.end_line - symbol.line));
        let named = around
            .iter()
            .map(|symbol| (symbol.name.as_str(), symbol.line));
        named.collect()
    }

    pub fn symbol(&self, id: i64) -> Option<&FileSymbol> {
        self.symbols.iter().find(|symbol| symbol.id == id)
    }

    /// The declaration whose code runs at `line`: the innermost function, or
    /// the innermost constant or type when no function holds it.
    pub fn enclosing(&self, line: u32) -> Option<&FileSymbol> {
        let innermost = |keep: fn(SymbolKind) -> bool| {
            self.symbols
                .iter()
                .filter(|symbol| keep(symbol.kind) && symbol.spans(line))
                .min_by_key(|symbol| (symbol.end_line - symbol.line, std::cmp::Reverse(symbol.id)))
        };
        innermost(runs).or_else(|| innermost(holds))
    }

    /// Whether `name` is what a declaration on `line` declares. The key in
    /// `{ load: load() }` shares its line with the call it is given.
    pub fn declares(&self, name: &str, line: u32) -> bool {
        self.symbols
            .iter()
            .any(|symbol| symbol.line == line && symbol.name == name && !symbol.kind.is_member())
    }
}

/// Kinds whose body is code that runs when they are called.
pub(super) fn runs(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function | SymbolKind::Method | SymbolKind::Test | SymbolKind::Macro
    )
}

/// Kinds a call can sit in outside any function.
fn holds(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Const | SymbolKind::Variable | SymbolKind::Class | SymbolKind::Struct
    )
}

/// Every file this trace has read.
pub(super) struct Sources<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    root: &'a IndexSourceRoot,
    budget: &'a Budget,
    known: HashMap<i64, Slot>,
    bytes: usize,
    pub reads: Reads,
}

/// What is known of one file so far.
enum Slot {
    Unread,
    /// Read; its symbols are fetched when something in it matters.
    Text(Box<Fresh>),
    Whole(Rc<Source>),
}

/// A read file before its symbols are fetched.
struct Fresh {
    path: String,
    test: bool,
    text: Text,
}

/// One file as the index knows it.
struct Wanted {
    id: i64,
    names: Vec<String>,
    path: String,
    flags: Option<u32>,
    hash: Option<Vec<u8>>,
}

impl<'a> Sources<'a> {
    pub fn new(
        snapshot: &'a ReadSnapshot<'a>,
        root: &'a IndexSourceRoot,
        budget: &'a Budget,
    ) -> Self {
        Self {
            snapshot,
            root,
            budget,
            known: HashMap::new(),
            bytes: 0,
            reads: Reads::default(),
        }
    }

    pub fn expired(&self) -> bool {
        self.budget.expired()
    }

    /// The file, or `None` when it could not be read.
    pub fn get(&mut self, file: i64) -> Result<Option<Rc<Source>>> {
        if !self.known.contains_key(&file) {
            self.load(&[file])?;
        }
        let read = match self.known.get(&file) {
            Some(Slot::Whole(source)) => return Ok(Some(Rc::clone(source))),
            Some(Slot::Text(_)) => self.known.remove(&file),
            Some(Slot::Unread) | None => None,
        };
        let Some(Slot::Text(read)) = read else {
            return Ok(None);
        };
        let Fresh { path, test, text } = *read;
        let source = Rc::new(Source {
            id: file,
            grammar: text.grammar,
            path: Rc::from(path),
            test,
            symbols: self.symbols(file)?,
            text,
        });
        self.known.insert(file, Slot::Whole(Rc::clone(&source)));
        Ok(Some(source))
    }

    /// A read file's language and text, at no look at its symbols.
    fn text(&self, file: i64) -> Option<(&str, &Text)> {
        match self.known.get(&file) {
            Some(Slot::Text(read)) => Some((&read.path, &read.text)),
            Some(Slot::Whole(source)) => Some((&source.path, &source.text)),
            Some(Slot::Unread) | None => None,
        }
    }

    /// Whether a file read earlier uses `name` as `used` asks.
    pub fn holds(&self, file: i64, name: &str, used: &Used<'_>) -> bool {
        self.text(file).is_some_and(|(_, text)| {
            text.may_hold(name) && used(text.grammar, &text.code().masked, name)
        })
    }

    /// The other names the file's imports give `name`, and whether it passes
    /// each on.
    pub fn renamed(&self, file: i64, name: &str) -> Vec<(String, bool)> {
        let Some((path, text)) = self.text(file).filter(|(_, text)| text.may_hold(name)) else {
            return Vec::new();
        };
        let (grammar, text) = (text.grammar, text.code());
        let statements = text
            .imports
            .iter()
            .filter_map(|&(start, end)| text.masked.get(start..end));
        statements
            .filter(|statement| statement.contains(name))
            .flat_map(|statement| renames(grammar, path, statement, name))
            .collect()
    }

    pub fn is_known(&self, file: i64) -> bool {
        self.known.contains_key(&file)
    }

    /// Read every file of `files` not read yet, a few at once. Files past
    /// the deadline or a cap stay unread and are counted.
    pub fn load(&mut self, files: &[i64]) -> Result<()> {
        let files = files.iter().map(|file| (*file, Vec::new()));
        self.load_for(files, &|_, _, _| true).map(|_| ())
    }

    /// The same for files read only for the names beside each. For each file
    /// read now, those of its names it does not use as `used` asks.
    pub fn load_for(
        &mut self,
        files: impl Iterator<Item = (i64, Vec<String>)>,
        used: &Used<'_>,
    ) -> Result<HashMap<i64, Vec<String>>> {
        let mut wanted = Vec::new();
        for (file, names) in files {
            if self.known.contains_key(&file) {
                continue;
            }
            self.known.insert(file, Slot::Unread);
            if self.known.len() > MAX_FILES || self.bytes >= MAX_BYTES || self.budget.expired() {
                self.reads.unread += 1;
                continue;
            }
            let row = self
                .snapshot
                .connection()
                .prepare_cached("SELECT path, hash, flags FROM files WHERE id=?1")?
                .query_row([file], |row| {
                    Ok(Wanted {
                        id: file,
                        names,
                        path: row.get(0)?,
                        hash: row.get(1)?,
                        flags: row.get(2)?,
                    })
                })?;
            wanted.push(row);
        }
        let texts = read_all(self.root, &wanted, used, self.budget);
        let mut unused = HashMap::new();
        for (wanted, text) in wanted.into_iter().zip(texts) {
            let text = match text {
                Fetched::Text(text, idle) => {
                    unused.insert(wanted.id, idle);
                    text
                }
                Fetched::Unreadable => {
                    self.reads.unreadable += 1;
                    continue;
                }
                Fetched::OutOfTime => {
                    self.reads.unread += 1;
                    continue;
                }
            };
            self.reads.read += 1;
            self.reads.moved += usize::from(text.moved);
            self.reads.partly += usize::from(text.partial);
            self.bytes += text.raw.len();
            let read = Box::new(Fresh {
                test: test_file(wanted.flags, &wanted.path),
                path: wanted.path,
                text,
            });
            self.known.insert(wanted.id, Slot::Text(read));
        }
        Ok(unused)
    }

    fn symbols(&self, file: i64) -> Result<Vec<FileSymbol>> {
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT s.id, s.parent, v.tok, s.sig, s.kind, s.line, s.end_line
             FROM sym s JOIN vocab v ON v.id = s.name
             WHERE s.file=?1 AND s.line IS NOT NULL AND s.end_line IS NOT NULL
               AND COALESCE(s.accuracy, 0) < 16
             ORDER BY s.line, s.id",
        )?;
        let rows = select.query_map([file], |row| {
            let (lower, sig): (String, Option<String>) = (row.get(2)?, row.get(3)?);
            let kind: Option<i64> = row.get(4)?;
            Ok(FileSymbol {
                id: row.get(0)?,
                parent: row.get(1)?,
                name: display_name(sig.as_deref(), &lower),
                kind: kind
                    .and_then(SymbolKind::from_code)
                    .unwrap_or(SymbolKind::Item),
                line: row.get(5)?,
                end_line: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

enum Fetched {
    /// With the names asked about that it does not use.
    Text(Text, Vec<String>),
    Unreadable,
    OutOfTime,
}

/// Read `wanted` in order, on up to [`MAX_READERS`] threads.
fn read_all(
    root: &IndexSourceRoot,
    wanted: &[Wanted],
    used: &Used<'_>,
    budget: &Budget,
) -> Vec<Fetched> {
    let readers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_READERS)
        .min(wanted.len().div_ceil(FILES_PER_READER));
    let next = &AtomicUsize::new(0);
    if readers <= 1 {
        return in_order(
            wanted.len(),
            vec![read_some(root, wanted, used, budget, next)],
        );
    }
    let parts = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..readers)
            .map(|_| scope.spawn(move || read_some(root, wanted, used, budget, next)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or_default())
            .collect()
    });
    in_order(wanted.len(), parts)
}

fn in_order(count: usize, parts: Vec<Vec<(usize, Fetched)>>) -> Vec<Fetched> {
    let mut out: Vec<Fetched> = (0..count).map(|_| Fetched::Unreadable).collect();
    for (index, fetched) in parts.into_iter().flatten() {
        if let Some(slot) = out.get_mut(index) {
            *slot = fetched;
        }
    }
    out
}

/// Take files off the shared list until it or the deadline ends. A read whose
/// folders changed under it is not trusted, so its files count as unreadable.
fn read_some(
    root: &IndexSourceRoot,
    wanted: &[Wanted],
    used: &Used<'_>,
    budget: &Budget,
    next: &AtomicUsize,
) -> Vec<(usize, Fetched)> {
    let mut out = Vec::new();
    let Ok(mut reads) = root.begin_reads() else {
        return out;
    };
    loop {
        let index = next.fetch_add(1, Ordering::Relaxed);
        let Some(file) = wanted.get(index) else {
            break;
        };
        if budget.expired() {
            out.push((index, Fetched::OutOfTime));
            continue;
        }
        let fetched = match reads.read(&file.path) {
            Ok(GuardedRead::Source(source)) => {
                let moved = file.hash.as_deref() != Some(blake3::hash(&source.bytes).as_bytes());
                let raw = decode::text(&source.bytes).unwrap_or_default();
                let mut text = Text::new(&file.path, raw.into_owned());
                text.moved = moved;
                text.partial = source.prefix_only;
                let unused = text.look_for(file.names.clone(), used);
                Fetched::Text(text, unused)
            }
            Ok(GuardedRead::Absent | GuardedRead::Denied | GuardedRead::Refused) | Err(_) => {
                Fetched::Unreadable
            }
        };
        out.push((index, fetched));
    }
    if reads.finish().is_err() {
        for (_, fetched) in &mut out {
            *fetched = Fetched::Unreadable;
        }
    }
    out
}

/// The import and re-export statements of a file, in order. Each starts a
/// line and runs to the end of its last bracketed name.
fn import_spans(grammar: Grammar, masked: &str, starts: &[usize]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &start in starts {
        if out.last().is_some_and(|(_, end)| start < *end) {
            continue;
        }
        let line = masked
            .get(start..)
            .and_then(|rest| rest.split('\n').next())
            .unwrap_or("");
        let code = line.trim_start();
        if !imports_names(grammar, code) {
            continue;
        }
        let at = start + (line.len() - code.len());
        out.push((at, statement_end(grammar, masked, at)));
    }
    out
}

fn imports_names(grammar: Grammar, line: &str) -> bool {
    let word = &line[..word_end(line, 0)];
    let after = line[word.len()..].trim_start();
    match grammar {
        Grammar::Rust => {
            let rest = if word == "pub" {
                let end = (after.starts_with('('))
                    .then(|| close_of(after, 0))
                    .flatten()
                    .map_or(0, |close| close + 1);
                after[end..].trim_start()
            } else {
                line
            };
            rest.starts_with("use ") || rest.starts_with("extern crate ")
        }
        Grammar::TypeScript | Grammar::JavaScript => match word {
            "import" => !after.starts_with(['(', '.']),
            "export" => after.starts_with(['{', '*']) || after.starts_with("type {"),
            _ => false,
        },
        Grammar::Python => matches!(word, "import" | "from"),
        Grammar::CSharp => word == "using" && !after.starts_with('('),
        Grammar::Go | Grammar::Java | Grammar::Kotlin => word == "import",
        _ => false,
    }
}

fn statement_end(grammar: Grammar, masked: &str, start: usize) -> usize {
    let bytes = masked.as_bytes();
    let mut at = start;
    while at < bytes.len() {
        match bytes[at] {
            b';' => return at + 1,
            b'\n' if grammar != Grammar::Rust && !continues(grammar, masked, at) => return at,
            b'{' | b'(' => match close_of(masked, at) {
                Some(close) => at = close,
                None => return bytes.len(),
            },
            _ => {}
        }
        at += 1;
    }
    bytes.len()
}

/// A Python line ending in a backslash, or a JavaScript one ending in a word
/// that still wants its module, goes on.
fn continues(grammar: Grammar, masked: &str, newline: usize) -> bool {
    let before = masked[..newline].trim_end_matches('\r');
    match grammar {
        Grammar::Python => before.ends_with('\\'),
        Grammar::TypeScript | Grammar::JavaScript => {
            let tail = before.trim_end();
            tail.ends_with([',', '}']) && !after_newline_starts_statement(masked, newline)
                || tail
                    .strip_suffix("from")
                    .is_some_and(|rest| !rest.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
        }
        _ => false,
    }
}

fn after_newline_starts_statement(masked: &str, newline: usize) -> bool {
    let next = masked[newline..].trim_start();
    !next.starts_with("from")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_statements_are_found_whole_and_calls_after_them_are_not() {
        for (path, text) in [
            ("a.rs", "use a::{\n    b,\n    c,\n};\nrun();\n"),
            ("a.rs", "    pub(crate) use a::b;\nrun();\n"),
            ("a.ts", "import {\n  a,\n  b,\n} from './m'\nrun()\n"),
            ("a.ts", "export { a } from './m';\nrun();\n"),
            ("a.py", "from m import (\n    a,\n    b,\n)\nrun()\n"),
            ("a.py", "from m import a, \\\n    b\nrun()\n"),
            ("a.go", "import (\n\t\"fmt\"\n)\nfunc f() { run() }\n"),
        ] {
            let text = Text::new(path, text.to_owned());
            let run = text.code().masked.find("run").unwrap_or(0);
            assert_eq!(text.code().imports.len(), 1, "{path}: {}", text.raw);
            assert!(
                text.code().imports.iter().all(|(_, end)| *end <= run),
                "{path}: {:?}",
                text.code().imports
            );
        }
        let dynamic = Text::new("a.ts", "import('./m').then(run)\n".into());
        assert!(dynamic.code().imports.is_empty());
    }

    #[test]
    fn only_words_a_use_could_follow_are_passed_over() {
        let used = |grammar, text: &str| mentions(grammar, text, "run");
        for text in [
            "a.run()",
            "run::<T>()",
            "run /* x */ ()",
            "use a::{run as go}",
            "each(run)",
            "then(\n    run\n)",
            "run!{}",
        ] {
            assert!(used(Grammar::Rust, text), "{text}");
        }
        for text in [
            "// run the tests",
            "run = 1",
            "S { run: 1 }",
            "rerun()",
            "run_it()",
        ] {
            assert!(!used(Grammar::Rust, text), "{text}");
        }
        assert!(used(Grammar::TypeScript, "<run prop />"));
        assert!(used(Grammar::Python, "go = run if on else off"));
        assert!(used(Grammar::Kotlin, "run { go() }"));
    }
}
