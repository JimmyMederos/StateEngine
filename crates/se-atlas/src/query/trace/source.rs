//! Files one trace reads: each once, through custody, with comments and
//! strings masked, beside the declarations the index holds for it. Reads run
//! on a few threads; the store is only ever read by the caller's. Nothing
//! outlives the query, so nothing here can go stale.
use super::{
    defs::test_file,
    layout::{Block, blocks, import_spans},
    names::renames,
    spans::{Listing, Spans},
    text::{byte_at, byte_before, ident_byte, skip_ws, word_end},
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{Grammar, SymbolKind, display_name, find_word, lex},
    store::ReadSnapshot,
};
use crate::search::Budget;
use std::{
    cell::OnceCell,
    collections::HashMap,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
    thread::ScopedJoinHandle,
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
    /// Each symbol's place in `symbols`.
    by_id: HashMap<i64, usize>,
    /// The places of those that are modules written out here.
    inline: Vec<usize>,
    /// Whose code each byte is, once asked for.
    spans: OnceCell<Spans>,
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
    /// Every `{ .. }` block by where it opens, once asked for.
    blocks: OnceCell<Vec<Block>>,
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
                blocks: OnceCell::new(),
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
    /// Outside what may be read, as behind a link swapped in since.
    pub refused: usize,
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

    /// The bytes from `from` to `to` as written, strings and all.
    pub fn written(&self, from: usize, to: usize) -> &str {
        self.text.raw.get(from..to).unwrap_or("")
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

    /// The `mod name { .. }` and `namespace name { .. }` blocks of the file.
    fn inline(&self) -> impl Iterator<Item = &FileSymbol> {
        let places = self.inline.iter();
        places.filter_map(|place| self.symbols.get(*place))
    }

    /// Whether the file holds a `mod name { .. }` or `namespace` block.
    pub fn has_inline(&self, name: &str) -> bool {
        self.inline().any(|symbol| symbol.name == name)
    }

    /// How many inline `mod name { .. }` blocks stand around `line`.
    pub fn inline_modules(&self, line: u32) -> usize {
        let modules = self.inline();
        modules
            .filter(|symbol| symbol.kind == SymbolKind::Module && symbol.spans(line))
            .count()
    }

    /// The innermost `{ .. }` around `at`, as the bytes it spans; the whole
    /// file outside any.
    pub fn block(&self, at: usize) -> (usize, usize) {
        let code = self.text.code();
        let blocks = code.blocks.get_or_init(|| blocks(&code.masked));
        let before = blocks.partition_point(|block| block.open < at);
        let mut inner = before.checked_sub(1).and_then(|last| blocks.get(last));
        while let Some(block) = inner {
            if block.close > at {
                return (block.open, block.close);
            }
            inner = block.around.and_then(|around| blocks.get(around));
        }
        (0, code.masked.len())
    }

    pub fn symbol(&self, id: i64) -> Option<&FileSymbol> {
        self.symbols.get(*self.by_id.get(&id)?)
    }

    fn spans(&self) -> &Spans {
        self.spans.get_or_init(|| {
            let code = self.text.code();
            Spans::read(Listing {
                grammar: self.grammar,
                masked: &code.masked,
                starts: &code.starts,
                symbols: &self.symbols,
            })
        })
    }

    /// The declaration whose code stands at byte `at`: the innermost
    /// function, or the innermost constant or type when no function holds it.
    pub fn enclosing(&self, at: usize) -> Option<&FileSymbol> {
        self.symbols.get(self.spans().at(at)?)
    }

    /// Where the code of one of this file's symbols ends.
    pub fn end_of(&self, id: i64) -> usize {
        let end = self.by_id.get(&id).and_then(|at| self.spans().end(*at));
        end.unwrap_or(self.masked().len())
    }

    /// Whether the declarations on the line of `at` could be told apart.
    pub fn clear(&self, at: usize) -> bool {
        self.spans().clear(self.line_of(at))
    }

    /// Whether the `name` standing at `at` is a declaration's own: the first
    /// time its line spells it, unless several are declared there.
    pub fn declared_at(&self, name: &str, at: usize) -> bool {
        let line = self.line_of(at);
        let first = self.symbols.partition_point(|symbol| symbol.line < line);
        // The key in `{ load: load() }` shares its line with what it is given.
        let on_line = self.symbols.get(first..).unwrap_or_default().iter();
        let on_line = on_line
            .take_while(|symbol| symbol.line == line)
            .any(|symbol| symbol.name == name && !symbol.kind.is_member());
        on_line
            && self.spans().names(at, line).unwrap_or_else(|| {
                let before = self.masked().get(self.start_of(line)..at);
                before.is_some_and(|before| find_word(before, name).is_none())
            })
    }
}

fn inline_modules(symbols: &[FileSymbol]) -> Vec<usize> {
    let inline = |symbol: &FileSymbol| {
        matches!(symbol.kind, SymbolKind::Module | SymbolKind::Namespace)
            && symbol.end_line > symbol.line
    };
    let placed = symbols.iter().zip(0..);
    placed
        .filter_map(|(symbol, at)| inline(symbol).then_some(at))
        .collect()
}

/// Kinds whose body is code that runs when they are called.
pub(super) fn runs(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function | SymbolKind::Method | SymbolKind::Test | SymbolKind::Macro
    )
}

/// Kinds a call can sit in outside any function.
pub(super) fn holds(kind: SymbolKind) -> bool {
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
    /// Files there was no time to read.
    late: Vec<i64>,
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
            late: Vec::new(),
            bytes: 0,
            reads: Reads::default(),
        }
    }

    pub fn expired(&self) -> bool {
        self.budget.expired()
    }

    /// Go on until another clock ends, with what this one left unread too.
    pub fn go_on(&mut self, budget: &'a Budget) {
        self.budget = budget;
        for file in self.late.drain(..) {
            self.known.remove(&file);
            self.reads.unread -= 1;
        }
    }

    /// The clock of the trace, for work that looks at it itself.
    pub fn budget(&self) -> &'a Budget {
        self.budget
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
        let symbols = self.symbols(file)?;
        let source = Rc::new(Source {
            id: file,
            grammar: text.grammar,
            path: Rc::from(path),
            test,
            inline: inline_modules(&symbols),
            by_id: symbols.iter().zip(0..).map(|(s, at)| (s.id, at)).collect(),
            spans: OnceCell::new(),
            symbols,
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
            let late = self.budget.expired();
            if self.known.len() > MAX_FILES || self.bytes >= MAX_BYTES || late {
                self.reads.unread += 1;
                self.late.extend(late.then_some(file));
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
                    *text
                }
                Fetched::Unreadable => {
                    self.reads.unreadable += 1;
                    continue;
                }
                Fetched::Refused => {
                    self.reads.refused += 1;
                    continue;
                }
                Fetched::OutOfTime => {
                    self.reads.unread += 1;
                    self.late.push(wanted.id);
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
    Text(Box<Text>, Vec<String>),
    Unreadable,
    Refused,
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
        joined(handles)
    });
    in_order(wanted.len(), parts)
}

/// What each reader brought back. One that ended early leaves the files it
/// had taken without an answer, which [`in_order`] counts as unreadable: the
/// trace then says it is not the whole truth.
fn joined<T>(readers: Vec<ScopedJoinHandle<'_, Vec<T>>>) -> Vec<Vec<T>> {
    let ended = readers.into_iter().map(ScopedJoinHandle::join);
    ended.filter_map(std::result::Result::ok).collect()
}

/// Every wanted file's own place. One no reader answered for was not read.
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
                Fetched::Text(Box::new(text), unused)
            }
            Ok(GuardedRead::Denied | GuardedRead::Refused) => Fetched::Refused,
            Ok(GuardedRead::Absent) | Err(_) => Fetched::Unreadable,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reader_that_died_leaves_its_files_unread() {
        let read = |at: usize| (at, Fetched::OutOfTime);
        let parts = std::thread::scope(|scope| {
            joined(vec![
                scope.spawn(|| vec![read(0), read(2)]),
                scope.spawn(|| panic!("a file no reader survives")),
            ])
        });
        let found = in_order(3, parts);
        assert!(matches!(
            found.as_slice(),
            [Fetched::OutOfTime, Fetched::Unreadable, Fetched::OutOfTime]
        ));
    }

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
