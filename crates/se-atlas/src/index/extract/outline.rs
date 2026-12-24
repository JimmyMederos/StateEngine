//! Outline building: the delimiter-depth scanner shared by every brace
//! language, and the per-grammar dispatch.
//!
//! The scanner walks masked text tracking brace and paren depth. The text
//! since the last statement boundary is the header; at `{` the grammar names
//! the block (or leaves it anonymous), at `;` (and, for newline-terminated
//! languages, at a completed line) it may name a bodyless declaration.
//! Headers are capped at 32 lines (128 in TypeScript, whose type lists run
//! long) and 4 KiB; a declaration whose header outgrows them is named by its
//! start. Inside an enum or a field list a comma ends an entry too.
use super::{
    Grammar, c_family, generic, go, js_ts,
    kind::Accuracy,
    lex, markup,
    members::{angle_after, entries_of},
    python, rust,
    tokens::is_name_char,
};
pub(crate) use super::{
    kind::SymbolKind,
    symbols::{Builder, Decl, Symbol, find_word},
};

/// Where a header sits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Scope {
    /// Kind of the immediately enclosing named block, if any.
    pub parent: Option<SymbolKind>,
    /// No block of any kind encloses the header.
    pub top_level: bool,
    /// The header ended at a statement boundary rather than at `{`.
    pub statement: bool,
    /// What a bare entry of the enclosing block declares: a value of an enum,
    /// a field of a type.
    pub entries: Option<SymbolKind>,
}

impl Scope {
    /// Whether a declaration here belongs to the file or a namespace of it.
    pub fn outer(self) -> bool {
        self.top_level || self.parent == Some(SymbolKind::Namespace)
    }

    pub fn in_type(&self) -> bool {
        self.parent.is_some_and(SymbolKind::holds_methods)
    }
}

pub(crate) type Classify = fn(&str, &str, Scope) -> Option<Decl>;

pub(crate) fn accuracy_of(grammar: Grammar) -> Accuracy {
    match grammar {
        Grammar::Markdown
        | Grammar::Toml
        | Grammar::Yaml
        | Grammar::Json
        | Grammar::Sql
        | Grammar::Makefile
        | Grammar::Dockerfile
        | Grammar::Shell => Accuracy::Syntactic,
        _ => Accuracy::Heuristic,
    }
}

/// Outline one file; the flag reports the symbol cap was reached.
pub(crate) fn outline(grammar: Grammar, text: &str, masked: &str) -> (Vec<Symbol>, bool) {
    let mut builder = Builder::new(text, masked);
    let classify: Option<Classify> = match grammar {
        Grammar::Rust => Some(rust::classify),
        Grammar::TypeScript | Grammar::JavaScript => Some(js_ts::classify),
        Grammar::Go => Some(go::classify),
        Grammar::C | Grammar::Cpp => Some(c_family::classify_c),
        Grammar::Java | Grammar::CSharp => Some(c_family::classify_managed),
        Grammar::Kotlin => Some(c_family::classify_kotlin),
        Grammar::Zig => Some(c_family::classify_zig),
        Grammar::Shell => Some(markup::classify_shell),
        _ => None,
    };
    match (classify, grammar) {
        (Some(classify), _) => {
            BraceScan::new(grammar, text, masked, classify, &mut builder).run();
        }
        (None, Grammar::Python) => python::outline(text, masked, &mut builder),
        (None, Grammar::Listed(spec)) => generic::outline(spec, text, masked, &mut builder),
        (None, _) => markup::outline(grammar, text, masked, &mut builder),
    }
    if matches!(grammar, Grammar::TypeScript | Grammar::JavaScript) {
        js_ts::mark_default_exports(masked, &mut builder.symbols);
    }
    builder.link_owners();
    (builder.symbols, builder.truncated)
}

struct Frame {
    symbol: Option<usize>,
    kind: Option<SymbolKind>,
    /// What each comma-separated entry declares; see [`Scope::entries`].
    entries: Option<SymbolKind>,
    saved_paren: u32,
    start: usize,
    /// Offset of the `{`.
    open: usize,
    /// The header in progress when a block opens inside parentheses or a type
    /// list, such as a `= {}` default or a callback body. It resumes when the
    /// block closes, so the enclosing declaration keeps its name.
    outer: Option<usize>,
    /// The cut-off declaration in progress around the block.
    unfinished: Option<Unfinished>,
    /// The block is the argument of a Rust macro call at item position.
    call: bool,
}

/// A declaration recorded from the start of a header that outgrew its cap,
/// open until its statement or block ends.
#[derive(Clone, Copy)]
struct Unfinished {
    symbol: usize,
    start: usize,
}

/// Kinds a `;` ends, whatever blocks their value holds.
const BOUND: [Option<SymbolKind>; 2] = [Some(SymbolKind::Const), Some(SymbolKind::Variable)];

const MAX_HEADER_BYTES: usize = 4096;
const MAX_HEADER_LINES: u32 = 32;
const MAX_TYPED_HEADER_LINES: u32 = 128;

/// The delimiter-depth scanner for brace languages.
struct BraceScan<'a, 'b> {
    grammar: Grammar,
    text: &'a str,
    masked: &'a str,
    lists: js_ts::type_args::Lists<'a>,
    classify: Classify,
    builder: &'b mut Builder<'a>,
    stack: Vec<Frame>,
    header_start: usize,
    header_lines: u32,
    paren: u32,
    /// Depth of the `<...>` list open in a comma-separated entry.
    angle: u32,
    unfinished: Option<Unfinished>,
    /// The keyword of the Go `const (...)`, `var (...)` or `type (...)` group
    /// each statement here belongs to.
    group: Option<&'static str>,
    /// Where the header and the `(` of a Rust macro call at item position are.
    call: Option<(usize, usize)>,
    /// The TypeScript object type just closed, which a `|` or `&` extends.
    union: Option<Unfinished>,
    /// What the names after the C type just closed declare, and its symbol.
    trailing: Option<(c_family::Trailing, Option<usize>)>,
}

impl<'a, 'b> BraceScan<'a, 'b> {
    fn new(
        grammar: Grammar,
        text: &'a str,
        masked: &'a str,
        classify: Classify,
        builder: &'b mut Builder<'a>,
    ) -> Self {
        Self {
            grammar,
            text,
            masked,
            lists: js_ts::type_args::Lists::new(masked),
            classify,
            builder,
            stack: Vec::new(),
            header_start: 0,
            header_lines: 0,
            paren: 0,
            angle: 0,
            unfinished: None,
            group: None,
            call: None,
            union: None,
            trailing: None,
        }
    }

    fn newline_ends(&self) -> bool {
        matches!(
            self.grammar,
            Grammar::TypeScript
                | Grammar::JavaScript
                | Grammar::Go
                | Grammar::Kotlin
                | Grammar::Shell
        )
    }

    /// Lines starting with `#` are directives, never part of a header.
    fn preprocessor(&self) -> bool {
        matches!(self.grammar, Grammar::C | Grammar::Cpp | Grammar::CSharp)
    }

    /// A `<...>` list may hold braces and line breaks of its own.
    fn type_lists(&self) -> bool {
        matches!(self.grammar, Grammar::TypeScript)
    }

    fn javascript(&self) -> bool {
        matches!(self.grammar, Grammar::TypeScript | Grammar::JavaScript)
    }

    /// What a comma ends here, when it ends anything.
    fn entries(&self) -> Option<SymbolKind> {
        self.stack.last().and_then(|frame| frame.entries)
    }

    fn run(mut self) {
        let bytes = self.masked.as_bytes();
        for (i, byte) in bytes.iter().enumerate() {
            match byte {
                b'(' | b'[' => self.open_paren(i),
                b')' | b']' => self.close_paren(i),
                b'{' => self.open_block(i),
                b'}' => self.close_block(i),
                b';' if self.paren == 0 => {
                    self.statement(i);
                    self.end_constants();
                }
                b',' if self.paren == 0 && self.angle == 0 && self.entries().is_some() => {
                    self.statement(i);
                }
                b'<' | b'>' if self.paren == 0 && self.entries().is_some() => {
                    self.angle = angle_after(bytes, i, self.angle);
                }
                b'\n' => self.newline(i),
                _ => {}
            }
        }
        self.finish(bytes.len());
        while let Some(frame) = self.stack.pop() {
            if let Some(index) = frame.symbol {
                self.builder.close(index, (frame.start, bytes.len()));
            }
            self.unfinished = frame.unfinished;
            self.finish(bytes.len());
        }
    }

    fn open_paren(&mut self, i: usize) {
        if self.paren == 0 {
            if self.grammar == Grammar::Go
                && self.stack.is_empty()
                && let Some(word) = go::group_word(self.masked, self.header(i))
            {
                self.group = Some(word);
                self.reset(i + 1);
                return;
            }
            if self.macro_call_ends(i) {
                self.call = Some((self.header(i).0, i));
            }
        }
        self.paren += 1;
    }

    fn close_paren(&mut self, i: usize) {
        if self.paren == 0 && self.stack.is_empty() && self.group.is_some() {
            self.statement(i);
            self.group = None;
            return;
        }
        self.paren = self.paren.saturating_sub(1);
        if self.paren == 0
            && let Some((start, open)) = self.call.take()
        {
            self.macro_call(start, open, i);
        }
    }

    /// Whether the header ending at `i` calls a Rust macro where an item
    /// could stand, so the call may be what declares its arguments.
    fn macro_call_ends(&self, i: usize) -> bool {
        self.grammar == Grammar::Rust
            && self.masked[self.header_start..i].trim_end().ends_with('!')
            && self
                .stack
                .iter()
                .all(|frame| frame.call || frame.kind == Some(SymbolKind::Module))
    }

    /// Record what a macro call at item position may declare.
    fn macro_call(&mut self, start: usize, open: usize, close: usize) {
        let header = self.masked.get(start..open).unwrap_or("");
        let args = self.masked.get(open + 1..close).unwrap_or("");
        let Some(name) = rust::macros::called(header) else {
            return;
        };
        let parent = self.enclosing_symbol();
        let braced = self.masked.as_bytes().get(open) == Some(&b'{');
        for item in rust::macros::declared(name, args, braced) {
            let raw = self.text.get(open + 1..close).unwrap_or("");
            self.builder.open_made(&item, raw, open + 1, parent);
        }
    }

    /// The trimmed header ending at `end`, as a byte range.
    fn header(&self, end: usize) -> (usize, usize) {
        let slice = &self.masked[self.header_start..end];
        let start = self.header_start + (slice.len() - slice.trim_start().len());
        (start, start.max(self.header_start + slice.trim_end().len()))
    }

    fn scope(&self, statement: bool) -> Scope {
        Scope {
            parent: self.stack.last().and_then(|frame| frame.kind),
            top_level: self.stack.is_empty(),
            statement,
            entries: self.entries(),
        }
    }

    fn enclosing_symbol(&self) -> Option<usize> {
        self.stack.iter().rev().find_map(|frame| frame.symbol)
    }

    fn classify_header(&mut self, range: (usize, usize), statement: bool) -> Option<usize> {
        if range.0 >= range.1 || range.1 - range.0 > MAX_HEADER_BYTES {
            return None;
        }
        let masked = self.masked.get(range.0..range.1).unwrap_or("");
        let raw = self.text.get(range.0..range.1).unwrap_or("");
        let scope = self.scope(statement);
        let decl = match self.group.filter(|_| scope.top_level) {
            Some(word) => go::grouped(word, masked, scope)?,
            None => (self.classify)(masked, raw, scope)?,
        };
        let parent = self.enclosing_symbol();
        self.builder.open(decl, range, parent)
    }

    fn kind_of(&self, symbol: usize) -> Option<SymbolKind> {
        self.builder.symbols.get(symbol).map(|s| s.kind)
    }

    /// Where `i` stands to the `<...>` type lists of the header in progress.
    fn type_list(&self, i: usize) -> js_ts::type_args::Position {
        if self.type_lists() {
            self.lists.position(self.header_start, i)
        } else {
            js_ts::type_args::Position::Outside
        }
    }

    fn in_type_list(&self, i: usize) -> bool {
        self.type_list(i) == js_ts::type_args::Position::Inside
    }

    /// Whether a header from `start` to `at` runs past its line cap; one that
    /// holds a type list may run longer than any other.
    fn too_long(&self, lines: u32, start: usize, at: usize) -> bool {
        lines > MAX_TYPED_HEADER_LINES
            || lines > MAX_HEADER_LINES && !(self.type_lists() && self.lists.any(start, at))
    }

    fn open_block(&mut self, i: usize) {
        let range = self.header(i);
        let header = self.masked.get(range.0..range.1).unwrap_or("");
        let saved_paren = self.paren;
        if let Some(trailing) = self.trailing.take().filter(|_| header.ends_with('=')) {
            // `struct Node {...} root = {`.
            self.name_trailing(trailing, range);
        }
        let header = self.masked.get(range.0..range.1).unwrap_or("");
        let pattern = self.javascript() && js_ts::members::opens_pattern(header);
        if self.paren == 0 && (pattern || self.in_type_list(i)) {
            // Its members are types or bound names: read them as if inside
            // parentheses.
            self.paren = 1;
        }
        let outer = (self.paren > 0).then_some(self.header_start);
        let call = outer.is_none() && self.macro_call_ends(i);
        let (symbol, start) = match self.adopted(header).filter(|_| outer.is_none()) {
            Some(known) => (Some(known.symbol), known.start),
            None if outer.is_none() => (self.block_symbol(range, i), range.0),
            None => (None, range.0),
        };
        let kind = self
            .unnamed_kind(header)
            .or_else(|| symbol.and_then(|index| self.kind_of(index)));
        if self.javascript()
            && kind == Some(SymbolKind::Class)
            && let Some(symbol) = symbol
        {
            self.literal_fields(symbol, (start, i));
        }
        self.stack.push(Frame {
            symbol,
            kind,
            entries: self.block_entries(header, kind),
            saved_paren,
            start,
            open: i,
            outer,
            unfinished: self.unfinished.take(),
            call,
        });
        self.reset(i + 1);
    }

    /// The symbol a block belongs to though its header no longer names it:
    /// one whose header was cut off, or the next arm of an object-type union.
    fn adopted(&mut self, header: &str) -> Option<Unfinished> {
        if let Some(known) = self
            .unfinished
            .filter(|known| !BOUND.contains(&self.kind_of(known.symbol)))
        {
            self.unfinished = None;
            return Some(known);
        }
        self.union
            .take()
            .filter(|_| header.starts_with(['|', '&']) && header.ends_with(['|', '&']))
    }

    fn c_family(&self) -> bool {
        matches!(self.grammar, Grammar::C | Grammar::Cpp)
    }

    /// What a C or C++ block with no name of its own holds: more declarations
    /// of the scope around it, or the fields of a type around or after it.
    fn unnamed_kind(&self, header: &str) -> Option<SymbolKind> {
        if !self.c_family() {
            return None;
        }
        let scope = self.scope(false);
        let fields = (scope.outer() || scope.in_type()) && c_family::anonymous_block(header);
        let groups = scope.outer() && c_family::groups_declarations(header);
        fields
            .then_some(SymbolKind::Struct)
            .or_else(|| groups.then_some(SymbolKind::Namespace))
    }

    fn block_symbol(&mut self, range: (usize, usize), i: usize) -> Option<usize> {
        if let Some(symbol) = self.classify_header(range, false) {
            return Some(symbol);
        }
        let header = self.masked.get(range.0..range.1)?;
        if !self.c_family() || !self.scope(false).outer() {
            return None;
        }
        let decl = c_family::anonymous_typedef(header, self.masked, i)?;
        let parent = self.enclosing_symbol();
        let index = self.builder.open(decl, range, parent)?;
        self.builder.show_name(index);
        Some(index)
    }

    fn block_entries(&self, header: &str, kind: Option<SymbolKind>) -> Option<SymbolKind> {
        match kind {
            Some(kind) if self.javascript() && !js_ts::members::holds_entries(header, kind) => None,
            Some(kind) => entries_of(self.grammar, kind),
            None if self.c_family() && c_family::anonymous_enum(header) => Some(SymbolKind::Const),
            None => None,
        }
    }

    fn close_block(&mut self, i: usize) {
        let last_entry = self.stack.last().is_some_and(|frame| {
            let in_type = frame.kind.is_some_and(SymbolKind::holds_methods);
            frame.entries.is_some() || frame.call || (in_type && self.newline_ends())
        });
        if last_entry && self.paren == 0 {
            self.statement(i);
        }
        self.finish(i);
        let Some(frame) = self.stack.pop() else {
            self.reset(i + 1);
            return;
        };
        self.unfinished = frame.unfinished;
        self.paren = frame.saved_paren;
        if let Some(index) = frame.symbol {
            self.builder.close(index, (frame.start, i + 1));
            self.after_type(index, &frame, i);
        }
        if self.c_family() {
            self.trailing = self.names_after(&frame);
        }
        if frame.call {
            self.macro_call(frame.start, frame.open, i);
        }
        let Some(start) = frame.outer else {
            self.reset(i + 1);
            return;
        };
        // A resumed header still honours both header caps.
        let lines = self.masked[start..=i].bytes().filter(|b| *b == b'\n');
        let lines = u32::try_from(lines.count()).unwrap_or(u32::MAX);
        self.header_start = start;
        self.header_lines = lines;
        if i + 1 - start > MAX_HEADER_BYTES || self.too_long(lines, start, i) {
            self.cut_off(i + 1);
        }
    }

    /// What the closed block of symbol `index` still decides: what a macro
    /// makes, and where the rest of a type or its names may follow.
    fn after_type(&mut self, index: usize, frame: &Frame, i: usize) {
        match (self.grammar, frame.kind) {
            (Grammar::Rust, Some(SymbolKind::Macro)) => {
                let rules = self.masked.get(frame.open + 1..i).unwrap_or("");
                self.builder.note_makes(index, rules);
            }
            (Grammar::TypeScript, Some(SymbolKind::Type)) => {
                self.union = Some(Unfinished {
                    symbol: index,
                    start: frame.start,
                });
            }
            _ => {}
        }
    }

    /// What the names between the block just closed and its `;` declare.
    fn names_after(&self, frame: &Frame) -> Option<(c_family::Trailing, Option<usize>)> {
        use c_family::Trailing::{Typedef, Value};
        let header = self.masked.get(frame.start..frame.open).unwrap_or("");
        if frame.outer.is_some() || header.trim_end().ends_with(['=', ')']) {
            return None;
        }
        let scope = self.scope(true);
        let kind = frame.kind.or(frame.entries)?;
        let what = match kind {
            _ if keyword(header, "typedef").is_some() => Typedef,
            SymbolKind::Struct | SymbolKind::Class | SymbolKind::Enum | SymbolKind::Const => {
                match (scope.in_type(), scope.outer()) {
                    (true, _) => Value(SymbolKind::Field),
                    (false, true) => Value(SymbolKind::Variable),
                    (false, false) => return None,
                }
            }
            _ => return None,
        };
        Some((what, frame.symbol))
    }

    fn statement(&mut self, i: usize) {
        let range = self.header(i);
        let trailing = self.trailing.take();
        if self.finish(i) || range.0 >= range.1 {
            self.reset(i + 1);
            return;
        }
        self.union = None;
        if let Some(trailing) = trailing {
            self.name_trailing(trailing, range);
        } else if let Some(index) = self.classify_header(range, true) {
            self.builder.close(index, (range.0, i + 1));
            self.literal_fields(index, range);
        }
        self.reset(i + 1);
    }

    /// Record the names after a C type's block, which `range` holds.
    fn name_trailing(
        &mut self,
        (what, symbol): (c_family::Trailing, Option<usize>),
        range: (usize, usize),
    ) {
        let header = self.masked.get(range.0..range.1).unwrap_or("");
        let known = symbol.and_then(|index| self.builder.symbols.get(index));
        let known = known.map(|symbol| symbol.name.clone());
        let parent = self.enclosing_symbol();
        for decl in c_family::trailing_names(header, what, known.as_deref()) {
            if let Some(index) = self.builder.open(decl, range, parent) {
                self.builder.close(index, (range.0, range.1 + 1));
            }
        }
    }

    /// Close the declaration whose header was cut off, if one is open.
    fn finish(&mut self, i: usize) -> bool {
        let Some(open) = self.unfinished.take() else {
            return false;
        };
        self.builder.close(open.symbol, (open.start, i + 1));
        self.literal_fields(open.symbol, (open.start, i));
        true
    }

    /// Fields a JS/TS binding or class declares in the object literal its
    /// value or base is built from.
    fn literal_fields(&mut self, index: usize, range: (usize, usize)) {
        if !self.javascript() {
            return;
        }
        let Some(symbol) = self.builder.symbols.get(index) else {
            return;
        };
        if !matches!(symbol.kind, SymbolKind::Const | SymbolKind::Class) {
            return;
        }
        let text = self.masked.get(range.0..range.1).unwrap_or("");
        for part in js_ts::members::literal_fields(&symbol.name, text) {
            self.builder.open_part(part, range.0, (index, None));
        }
    }

    /// The header outgrew its cap at `at`: record the declaration it starts,
    /// open until its statement or block ends, and read on. In a block inside
    /// parentheses no `;` is seen, so a value there ends at its own.
    fn cut_off(&mut self, at: usize) {
        if self.unfinished.is_none() {
            let (start, end) = self.header(at);
            let end = self
                .masked
                .floor_char_boundary(end.min(start + MAX_HEADER_BYTES));
            let symbol = self.classify_header((start, end), true);
            let in_parens = self.stack.last().is_some_and(|frame| frame.outer.is_some());
            let header = self.masked.get(start..end).filter(|_| in_parens);
            let own_end = header.and_then(|header| header.find(';'));
            match (symbol, own_end) {
                (Some(symbol), Some(own)) if BOUND.contains(&self.kind_of(symbol)) => {
                    self.builder.close(symbol, (start, start + own + 1));
                }
                _ => self.unfinished = symbol.map(|symbol| Unfinished { symbol, start }),
            }
        }
        self.reset(at);
    }

    /// In Java, C# and Kotlin a `;` ends an enum's values; what follows them
    /// are ordinary members.
    fn end_constants(&mut self) {
        let managed = matches!(
            self.grammar,
            Grammar::Java | Grammar::CSharp | Grammar::Kotlin
        );
        if managed && let Some(frame) = self.stack.last_mut() {
            frame.entries = None;
        }
    }

    fn newline(&mut self, i: usize) {
        self.header_lines += 1;
        let range = self.header(i);
        let header = &self.masked[range.0..range.1];
        let directive = header.starts_with('#') && !header.ends_with('\\');
        if self.preprocessor() && self.paren == 0 && directive {
            if let Some(decl) = c_family::define(header) {
                let parent = self.enclosing_symbol();
                if let Some(index) = self.builder.open(decl, range, parent) {
                    self.builder.close(index, range);
                }
            }
            self.reset(i + 1);
            return;
        }
        if self.newline_ends() && self.paren == 0 && !self.continues(i) && !self.in_type_list(i) {
            self.statement(i);
            return;
        }
        if self.too_long(self.header_lines, self.header_start, i)
            || i - self.header_start > MAX_HEADER_BYTES
        {
            self.cut_off(i + 1);
        }
    }

    /// Whether a newline-terminated statement continues on the next line.
    fn continues(&self, i: usize) -> bool {
        let header = self.masked[self.header_start..i].trim_end();
        let Some(last) = header.bytes().last() else {
            return false;
        };
        let next = self.masked[i..]
            .bytes()
            .find(|b| !b.is_ascii_whitespace())
            .unwrap_or(b';');
        let end = self.header_start + header.len() - 1;
        let closed = (last == b'>' && self.type_list(end) == js_ts::type_args::Position::Closes)
            || (last == b'/'
                && self.javascript()
                && lex::closes_regex(self.text, self.masked, end))
            || (last == b'>' && self.javascript() && lex::ends_element(header))
            || is_postfix_end(header.as_bytes(), self.type_lists());
        (!closed && b",([{=+-*/%|&.<>:?!^~\\".contains(&last)) || b"{.)]?:=,|&".contains(&next)
    }

    fn reset(&mut self, at: usize) {
        self.header_start = at;
        self.header_lines = 0;
        self.angle = 0;
    }
}

/// Whether `bytes` ends with a postfix operator (`x++`, `x--`, or TypeScript
/// non-null `x!`) that completes an expression rather than continuing it.
fn is_postfix_end(bytes: &[u8], type_lists: bool) -> bool {
    match bytes {
        [.., prev, b'+', b'+'] | [.., prev, b'-', b'-'] => {
            !prev.is_ascii_whitespace() && !b",([{=+-*/%|&.<>:?!^~;".contains(prev)
        }
        [.., prev, b'!'] if type_lists => {
            super::declared::ident_byte(*prev) || matches!(prev, b')' | b']')
        }
        _ => false,
    }
}

/// The leading identifier of `text` (letters, digits, `_`, `$`).
pub(crate) fn ident(text: &str) -> &str {
    let end = text
        .char_indices()
        .find(|(_, c)| !is_name_char(*c))
        .map_or(text.len(), |(at, _)| at);
    &text[..end]
}

/// The word `text` ends with (letters, digits, `_`).
pub(crate) fn trailing_ident(text: &str) -> &str {
    let start = text
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
        .map_or(0, |(at, c)| at + c.len_utf8());
    &text[start..]
}

/// `text` after a leading keyword, only when the keyword ends at an
/// identifier boundary (`fun` but not `function`, `enum` but not
/// `enumerable`).
pub(crate) fn keyword<'t>(text: &'t str, word: &str) -> Option<&'t str> {
    let rest = text.strip_prefix(word)?;
    let continues = rest.chars().next().is_some_and(is_name_char);
    (!continues).then_some(rest)
}

/// Strip a leading balanced group such as `#[...]`, `@Name(...)` or `[Attr]`
/// starting at `open`; returns the rest after it.
pub(crate) fn skip_group(text: &str, open: u8, close: u8) -> &str {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&open) {
        return text;
    }
    let mut depth = 0u32;
    for (i, b) in bytes.iter().enumerate() {
        if *b == open {
            depth += 1;
        } else if *b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return &text[i + 1..];
            }
        }
    }
    ""
}

/// Text before the first top-level `(`, if any.
pub(crate) fn before_paren(text: &str) -> Option<&str> {
    let mut angle = 0i32;
    for (i, b) in text.bytes().enumerate() {
        match b {
            b'<' => angle += 1,
            b'>' => angle -= 1,
            b'(' if angle <= 0 => return Some(&text[..i]),
            _ => {}
        }
    }
    None
}
