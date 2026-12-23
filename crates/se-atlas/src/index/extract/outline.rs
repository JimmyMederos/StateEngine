//! Outline building: symbol records, the delimiter-depth scanner shared by
//! every brace language, and the per-grammar dispatch.
//!
//! The scanner walks masked text tracking brace and paren depth. The text
//! since the last statement boundary is the header; at `{` the grammar names
//! the block (or leaves it anonymous), at `;` (and, for newline-terminated
//! languages, at a completed line) it may name a bodyless declaration.
//! Headers are capped at 32 lines (128 in TypeScript, whose type lists run
//! long) and 4 KiB.
use super::{
    Grammar, MAX_SYMBOLS, c_family, generic, go, js_ts, lex, markup, python, rust,
    stretches::Stretches, tokens::is_name_char,
};
use std::collections::HashMap;

/// What a symbol declares; stored as `sym.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymbolKind {
    Module = 1,
    Function = 2,
    Method = 3,
    Struct = 4,
    Enum = 5,
    Interface = 6,
    Impl = 7,
    Class = 8,
    Type = 9,
    Const = 10,
    Variable = 11,
    Macro = 12,
    Namespace = 13,
    Section = 14,
    Table = 15,
    Key = 16,
    Item = 17,
    Target = 18,
    Stage = 19,
    Test = 20,
    /// One value of an enum or sum type, held by that type.
    Variant = 21,
    /// A named field or property, held by its type.
    Field = 22,
}

impl SymbolKind {
    pub fn code(self) -> i64 {
        self as i64
    }

    /// The kind stored as `code`, if this version knows it.
    pub fn from_code(code: i64) -> Option<Self> {
        const ALL: [SymbolKind; 22] = [
            SymbolKind::Module,
            SymbolKind::Function,
            SymbolKind::Method,
            SymbolKind::Struct,
            SymbolKind::Enum,
            SymbolKind::Interface,
            SymbolKind::Impl,
            SymbolKind::Class,
            SymbolKind::Type,
            SymbolKind::Const,
            SymbolKind::Variable,
            SymbolKind::Macro,
            SymbolKind::Namespace,
            SymbolKind::Section,
            SymbolKind::Table,
            SymbolKind::Key,
            SymbolKind::Item,
            SymbolKind::Target,
            SymbolKind::Stage,
            SymbolKind::Test,
            SymbolKind::Variant,
            SymbolKind::Field,
        ];
        ALL.into_iter().find(|kind| kind.code() == code)
    }

    /// The lowercase name shown to users.
    pub fn name(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Interface => "interface",
            Self::Impl => "impl",
            Self::Class => "class",
            Self::Type => "type",
            Self::Const => "const",
            Self::Variable => "variable",
            Self::Macro => "macro",
            Self::Namespace => "namespace",
            Self::Section => "section",
            Self::Table => "table",
            Self::Key => "key",
            Self::Item => "item",
            Self::Target => "target",
            Self::Stage => "stage",
            Self::Test => "test",
            Self::Variant => "variant",
            Self::Field => "field",
        }
    }

    /// A part of a type's own declaration rather than a declaration of its
    /// own: outlines, hubs and rankings put these after everything else.
    pub fn is_member(self) -> bool {
        matches!(self, Self::Variant | Self::Field)
    }

    fn holds_methods(self) -> bool {
        matches!(
            self,
            Self::Class | Self::Struct | Self::Interface | Self::Impl | Self::Enum
        )
    }
}

/// How far an outline can be trusted; stored as `sym.accuracy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accuracy {
    /// Keyword-led recognition of code; macros and metaprogramming are missed.
    Heuristic = 1,
    /// Exact for the format's own structure (headings, tables, keys).
    Syntactic = 2,
}

/// One outline entry.
#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub kind: SymbolKind,
    /// 1-based first and last line.
    pub line: u32,
    pub end_line: u32,
    /// Index of the enclosing symbol in the same file's list.
    pub parent: Option<usize>,
    pub exported: bool,
    /// True when this declaration is exported as a JS/TS default export.
    pub default_export: bool,
    /// True when exported as a named export (distinct from default-only).
    pub(crate) named_export: bool,
    /// The declaration header, whitespace-collapsed, at most 120 bytes.
    pub sig: String,
    pub sig_hash: i64,
    pub body_hash: i64,
    /// Stable identity: path, enclosing chain, kind, name and ordinal.
    pub key: [u8; 32],
}

/// A grammar's verdict on one header.
pub(crate) struct Decl {
    pub name: String,
    pub kind: SymbolKind,
    pub exported: bool,
    pub default_export: bool,
    pub named_export: bool,
    /// Owning type named outside the block, such as a Go method receiver.
    pub owner: Option<String>,
}

impl Decl {
    pub fn new(name: &str, kind: SymbolKind, exported: bool) -> Option<Self> {
        (!name.is_empty()).then(|| Self {
            name: name.to_owned(),
            kind,
            exported,
            default_export: false,
            named_export: exported,
            owner: None,
        })
    }
}

/// Where a header sits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Scope {
    /// Kind of the immediately enclosing named block, if any.
    pub parent: Option<SymbolKind>,
    /// No block of any kind encloses the header.
    pub top_level: bool,
    /// The header ended at a statement boundary rather than at `{`.
    pub statement: bool,
}

impl Scope {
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

/// Line lookup over byte offsets.
pub(crate) struct Lines {
    starts: Vec<usize>,
}

impl Lines {
    pub fn new(text: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        Self { starts }
    }

    /// 1-based line of a byte offset.
    pub fn line_of(&self, offset: usize) -> u32 {
        let index = self.starts.partition_point(|start| *start <= offset);
        u32::try_from(index.max(1)).unwrap_or(u32::MAX)
    }
}

/// Accumulates symbols with hashes, parents and the per-file cap.
pub(crate) struct Builder<'t> {
    raw: &'t str,
    masked: &'t str,
    pub lines: Lines,
    stretches: Stretches<'t>,
    pub symbols: Vec<Symbol>,
    owners: Vec<(usize, String)>,
    pub truncated: bool,
}

impl<'t> Builder<'t> {
    pub fn new(raw: &'t str, masked: &'t str) -> Self {
        Self {
            raw,
            masked,
            lines: Lines::new(masked),
            stretches: Stretches::new(raw),
            symbols: Vec::new(),
            owners: Vec::new(),
            truncated: false,
        }
    }

    /// Record a declaration whose header spans `header` and whose name sits at
    /// or after `start`. Returns its index, or `None` once the cap is reached.
    pub fn open(
        &mut self,
        decl: Decl,
        header: (usize, usize),
        parent: Option<usize>,
    ) -> Option<usize> {
        if self.symbols.len() >= MAX_SYMBOLS {
            self.truncated = true;
            return None;
        }
        let name_at = find_word(
            self.masked.get(header.0..header.1).unwrap_or(""),
            &decl.name,
        )
        .map_or(header.0, |at| header.0 + at);
        let line = self.lines.line_of(name_at);
        let index = self.symbols.len();
        if let Some(owner) = decl.owner {
            self.owners.push((index, owner));
        }
        self.symbols.push(Symbol {
            name: decl.name,
            kind: decl.kind,
            line,
            end_line: line,
            parent,
            exported: decl.exported,
            default_export: decl.default_export,
            named_export: decl.named_export,
            sig: signature(self.raw.get(header.0..header.1).unwrap_or("")),
            sig_hash: self.stretches.hash(header.0, header.1),
            body_hash: 0,
            key: [0; 32],
        });
        Some(index)
    }

    /// Close a symbol whose full text spans `body`.
    pub fn close(&mut self, index: usize, body: (usize, usize)) {
        let end = body.1.min(self.raw.len());
        let start = body.0.min(end);
        let end_line = self.lines.line_of(end.saturating_sub(1).max(start));
        let body_hash = self.stretches.hash(start, end);
        if let Some(symbol) = self.symbols.get_mut(index) {
            symbol.end_line = end_line.max(symbol.line);
            symbol.body_hash = body_hash;
        }
    }

    /// Attach receiver-declared methods to their type when it is in this file.
    fn link_owners(&mut self) {
        for (index, owner) in std::mem::take(&mut self.owners) {
            let found = self.symbols.iter().position(|symbol| {
                symbol.parent.is_none()
                    && symbol.name == owner
                    && matches!(
                        symbol.kind,
                        SymbolKind::Struct | SymbolKind::Type | SymbolKind::Interface
                    )
            });
            if let (Some(found), Some(symbol)) = (found, self.symbols.get_mut(index))
                && symbol.parent.is_none()
                && found != index
            {
                symbol.parent = Some(found);
            }
        }
    }
}

/// Fill every symbol's stable key. A key hashes its parent's key, so parents
/// are keyed first even when declared later (a Go method may precede its
/// receiver type); ordinals count same-named siblings in declaration order.
pub(crate) fn assign_keys(path: &str, symbols: &mut [Symbol]) {
    let mut counts: HashMap<(Option<usize>, SymbolKind, &str), u32> = HashMap::new();
    let ordinals: Vec<u32> = symbols
        .iter()
        .map(|symbol| {
            let count = counts
                .entry((symbol.parent, symbol.kind, symbol.name.as_str()))
                .or_insert(0);
            *count += 1;
            *count - 1
        })
        .collect();
    let mut keyed = vec![false; symbols.len()];
    for index in parents_first(symbols) {
        let symbol = &symbols[index];
        let mut hasher = blake3::Hasher::new();
        match symbol
            .parent
            .filter(|parent| keyed.get(*parent) == Some(&true))
        {
            Some(parent) => hasher.update(&symbols[parent].key),
            None => hasher.update(path.as_bytes()),
        };
        hasher.update(&[0, symbol.kind as u8]);
        hasher.update(symbol.name.as_bytes());
        hasher.update(&ordinals[index].to_le_bytes());
        symbols[index].key = *hasher.finalize().as_bytes();
        keyed[index] = true;
    }
}

/// Symbol indexes ordered so every parent precedes its children. A parent
/// chain that loops or leaves the list is cut where it does.
pub(crate) fn parents_first(symbols: &[Symbol]) -> Vec<usize> {
    const NEW: u8 = 0;
    const OPEN: u8 = 1;
    const PLACED: u8 = 2;
    let mut state = vec![NEW; symbols.len()];
    let mut order = Vec::with_capacity(symbols.len());
    let mut chain = Vec::new();
    for start in 0..symbols.len() {
        let mut at = Some(start);
        while let Some(index) = at.filter(|index| state.get(*index) == Some(&NEW)) {
            state[index] = OPEN;
            chain.push(index);
            at = symbols[index].parent;
        }
        while let Some(index) = chain.pop() {
            state[index] = PLACED;
            order.push(index);
        }
    }
    order
}

/// Bytes shown of a header.
const MAX_SIGNATURE: usize = 120;

/// What is shown of `header`. A long one is read whole only when what leads
/// it hides the declaration.
fn signature(header: &str) -> String {
    let shown = |text: &str| {
        let text = collapse(text);
        super::char_prefix(display_signature(&text), MAX_SIGNATURE).to_owned()
    };
    let start = super::char_prefix(header, 32 * MAX_SIGNATURE);
    let sig = shown(start);
    let hidden = sig.len() < MAX_SIGNATURE - 3 || sig.starts_with(['#', '[', '@']);
    if start.len() < header.len() && hidden {
        return shown(header);
    }
    sig
}

/// The header without leading attributes, annotations or decorators, which
/// still count toward `sig_hash`.
fn display_signature(collapsed: &str) -> &str {
    let mut text = collapsed;
    loop {
        let rest = if let Some(rest) = text.strip_prefix("#!").or_else(|| text.strip_prefix('#')) {
            if !rest.starts_with('[') {
                return text;
            }
            skip_group(rest, b'[', b']')
        } else if text.starts_with('[') {
            skip_group(text, b'[', b']')
        } else if let Some(rest) = ["public:", "private:", "protected:"]
            .iter()
            .find_map(|label| text.strip_prefix(label))
        {
            rest
        } else if let Some(rest) = text.strip_prefix('@') {
            let after =
                rest.trim_start_matches(|c: char| c.is_alphanumeric() || c == '_' || c == '.');
            if after.starts_with('(') {
                skip_group(after, b'(', b')')
            } else {
                after
            }
        } else {
            return text;
        };
        let rest = rest.trim_start();
        if rest.is_empty() {
            return text;
        }
        text = rest;
    }
}

/// Trim and collapse every whitespace run to one space.
pub(crate) fn collapse(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(4096));
    for word in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// Byte offset of `word` as a whole identifier inside `text`.
pub fn find_word(text: &str, word: &str) -> Option<usize> {
    if word.is_empty() {
        return None;
    }
    let ident = super::declared::ident_byte;
    let bytes = text.as_bytes();
    text.match_indices(word).map(|(at, _)| at).find(|at| {
        let before = at.checked_sub(1).map(|p| bytes[p]);
        let after = bytes.get(at + word.len()).copied();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// Every whole-identifier byte range of `word` in `text`.
pub(crate) fn find_words(text: &str, word: &str, case_exact: bool) -> Vec<(usize, usize)> {
    if word.is_empty() || text.len() < word.len() {
        return Vec::new();
    }
    let (lower_t, lower_w);
    let (hay, needle) = if case_exact {
        (text, word)
    } else {
        lower_t = super::declared::fold(text);
        lower_w = super::declared::fold(word);
        (lower_t.as_str(), lower_w.as_str())
    };
    hay.match_indices(needle)
        .filter_map(|(start, _)| {
            let end = start + needle.len();
            let left = start == 0 || !text[..start].chars().next_back().is_some_and(is_name_char);
            let right = end == text.len() || !text[end..].chars().next().is_some_and(is_name_char);
            (left && right).then_some((start, end))
        })
        .collect()
}

struct Frame {
    symbol: Option<usize>,
    kind: Option<SymbolKind>,
    saved_paren: u32,
    start: usize,
    /// The header in progress when a block opens inside parentheses or a type
    /// list, such as a `= {}` default or a callback body. It resumes when the
    /// block closes, so the enclosing declaration keeps its name.
    outer: Option<usize>,
}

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

    /// `/` may close a regular-expression literal rather than divide.
    fn regex_literals(&self) -> bool {
        matches!(self.grammar, Grammar::TypeScript | Grammar::JavaScript)
    }

    fn run(mut self) {
        let bytes = self.masked.as_bytes();
        for (i, byte) in bytes.iter().enumerate() {
            match byte {
                b'(' | b'[' => self.paren += 1,
                b')' | b']' => self.paren = self.paren.saturating_sub(1),
                b'{' => self.open_block(i),
                b'}' => self.close_block(i),
                b';' if self.paren == 0 => self.statement(i),
                b'\n' => self.newline(i),
                _ => {}
            }
        }
        while let Some(frame) = self.stack.pop() {
            if let Some(index) = frame.symbol {
                self.builder.close(index, (frame.start, bytes.len()));
            }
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
        let decl = (self.classify)(masked, raw, self.scope(statement))?;
        let parent = self.enclosing_symbol();
        self.builder.open(decl, range, parent)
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
        let saved_paren = self.paren;
        if self.paren == 0 && self.in_type_list(i) {
            // Its members are types: read them as if inside parentheses.
            self.paren = 1;
        }
        let symbol = if self.paren == 0 {
            self.classify_header(range, false)
        } else {
            None
        };
        let kind = symbol.and_then(|index| self.builder.symbols.get(index).map(|s| s.kind));
        let outer = (self.paren > 0).then_some(self.header_start);
        self.stack.push(Frame {
            symbol,
            kind,
            saved_paren,
            start: range.0,
            outer,
        });
        self.reset(i + 1);
    }

    fn close_block(&mut self, i: usize) {
        let Some(frame) = self.stack.pop() else {
            self.reset(i + 1);
            return;
        };
        if let Some(index) = frame.symbol {
            self.builder.close(index, (frame.start, i + 1));
        }
        self.paren = frame.saved_paren;
        // A resumed header still honours both header caps.
        let resumed = frame
            .outer
            .filter(|start| i + 1 - start <= MAX_HEADER_BYTES)
            .and_then(|start| {
                let lines = self.masked[start..=i].bytes().filter(|b| *b == b'\n');
                Some((start, u32::try_from(lines.count()).ok()?))
            })
            .filter(|(start, lines)| !self.too_long(*lines, *start, i));
        match resumed {
            Some((start, lines)) => {
                self.header_start = start;
                self.header_lines = lines;
            }
            None => self.reset(i + 1),
        }
    }

    fn statement(&mut self, i: usize) {
        let range = self.header(i);
        if let Some(index) = self.classify_header(range, true) {
            self.builder.close(index, (range.0, i + 1));
        }
        self.reset(i + 1);
    }

    fn newline(&mut self, i: usize) {
        self.header_lines += 1;
        let header = self.masked[self.header_start..i].trim();
        let directive = header.starts_with('#') && !header.ends_with('\\');
        if self.preprocessor() && self.paren == 0 && directive {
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
            self.reset(i + 1);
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
                && self.regex_literals()
                && lex::closes_regex(self.text, self.masked, end))
            || (last == b'>' && self.regex_literals() && lex::ends_element(header))
            || is_postfix_end(header.as_bytes(), self.type_lists());
        (!closed && b",([{=+-*/%|&.<>:?!^~\\".contains(&last)) || b"{.)]?:=,|&".contains(&next)
    }

    fn reset(&mut self, at: usize) {
        self.header_start = at;
        self.header_lines = 0;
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
