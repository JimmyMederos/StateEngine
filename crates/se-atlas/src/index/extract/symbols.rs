//! Symbol records and how they are built: names placed in their headers,
//! signatures, hashes, parents, stable keys and the per-file caps.
use super::{
    MAX_MEMBERS, MAX_SYMBOLS,
    kind::SymbolKind,
    members::{Part, Place},
    outline::skip_group,
    rust::macros::{self, CallArg},
    stretches::Stretches,
    tokens::is_name_char,
};
use std::collections::HashMap;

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
    /// The macro argument naming it, when only a macro call declares it: the
    /// macro's own rules say whether it does.
    pub(crate) made: Option<CallArg>,
}

impl Symbol {
    /// Whether only a macro call names it, which may use the name without
    /// declaring it.
    pub fn only_named_to_a_macro(&self) -> bool {
        self.made.is_some()
    }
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
    /// More declarations the same header makes.
    pub parts: Vec<Part>,
    /// Address of `name` in the text it was read from, which places it when
    /// an attribute or a type before it spells the same word.
    address: usize,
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
            parts: Vec::new(),
            address: name.as_ptr() as usize,
        })
    }

    pub fn with_parts(mut self, parts: Vec<Part>) -> Self {
        self.parts = parts;
        self
    }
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
    members: usize,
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
            members: 0,
            truncated: false,
        }
    }

    /// Whether one more symbol of `kind` fits the file's caps, counting it
    /// when it does.
    fn admit(&mut self, kind: SymbolKind) -> bool {
        let fits = if kind.is_member() {
            self.members < MAX_MEMBERS
        } else {
            self.symbols.len() - self.members < MAX_SYMBOLS
        };
        self.members += usize::from(fits && kind.is_member());
        self.truncated |= !fits;
        fits
    }

    /// Where `decl`'s name stands in the header it was read from.
    fn name_at(&self, decl: &Decl, header: (usize, usize)) -> usize {
        let text = self.masked.get(header.0..header.1).unwrap_or("");
        decl.address
            .checked_sub(text.as_ptr() as usize)
            .filter(|at| {
                text.get(*at..)
                    .is_some_and(|rest| rest.starts_with(&decl.name))
            })
            .or_else(|| find_word(text, &decl.name))
            .map_or(header.0, |at| header.0 + at)
    }

    /// Record a declaration whose header spans `header` and whose name sits at
    /// or after `start`. Returns its index, or `None` once the cap is reached.
    pub fn open(
        &mut self,
        decl: Decl,
        header: (usize, usize),
        parent: Option<usize>,
    ) -> Option<usize> {
        if !self.admit(decl.kind) {
            return None;
        }
        let line = self.lines.line_of(self.name_at(&decl, header));
        let index = self.symbols.len();
        if let Some(owner) = decl.owner {
            self.owners.push((index, owner));
        }
        let (sig, sig_hash) = self.signature(header);
        self.symbols.push(Symbol {
            name: decl.name,
            kind: decl.kind,
            line,
            end_line: line,
            parent,
            exported: decl.exported,
            default_export: decl.default_export,
            named_export: decl.named_export,
            sig,
            sig_hash,
            body_hash: 0,
            key: [0; 32],
            made: None,
        });
        for part in decl.parts {
            self.open_part(part, header.0, (index, parent));
        }
        Some(index)
    }

    /// Show a name its header leaves out: the `Node` of `typedef struct {...}
    /// Node`. The spelling of a name is read back from its signature.
    pub fn show_name(&mut self, index: usize) {
        if let Some(symbol) = self.symbols.get_mut(index)
            && find_word(&symbol.sig, &symbol.name).is_none()
        {
            symbol.sig = format!("{} {}", symbol.sig, symbol.name);
        }
    }

    /// The signature shown for the header spanning `header`, and its hash.
    fn signature(&self, header: (usize, usize)) -> (String, i64) {
        let shown = signature(self.raw.get(header.0..header.1).unwrap_or(""));
        (shown, self.stretches.hash(header.0, header.1))
    }

    /// Record what a macro call declares, whose raw arguments `args` start at
    /// `base`.
    pub fn open_made(
        &mut self,
        made: &macros::Made,
        args: &str,
        base: usize,
        parent: Option<usize>,
    ) {
        if !self.admit(made.kind) {
            return;
        }
        let argument = args.get(made.span.0..made.span.1).unwrap_or(&made.name);
        let index = self.symbols.len();
        self.symbols.push(Symbol {
            name: made.name.clone(),
            kind: made.kind,
            line: self.lines.line_of(base + made.name_at),
            end_line: self.lines.line_of((base + made.span.1).saturating_sub(1)),
            parent,
            exported: false,
            default_export: false,
            named_export: false,
            sig: macros::made_sig(argument, &made.by),
            // The argument's place counts: moved to another one, it may
            // declare nothing.
            sig_hash: hash64(
                format!(
                    "{} {}",
                    made.arg.map_or(0, CallArg::code),
                    collapse(argument)
                )
                .as_bytes(),
            ),
            body_hash: 0,
            key: [0; 32],
            made: made.arg,
        });
        for (name, kind, span) in &made.members {
            let part = Part::new(name, *kind, Place::Inside, *span);
            self.open_part(part, base, (index, None));
        }
    }

    /// Note in a macro's signature what its `rules` declare from its arguments.
    pub fn note_makes(&mut self, index: usize, rules: &str) {
        let makes = macros::makes(rules, |name| {
            self.symbols
                .iter()
                .filter(|symbol| symbol.kind == SymbolKind::Macro && symbol.name == name)
                .flat_map(|symbol| macros::makes_of(&symbol.sig))
                .collect()
        });
        if let Some(symbol) = self.symbols.get_mut(index) {
            symbol.sig = macros::noted(&symbol.sig, &makes);
        }
    }

    /// Record one more declaration of the header at `start`, whose own
    /// declaration is `of.0` inside `of.1`.
    pub fn open_part(&mut self, part: Part, start: usize, of: (usize, Option<usize>)) {
        if !self.admit(part.kind) {
            return;
        }
        let span = (start + part.span.0, start + part.span.1);
        let text = self.masked.get(span.0..span.1).unwrap_or("");
        let name_at = span.0 + find_word(text, &part.name).unwrap_or(0);
        let shown = part.shown.map(|end| self.signature((start, start + end)));
        let (sig, sig_hash) = shown
            .filter(|(sig, _)| find_word(sig, &part.name).is_some())
            .unwrap_or_else(|| self.signature(span));
        let (exported, default_export) = self
            .symbols
            .get(of.0)
            .filter(|_| part.place == Place::Beside && !part.kind.is_member())
            .map_or((false, false), |first| (first.exported, false));
        self.symbols.push(Symbol {
            name: part.name,
            kind: part.kind,
            line: self.lines.line_of(name_at),
            end_line: self.lines.line_of(span.1.saturating_sub(1).max(name_at)),
            parent: match part.place {
                Place::Beside => of.1,
                Place::Inside => Some(of.0),
            },
            exported,
            default_export,
            named_export: exported,
            sig,
            sig_hash,
            body_hash: 0,
            key: [0; 32],
            made: None,
        });
    }

    /// Close a symbol whose full text spans `body`.
    pub fn close(&mut self, index: usize, body: (usize, usize)) {
        let end = body.1.min(self.raw.len());
        let start = body.0.min(end);
        let end_line = self.lines.line_of(end.saturating_sub(1).max(start));
        let Some(symbol) = self.symbols.get_mut(index) else {
            return;
        };
        symbol.end_line = end_line.max(symbol.line);
        // A member's signature is its whole text, and its type's body holds it.
        if !symbol.kind.is_member() {
            symbol.body_hash = self.stretches.hash(start, end);
        }
    }

    /// Attach receiver-declared methods to their type when it is in this file.
    pub fn link_owners(&mut self) {
        for (index, owner) in std::mem::take(&mut self.owners) {
            let found = self.symbols.iter().position(|symbol| {
                symbol.parent.is_none()
                    && symbol.name == owner
                    && matches!(
                        symbol.kind,
                        SymbolKind::Struct
                            | SymbolKind::Type
                            | SymbolKind::Interface
                            | SymbolKind::Class
                            | SymbolKind::Function
                            | SymbolKind::Const
                            | SymbolKind::Variable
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

/// First 8 bytes of BLAKE3, as SQLite's signed integer.
pub(crate) fn hash64(bytes: &[u8]) -> i64 {
    let digest = blake3::hash(bytes);
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest.as_bytes()[..8]);
    i64::from_le_bytes(head)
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
    word_sites(text, word).next().filter(|_| !word.is_empty())
}

/// Offsets of `word` in `text` with identifier boundaries on both sides.
pub(super) fn word_sites<'t>(text: &'t str, word: &'t str) -> impl Iterator<Item = usize> + 't {
    let bytes = text.as_bytes();
    let ident = super::declared::ident_byte;
    let sites = text.match_indices(word).map(|(at, _)| at);
    sites.filter(move |at| {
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
