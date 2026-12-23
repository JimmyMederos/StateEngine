//! Which symbols a file's changed lines touch, read from its two texts. The
//! same extractor outlines both, so a symbol is the same one on either side
//! exactly when its stable key is. When a changed line belongs to no symbol
//! the answer is the whole file: narrowing must never hide what an edit reaches.
use super::outlines::Outlines;
use crate::index::{
    decode,
    extract::{
        Extracted, Grammar, Symbol, SymbolKind, covers::is_test_path, flags, generic,
        is_module_source, lex,
    },
};
use std::collections::{BTreeMap, HashSet};

/// Symbols of one file an edit may touch and still be read one by one.
pub const MAX_TOUCHED: usize = 12;
/// Comment and attribute lines read above a declaration.
const MAX_HEAD: usize = 64;

/// One file's two texts and the inclusive one-based line runs that differ.
#[derive(Clone, Copy, Debug)]
pub struct Edit<'a> {
    pub path: &'a str,
    pub base: &'a [u8],
    pub current: &'a [u8],
    pub removed: &'a [(u32, u32)],
    pub added: &'a [(u32, u32)],
}

/// A symbol of the current text that the edit touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchedSymbol {
    pub name: String,
    pub kind: SymbolKind,
    pub line: u32,
    pub end_line: u32,
    /// It is an inline test or its helper, which no other file can name.
    pub test: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Touched {
    /// In line order.
    pub symbols: Vec<TouchedSymbol>,
    /// Names of symbols only the base text has, deleted or renamed. A file
    /// that still names one is not found through `symbols`.
    pub gone: Vec<String>,
}

/// The symbols an edit touched, or `None` when it reaches past them: a line
/// outside every symbol changed, or a text has no reliable outline. A test
/// file is always whole: its helpers share names with those of other tests.
pub fn touched(edit: &Edit<'_>, outlines: &Outlines<'_>) -> Option<Touched> {
    if !is_module_source(edit.path) || is_test_path(edit.path) {
        return None;
    }
    let (base, current) = (
        Side::read(edit.path, edit.base, outlines.base.get(edit.path)?)?,
        Side::read(edit.path, edit.current, outlines.current.get(edit.path)?)?,
    );
    let by_key: BTreeMap<&[u8; 32], usize> = current.keys().collect();
    let base_keys: HashSet<&[u8; 32]> = base.keys().map(|(key, _)| key).collect();
    let mut touched: BTreeMap<u32, usize> = BTreeMap::new();
    let mut found = Touched::default();
    for line in lines(edit.added, current.lines.len()) {
        match current.place(line) {
            Place::Symbol(at) => {
                touched.insert(current.symbols.get(at)?.line, at);
            }
            // Nothing can depend on a module file declared just now.
            Place::ModuleFile(at) if !base_keys.contains(&current.symbols.get(at)?.key) => {}
            Place::Nothing => {}
            Place::ModuleFile(_) | Place::Outside => return None,
        }
    }
    for line in lines(edit.removed, base.lines.len()) {
        match base.place(line) {
            Place::Symbol(at) => {
                let symbol = base.symbols.get(at)?;
                match by_key.get(&symbol.key) {
                    Some(&at) => {
                        touched.insert(current.symbols.get(at)?.line, at);
                    }
                    None if base.is_test(at) || found.gone.contains(&symbol.name) => {}
                    None => found.gone.push(symbol.name.clone()),
                }
            }
            Place::Nothing => {}
            Place::ModuleFile(_) | Place::Outside => return None,
        }
    }
    if touched.len() + found.gone.len() > MAX_TOUCHED
        || (touched.is_empty() && found.gone.is_empty())
    {
        return None;
    }
    for (line, at) in touched {
        // A symbol is looked up again by its line, so it must own that line.
        if current.owner(line) != Some(at) {
            return None;
        }
        let symbol = current.symbols.get(at)?;
        found.symbols.push(TouchedSymbol {
            name: symbol.name.clone(),
            kind: symbol.kind,
            line: symbol.line,
            end_line: symbol.end_line,
            test: current.is_test(at),
        });
    }
    Some(found)
}

/// Every line of `runs` that a text of `count` lines has.
fn lines(runs: &[(u32, u32)], count: usize) -> impl Iterator<Item = u32> + '_ {
    let last = u32::try_from(count).unwrap_or(u32::MAX);
    runs.iter()
        .flat_map(move |&(start, end)| start.max(1)..=end.min(last))
}

/// What one line of a text belongs to.
enum Place {
    Symbol(usize),
    /// A bodyless `mod name;`.
    ModuleFile(usize),
    /// A blank line, or a comment or import outside every symbol: it changes
    /// no declaration another file can name.
    Nothing,
    Outside,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    Blank,
    Comment,
    Import,
    Attribute,
    Code,
}

/// One text, its outline, and what each of its lines is.
struct Side<'a> {
    symbols: &'a [Symbol],
    lines: Vec<Line>,
    /// The innermost symbol spanning each line.
    owners: Vec<Option<usize>>,
}

impl<'a> Side<'a> {
    fn read(path: &str, bytes: &[u8], extracted: &'a Extracted) -> Option<Self> {
        let unreliable = flags::BINARY | flags::MINIFIED | flags::TRUNCATED | flags::EXTRACT_FAILED;
        if extracted.flags & unreliable != 0 {
            return None;
        }
        let text = decode::text(bytes)?;
        let lines = classify(Grammar::detect_in(path, &text), &text);
        // A field or enum value changes the type it belongs to.
        let owners = owners(&extracted.symbols, lines.len());
        Some(Self {
            symbols: &extracted.symbols,
            lines,
            owners,
        })
    }

    fn keys(&self) -> impl Iterator<Item = (&[u8; 32], usize)> {
        self.symbols
            .iter()
            .enumerate()
            .filter(|(_, symbol)| !symbol.kind.is_member())
            .map(|(at, symbol)| (&symbol.key, at))
    }

    fn owner(&self, line: u32) -> Option<usize> {
        let at = usize::try_from(line).ok()?.checked_sub(1)?;
        self.owners.get(at).copied().flatten()
    }

    fn line(&self, line: u32) -> Option<Line> {
        let at = usize::try_from(line).ok()?.checked_sub(1)?;
        self.lines.get(at).copied()
    }

    fn place(&self, line: u32) -> Place {
        let is = self.line(line);
        if is.is_none_or(|is| is == Line::Blank) {
            return Place::Nothing;
        }
        if let Some(at) = self.headed(line) {
            return Place::Symbol(at);
        }
        if let Some(at) = self.owner(line)
            && let Some(symbol) = self.symbols.get(at)
        {
            if names_code(symbol.kind) {
                return Place::Symbol(at);
            }
            if symbol.kind == SymbolKind::Module && symbol.line == symbol.end_line {
                return Place::ModuleFile(at);
            }
        }
        match is {
            Some(Line::Comment | Line::Import) => Place::Nothing,
            _ => Place::Outside,
        }
    }

    /// The symbol whose attributes or doc comment `line` is part of.
    fn headed(&self, line: u32) -> Option<usize> {
        let below = u32::try_from(MAX_HEAD).ok()?;
        for line in line..line.saturating_add(below) {
            if let Some(at) = self.owner(line)
                && let Some(symbol) = self.symbols.get(at)
                && symbol.line == line
            {
                return names_code(symbol.kind).then_some(at);
            }
            if !matches!(self.line(line)?, Line::Comment | Line::Attribute) {
                return None;
            }
        }
        None
    }

    /// Whether a symbol is a test or sits in a module of them.
    fn is_test(&self, mut at: usize) -> bool {
        // Parents precede no fixed order, so the climb is bounded.
        for _ in 0..8 {
            let Some(symbol) = self.symbols.get(at) else {
                return false;
            };
            let module = symbol.kind == SymbolKind::Module;
            if symbol.kind == SymbolKind::Test
                || (module && matches!(symbol.name.as_str(), "test" | "tests"))
            {
                return true;
            }
            let Some(parent) = symbol.parent else {
                return false;
            };
            at = parent;
        }
        false
    }
}

/// Kinds other code refers to by name. A module only contains them, and the
/// rest outline data formats.
fn names_code(kind: SymbolKind) -> bool {
    match kind {
        SymbolKind::Function
        | SymbolKind::Method
        | SymbolKind::Struct
        | SymbolKind::Enum
        | SymbolKind::Interface
        | SymbolKind::Impl
        | SymbolKind::Class
        | SymbolKind::Type
        | SymbolKind::Const
        | SymbolKind::Variable
        | SymbolKind::Macro
        | SymbolKind::Variant
        | SymbolKind::Field
        | SymbolKind::Test => true,
        SymbolKind::Module
        | SymbolKind::Namespace
        | SymbolKind::Section
        | SymbolKind::Table
        | SymbolKind::Key
        | SymbolKind::Item
        | SymbolKind::Target
        | SymbolKind::Stage => false,
    }
}

/// The innermost symbol of each line: the shortest span, then the child, then
/// the later one, as a `path:line` lookup picks it.
fn owners(symbols: &[Symbol], count: usize) -> Vec<Option<usize>> {
    let mut order: Vec<usize> = (0..symbols.len())
        .filter(|&at| !symbols[at].kind.is_member())
        .collect();
    order.sort_by_key(|&at| {
        let symbol = &symbols[at];
        let child = symbol.parent.is_some();
        let span = symbol.end_line.saturating_sub(symbol.line);
        (std::cmp::Reverse(span), child, at)
    });
    let mut owners = vec![None; count];
    for at in order {
        let symbol = &symbols[at];
        let start = usize::try_from(symbol.line).unwrap_or(usize::MAX);
        let end = usize::try_from(symbol.end_line).unwrap_or(usize::MAX);
        if let Some(span) = owners.get_mut(start.saturating_sub(1)..end.min(count)) {
            span.fill(Some(at));
        }
    }
    owners
}

/// What each line is, read with comments and strings told apart from code.
fn classify(grammar: Grammar, text: &str) -> Vec<Line> {
    let code = lex::mask_comments_for(grammar, text);
    // Brackets inside strings never keep an import open.
    let bare = lex::mask_for(grammar, text);
    let mut open = 0i32;
    text.split('\n')
        .zip(code.split('\n').zip(bare.split('\n')))
        .map(|(raw, (code, bare))| {
            let import = open > 0 || imports(grammar, raw, bare);
            let code = code.trim();
            if import {
                open = bare.bytes().fold(open, |open, byte| match byte {
                    b'(' | b'[' | b'{' => open + 1,
                    b')' | b']' | b'}' => open - 1,
                    _ => open,
                });
            }
            if raw.trim().is_empty() {
                Line::Blank
            } else if code.is_empty() {
                Line::Comment
            } else if import {
                Line::Import
            } else if code.starts_with("#[") || code.starts_with('@') {
                Line::Attribute
            } else {
                Line::Code
            }
        })
        .collect()
}

/// Whether a line, as written and masked, starts an import that stays private
/// to its file. A C `#include` and a Rust `pub use` reach the files that use
/// this one.
pub(super) fn imports(grammar: Grammar, raw: &str, bare: &str) -> bool {
    let words: &[&str] = match grammar.base() {
        Grammar::Listed(spec) => return generic::imports::is_import(spec, raw, bare),
        Grammar::Rust => &["use "],
        Grammar::TypeScript | Grammar::JavaScript => &["import ", "import{"],
        Grammar::Python => &["import ", "from "],
        Grammar::Go | Grammar::Java | Grammar::Kotlin => &["import "],
        Grammar::CSharp => &["using "],
        _ => &[],
    };
    let code = bare.trim();
    words.iter().any(|word| code.starts_with(word))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::names::Texts;

    const BASE: &str = "use std::fmt;\n\npub const LIMIT: u32 = 1;\n\n/// Doubles.\npub fn a(x: u32) -> u32 {\n    x * 2\n}\n\npub fn b() -> u32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn checks() {\n        assert_eq!(super::b(), 1);\n    }\n}\n";

    fn read(edit: &Edit<'_>) -> Option<Touched> {
        let texts = Texts {
            path: edit.path,
            base: Some(edit.base),
            current: Some(edit.current),
        };
        touched(edit, &Outlines::read(&[texts]))
    }

    fn names(current: &str, removed: &[(u32, u32)], added: &[(u32, u32)]) -> Option<Vec<String>> {
        let edit = Edit {
            path: "src/x.rs",
            base: BASE.as_bytes(),
            current: current.as_bytes(),
            removed,
            added,
        };
        read(&edit).map(|found| found.symbols.into_iter().map(|s| s.name).collect())
    }

    #[test]
    fn only_the_edited_symbol_is_touched_and_an_edit_outside_them_is_the_whole_file() {
        let a = Some(vec!["a".to_owned()]);
        assert_eq!(
            names(&BASE.replace("x * 2", "x * 3"), &[(7, 7)], &[(7, 7)]),
            a
        );
        // Its doc comment belongs to it; an import beside it adds nothing.
        assert_eq!(
            names(&BASE.replace("Doubles", "Twice"), &[(5, 5)], &[(5, 5)]),
            a
        );
        let both = BASE.replace("fmt;", "io;").replace("x * 2", "x * 3");
        assert_eq!(names(&both, &[(1, 1), (7, 7)], &[(1, 1), (7, 7)]), a);
        // An import alone, or code no symbol holds, is the whole file.
        assert_eq!(
            names(&BASE.replace("fmt;", "io;"), &[(1, 1)], &[(1, 1)]),
            None
        );
        let outside = BASE.replace("use std::fmt;", "pub use std::fmt;");
        assert_eq!(names(&outside, &[(1, 1)], &[(1, 1)]), None);
    }

    #[test]
    fn an_edit_in_a_table_language_is_read_past_blank_lines() {
        let base = "require 'json'\n\ndef load(path)\n  path\nend\n\ndef keep\n  1\nend\n";
        let current = base.replace("  path\n", "  path.strip\n");
        let found = read(&Edit {
            path: "lib/a.rb",
            base: base.as_bytes(),
            current: current.as_bytes(),
            removed: &[(4, 4)],
            added: &[(4, 4)],
        });
        let names: Vec<String> = found
            .map(|found| found.symbols.into_iter().map(|s| s.name).collect())
            .unwrap_or_default();
        assert_eq!(names, ["load"]);
    }

    #[test]
    fn a_renamed_symbol_is_gone_and_a_changed_inline_test_is_a_test()
    -> std::result::Result<(), String> {
        let changed = |current: &str, line: u32| {
            read(&Edit {
                path: "src/x.rs",
                base: BASE.as_bytes(),
                current: current.as_bytes(),
                removed: &[(line, line)],
                added: &[(line, line)],
            })
            .ok_or("the whole file".to_owned())
        };
        let renamed = changed(&BASE.replace("pub fn b()", "pub fn c()"), 10)?;
        assert_eq!(renamed.gone, ["b"]);
        assert_eq!(renamed.symbols.len(), 1);
        assert_eq!(renamed.symbols[0].name, "c");
        assert!(!renamed.symbols[0].test);
        let test = changed(&BASE.replace("b(), 1", "b(), 2"), 18)?;
        assert_eq!(test.symbols[0].name, "checks");
        assert!(test.symbols[0].test);
        Ok(())
    }
}
