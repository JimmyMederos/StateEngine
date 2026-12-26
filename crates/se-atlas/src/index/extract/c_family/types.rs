//! What a C or C++ type definition declares: the name its header defines past
//! attributes and export macros, and the names that follow its block.
use super::{SymbolKind, keyword, skip_group, skip_modifiers, trailing_ident};
use crate::index::extract::{
    members::split_top,
    outline::{Decl, before_paren, ident},
};

const TYPE_WORDS: [&str; 4] = ["struct", "union", "enum", "class"];

/// Whether a word is written like a macro: `LLVM_ABI`, `SQLITE_WSD`.
fn shouted(word: &str) -> bool {
    word.len() > 1
        && word.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
        && !word.contains(|c: char| c.is_lowercase())
}

/// Words whose argument list is an attribute, not a parameter list.
const ATTRIBUTES: [&str; 5] = [
    "__attribute__",
    "__declspec",
    "alignas",
    "_Alignas",
    "__aligned",
];

/// `text` past the attributes before a function's name, and whether any words
/// of a type stood before the last of them.
pub(super) fn past_attributes(text: &str) -> (&str, bool) {
    let mut rest = text;
    let mut typed = false;
    while let Some(before) = before_paren(rest)
        && ATTRIBUTES.contains(&trailing_ident(before.trim_end()))
    {
        typed |= before.split_whitespace().count() > 1;
        rest = skip_group(&rest[before.len()..], b'(', b')').trim_start();
    }
    (rest, typed)
}

/// `text` past macros written before `struct`, `union`, `enum` or `class`:
/// `SQLITE_WSD struct Global`.
pub(super) fn skip_macros(text: &str) -> &str {
    let mut rest = text;
    loop {
        let word = ident(rest);
        if TYPE_WORDS.contains(&word) {
            return rest;
        }
        if !shouted(word) {
            return text;
        }
        let after = rest[word.len()..].trim_start();
        rest = skip_modifiers(skip_group(after, b'(', b')').trim_start());
    }
}

/// The type that `struct`, `union`, `enum` or `class` followed by `after` and
/// a block defines: its last word before any bases, past attributes and
/// export macros. `None` when the words are the type of a function or a
/// variable instead (`struct Node *make(void)`, `struct Node list[] =`).
pub(super) fn defined(after: &str) -> Option<&str> {
    let mut name = "";
    let mut rest = after.trim_start();
    loop {
        if rest.starts_with("[[") {
            rest = skip_group(rest, b'[', b']').trim_start();
            continue;
        }
        if rest.is_empty() || (rest.starts_with(':') && !rest.starts_with("::")) {
            break;
        }
        rest = rest.trim_start_matches("::");
        let word = ident(rest);
        if word.is_empty() {
            return None;
        }
        if word == "final" {
            break;
        }
        let tail = rest[word.len()..].trim_start();
        if tail.starts_with('(') {
            let attribute = ATTRIBUTES.contains(&word) || shouted(word);
            if !attribute {
                return None;
            }
        } else if !shouted(word) || name.is_empty() || shouted(name) {
            // `Packet PACKED` is `Packet`; `API_EXPORT URL` is `URL`.
            name = word;
        }
        let tail = skip_group(tail, b'(', b')').trim_start();
        rest = skip_group(tail, b'<', b'>').trim_start();
    }
    (!name.is_empty()).then_some(name)
}

/// What stands before a function pointer's name, and the name:
/// `int (*name)(...)`, `int (WINAPI *name)(...)`, `void (^name)(...)`.
pub(super) fn pointer(text: &str) -> Option<(&str, &str)> {
    let before = before_paren(text)?;
    let group = &text[before.len()..];
    let mut inner = group.get(1..)?.trim_start();
    let convention = ident(inner);
    if !convention.is_empty() {
        // `make(Node *parent)` holds a parameter: a pointer is called after.
        let after = skip_group(group, b'(', b')').trim_start();
        if !after.starts_with(['(', '[']) {
            return None;
        }
        inner = inner[convention.len()..].trim_start();
    }
    let name = ident(
        inner
            .strip_prefix(['*', '^'])?
            .trim_start_matches(['*', ' ']),
    );
    (!name.is_empty()).then_some((before, name))
}

/// Whether a block's header is a `struct` or `union` with no name of its own.
pub(crate) fn anonymous_block(header: &str) -> bool {
    let header = skip_modifiers(skip_macros(skip_modifiers(header)));
    ["struct", "union"]
        .into_iter()
        .filter_map(|word| keyword(header, word))
        .any(|tail| tail.trim().is_empty() || tail.trim_start().starts_with("__attribute__"))
}

/// Bytes read past an unnamed `typedef struct {` for the name after its `}`.
const MAX_BLOCK_BYTES: usize = 64 * 1024;

/// `typedef struct {...} Name;`, or `struct {...} name;` for a variable of an
/// unnamed type, named by what follows the block at `open`.
pub(crate) fn anonymous_typedef(header: &str, masked: &str, open: usize) -> Option<Decl> {
    let named = keyword(header, "typedef").map(str::trim_start);
    let rest = named.unwrap_or_else(|| skip_modifiers(skip_macros(skip_modifiers(header))));
    let (word, tail) = TYPE_WORDS
        .into_iter()
        .find_map(|word| Some((word, keyword(rest, word)?)))?;
    let kind = match (named, word) {
        (Some(_), "enum") => SymbolKind::Enum,
        (Some(_), _) => SymbolKind::Struct,
        // The values of an unnamed enum are declared around it.
        (None, "enum") => return None,
        (None, _) => SymbolKind::Variable,
    };
    let end = masked.floor_char_boundary(masked.len().min(open + MAX_BLOCK_BYTES));
    let after = skip_group(masked.get(open..end)?, b'{', b'}');
    let after = after.trim_start_matches(|c: char| c.is_whitespace() || c == '*');
    let exported = !header.starts_with("static");
    (tail.trim().is_empty() || tail.trim_start().starts_with("__attribute__"))
        .then(|| Decl::new(ident(after), kind, exported))
        .flatten()
}

/// What the names after a type's block declare.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Trailing {
    /// `typedef struct {...} name, *pointer;`.
    Typedef,
    /// `struct Node {...} root;`.
    Value(SymbolKind),
}

/// The names after a type's `{...}`, but the one already recorded.
pub(crate) fn trailing_names(text: &str, what: Trailing, known: Option<&str>) -> Vec<Decl> {
    let kind = match what {
        Trailing::Typedef => SymbolKind::Type,
        Trailing::Value(kind) => kind,
    };
    split_top(text, b',')
        .into_iter()
        .filter_map(|declared| {
            let declared = declared.split(['=', '[', ':']).next()?.trim();
            let name = trailing_ident(declared);
            let bare = declared.trim_start_matches(['*', ' ']) == name;
            let attribute = matches!(what, Trailing::Value(_))
                && (!bare || shouted(name) || name.starts_with("__"));
            Decl::new(name, kind, true).filter(|_| Some(name) != known && !attribute)
        })
        .collect()
}
