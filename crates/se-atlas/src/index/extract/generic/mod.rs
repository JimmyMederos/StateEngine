//! Languages described by data instead of code.
//!
//! A [`Spec`] says how a language writes comments and strings, which words
//! lead its declarations and imports, and how a declared body ends. One
//! engine reads every spec, so a new language is a few rows in `table`, not
//! a new module. A file no row claims is read by a spec learned from its own
//! text ([`learn`]), and a file that carries several languages is split into
//! them first ([`embed`]).
//!
//! What comes out is [`Accuracy::Heuristic`](super::Accuracy) for code: it
//! follows the way the language is normally written, not its full grammar.
mod body;
pub(crate) mod embed;
mod flow;
#[cfg(test)]
mod growth;
pub(crate) mod imports;
mod learn;
mod members;
mod outline;
mod pattern;
pub(super) mod resolve;
mod sniff;
mod source;
mod special;
pub(crate) mod spelling;
mod table;
pub(super) mod tests_of;

pub(crate) use outline::declares;
pub(super) use outline::outline;
pub(super) use sniff::named;
pub(crate) use source::first_word;

use super::{Grammar, SymbolKind, lex::LexSpec};
use std::{collections::HashMap, fmt, sync::LazyLock};

/// How a language differs from the plain reading of its forms.
pub(crate) mod trait_of {
    /// Keywords and names ignore case.
    pub const FOLDS_CASE: u32 = 1;
    /// A call needs no parentheses: `puts x`, `(f x)`, `f x`.
    pub const BARE_CALLS: u32 = 1 << 1;
    /// `Type name(args) {` declares a function.
    pub const TYPED_FUNCTIONS: u32 = 1 << 2;
    /// `name(args) {` declares one too, inside a type.
    pub const BARE_METHODS: u32 = 1 << 3;
    /// `name :: Type` and `name args = body` at the left margin.
    pub const EQUATIONS: u32 = 1 << 4;
    /// `name(args) -> body.` clauses.
    pub const CLAUSES: u32 = 1 << 5;
    /// `type T = A | B of int`: each alternative is a variant.
    pub const SUM_TYPES: u32 = 1 << 6;
    /// An enum's body lists its values.
    pub const ENUM_BODY: u32 = 1 << 7;
    /// `@name(...)`, `#[...]` and `[[...]]` may lead a declaration.
    pub const DECORATORS: u32 = 1 << 8;
    /// Declarations of one name in a row are the clauses of one function.
    pub const MANY_CLAUSES: u32 = 1 << 9;
    /// Files of one directory see each other's names without an import.
    pub const SHARES_FOLDER: u32 = 1 << 10;
    /// Style rules: `.name {` and `#name {`.
    pub const SELECTORS: u32 = 1 << 11;
    /// Markup elements: headings, `id="..."`.
    pub const ELEMENTS: u32 = 1 << 12;
    /// `[section]` and `key = value`.
    pub const SETTINGS: u32 = 1 << 13;
    /// `\section{Title}`.
    pub const TEX: u32 = 1 << 14;
    /// The spec was guessed from one file's text.
    pub const LEARNED: u32 = 1 << 15;
    /// `end` names what it ends: `End Sub`, `end function`, `endmodule`.
    pub const TYPED_ENDS: u32 = 1 << 16;
    /// Names may start with a digit (COBOL paragraphs, batch labels).
    pub const DIGIT_NAMES: u32 = 1 << 17;
    /// A function's name is the first part of `- (T)name:(A)a other:(B)b`.
    pub const SELECTOR_METHODS: u32 = 1 << 18;
    /// A dotted import may leave out leading parts of its path, as a root
    /// namespace maps to a source folder.
    pub const ROOT_PREFIX: u32 = 1 << 19;
    /// A call holding `name = "x"` declares the build target `x`.
    pub const NAMED_CALLS: u32 = 1 << 20;
    /// Labels and macros of an assembler.
    pub const LABELS: u32 = 1 << 21;
    /// The file carries other languages; see [`embed`](super::embed).
    pub const CARRIES: u32 = 1 << 22;
    /// Code names another module where it uses it, without importing it.
    pub const NAMES_MODULES: u32 = 1 << 23;
}

/// How the text a declaration covers ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    /// At the `}` matching its `{`.
    Braces,
    /// Where indentation returns to the declaration's own.
    Indent,
    /// At a closing word on the declaration's own column.
    End {
        close: &'static str,
        /// Words on that column that continue the body.
        middle: &'static str,
        /// Words of which one must lead or end the header for it to have a
        /// body at all; empty when every declaration has one.
        needs: &'static str,
    },
    /// At the parenthesis closing the one it starts with.
    Parens,
    /// At a full stop that ends a line.
    Dot,
    /// With its own statement.
    Line,
    /// At the first `;` outside brackets.
    Semicolon,
    /// With the next line that starts with this text.
    Until(&'static str),
    /// Before the next declaration of the same rank.
    Section,
}

/// One way to declare something: a pattern (see [`pattern`]), what it
/// declares, and how its body ends when that differs from the language's.
pub(crate) struct Form {
    pub pattern: &'static str,
    pub kind: SymbolKind,
    pub shape: Option<Shape>,
}

/// A declaration with the language's usual body.
pub(crate) const fn def(pattern: &'static str, kind: SymbolKind) -> Form {
    Form {
        pattern,
        kind,
        shape: None,
    }
}

/// A declaration that ends with its statement.
pub(crate) const fn one(pattern: &'static str, kind: SymbolKind) -> Form {
    Form {
        pattern,
        kind,
        shape: Some(Shape::Line),
    }
}

/// A declaration that runs to the next one of its rank.
pub(crate) const fn part(pattern: &'static str, kind: SymbolKind) -> Form {
    Form {
        pattern,
        kind,
        shape: Some(Shape::Section),
    }
}

/// A declaration with a body of its own kind.
pub(crate) const fn with(pattern: &'static str, kind: SymbolKind, shape: Shape) -> Form {
    Form {
        pattern,
        kind,
        shape: Some(shape),
    }
}

/// A line that looks like a declaration and is none.
pub(crate) const fn none(pattern: &'static str) -> Form {
    one(pattern, SymbolKind::Item)
}

/// What a file of the language is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// Code that code elsewhere can call.
    Code,
    /// Settings, documents and styles: they call nothing.
    Data,
}

pub(crate) struct Spec {
    pub tag: &'static str,
    /// Space-separated file extensions, whole file names and `#!`
    /// interpreters, all lowercase.
    pub ext: &'static str,
    pub names: &'static str,
    pub run: &'static str,
    pub lex: LexSpec,
    /// Characters a name may hold beyond letters, digits and `_`.
    pub name_chars: &'static str,
    /// What parts a scope from the name it holds, longest first: `s:save`,
    /// `shop::pay`. The last part is the name.
    pub scopes: &'static [&'static str],
    pub shape: Shape,
    /// Words that may stand before a declaring keyword.
    pub mods: &'static str,
    /// Words of which one is needed to export; empty when names are exported
    /// unless marked private.
    pub public: &'static str,
    pub forms: &'static [Form],
    /// Import patterns; see [`imports`].
    pub imports: &'static [&'static str],
    /// Folders a dotted or bare import may start from, beside the root and
    /// the importing file's own.
    pub roots: &'static str,
    /// File stems that stand for their folder: `init`, `mod`, `default`.
    pub index: &'static str,
    pub traits: u32,
    pub role: Role,
    /// Languages of one family call each other by name; empty for its own.
    pub family: &'static str,
    /// A built-in language whose rules fit this one as they are.
    pub like: Option<Grammar>,
    /// The tag of the row that reads the code this file carries.
    pub inner: &'static str,
}

impl Spec {
    /// The row every other row starts from.
    pub const NONE: Self = Self {
        tag: "text",
        ext: "",
        names: "",
        run: "",
        lex: LexSpec::PLAIN,
        name_chars: "",
        scopes: &[],
        shape: Shape::Braces,
        mods: "",
        public: "",
        forms: &[],
        imports: &[],
        roots: "",
        index: "",
        traits: 0,
        role: Role::Code,
        family: "",
        like: None,
        inner: "",
    };

    pub fn is(&self, one: u32) -> bool {
        self.traits & one != 0
    }

    /// Whether `c` continues a name of this language.
    pub fn name_char(&self, c: char) -> bool {
        c.is_alphanumeric() || c == '_' || self.name_chars.contains(c)
    }

    pub fn family(&self) -> &'static str {
        if self.family.is_empty() {
            self.tag
        } else {
            self.family
        }
    }
}

/// Specs live in tables and are told apart by where they are.
impl PartialEq for Spec {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Spec {}

impl fmt::Debug for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag)
    }
}

/// How far the imports of one file can be followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportSupport {
    /// The language's own rules find imports and the files they name.
    Understood,
    /// Imports are read by pattern and matched to files by name and folder;
    /// one that fits several files is left unresolved.
    Generic,
    /// No rule reads this file's imports, so finding none says nothing.
    NotUnderstood,
}

/// Whether `word` is one of the space-separated `list`.
pub(crate) fn listed(list: &str, word: &str) -> bool {
    !word.is_empty() && list.split(' ').any(|entry| entry == word)
}

struct Lookup {
    ext: HashMap<&'static str, &'static Spec>,
    names: HashMap<&'static str, &'static Spec>,
    run: HashMap<&'static str, &'static Spec>,
    tags: HashMap<&'static str, &'static Spec>,
}

/// The first row naming an extension owns it; [`sniff::settle`] looks at the
/// text when several languages share one.
static LOOKUP: LazyLock<Lookup> = LazyLock::new(|| {
    let mut found = Lookup {
        ext: HashMap::new(),
        names: HashMap::new(),
        run: HashMap::new(),
        tags: HashMap::new(),
    };
    for spec in table::all() {
        found.tags.entry(spec.tag).or_insert(spec);
        for (list, map) in [
            (spec.ext, &mut found.ext),
            (spec.names, &mut found.names),
            (spec.run, &mut found.run),
        ] {
            for key in list.split(' ').filter(|key| !key.is_empty()) {
                map.entry(key).or_insert(spec);
            }
        }
    }
    found
});

/// Endings and names of files that hold prose or records, never code.
const PROSE: &str = "txt text rst adoc asciidoc org textile wiki log out csv tsv psv dat po pot srt vtt eml mbox \
    ics vcf bib ris diff patch rej sum sha256 sha512 sha1 md5 asc pem crt cer key pub sig lst man 1 2 3 4 5 6 7 8 \
    stderr stdout snap ndjson jsonl geojson map har dic aff ftl strings xliff lock license rtf svg \
    pod ps eps afm xpm xbm page dtd ent pc la";
const PROSE_NAMES: &str = "license licence copying copyright readme changelog changes history news authors \
    contributors credits notice todo install thanks maintainers version codeowners owners patents unlicense";

/// The language a file name belongs to, by whole name first.
pub(super) fn by_name(lower: &str) -> Option<&'static Spec> {
    if let Some(spec) = LOOKUP.names.get(lower) {
        return Some(spec);
    }
    // `.env.example` and `.env.local` are settings like `.env`.
    let env = lower.starts_with(".env") && !lower.ends_with(".rs");
    env.then(|| LOOKUP.names.get(".env").copied()).flatten()
}

pub(super) fn by_extension(ext: &str) -> Option<&'static Spec> {
    LOOKUP.ext.get(ext).copied()
}

pub(crate) fn by_tag(tag: &str) -> Option<&'static Spec> {
    LOOKUP.tags.get(tag).copied()
}

/// Whether a page or component keeps what its script declares to itself, so
/// that a `url` in it says nothing of a test naming a `url`.
pub(crate) fn keeps_names(path: &str) -> bool {
    matches!(Grammar::detect(path), Grammar::Listed(spec) if spec.is(trait_of::CARRIES))
}

/// Whether the name alone says the file is prose or records.
pub(super) fn is_prose_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name.as_str(), ""));
    listed(PROSE, ext) && !ext.is_empty() || listed(PROSE_NAMES, stem) || listed(PROSE_NAMES, ext)
}

/// The language of `text` when its path does not settle it: a shared
/// extension, a `#!` line, an editor's mode line, or no known name at all.
pub(super) fn by_text(path: &str, known: Grammar, text: &str) -> Grammar {
    let grammar = match known {
        Grammar::Text if is_prose_name(path) => return known,
        Grammar::Text => sniff::declared(text)
            .or_else(|| learn::learned(text).map(Grammar::Listed))
            .unwrap_or(known),
        other => other,
    };
    sniff::settle(path, grammar, text)
}

/// Whether [`by_text`] may answer anything but `known`.
pub(super) fn open(path: &str, known: Grammar) -> bool {
    known == Grammar::Text && !is_prose_name(path) || sniff::shared(path).is_some()
}

/// Feed `each` name that holds a character the tokenizer splits at, such as
/// `valid?`, `string->list` or `foldl'`, so a search for it finds its users.
pub(super) fn punctuated_names(spec: &Spec, masked: &str, mut each: impl FnMut(&str)) {
    if spec.name_chars.chars().all(|c| c == '-') && spec.shape != Shape::Parens {
        return;
    }
    let mut start = None;
    let ends = masked.char_indices().chain([(masked.len(), ' ')]);
    for (at, c) in ends {
        if spec.name_char(c) {
            start.get_or_insert(at);
            continue;
        }
        let Some(name) = start.take().and_then(|from| masked.get(from..at)) else {
            continue;
        };
        let name = name.trim_end_matches([':', '.', ',']);
        let marked = name.contains(|c: char| !(c.is_alphanumeric() || c == '_'));
        if marked && name.contains(char::is_alphanumeric) {
            each(name);
        }
    }
}
