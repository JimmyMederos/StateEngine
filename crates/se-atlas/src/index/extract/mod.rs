//! Pure-Rust extraction: one shared lexical and delimiter-depth scanner feeds
//! per-language outline rules, dual tokenization and import discovery.
//!
//! Extraction never fails a file: binary, minified and oversized inputs keep
//! their path and leading tokens with an explicit flag, and a panic in any rule
//! is contained to that file and reported as `EXTRACT_FAILED`.
mod c_family;
pub mod covers;
pub(crate) mod declared;
pub(crate) mod generic;
pub(crate) mod go;
pub mod imports;
pub(crate) mod js_ts;
pub(crate) mod lex;
mod manifests;
mod markup;
mod outline;
mod python;
pub(crate) mod reexport;
mod rust;
pub mod tokens;

pub use declared::display_name;
pub use generic::ImportSupport;
pub use outline::{Accuracy, Symbol, SymbolKind, find_word};
pub(crate) use outline::{find_words, parents_first};
use std::{borrow::Cow, collections::HashMap, fmt};

/// File flag bits stored in `files.flags`.
pub mod flags {
    pub const BINARY: u32 = 1;
    pub const MINIFIED: u32 = 1 << 1;
    pub const TRUNCATED: u32 = 1 << 2;
    pub const TEST: u32 = 1 << 3;
    pub const GENERATED: u32 = 1 << 4;
    pub const EXTRACT_FAILED: u32 = 1 << 5;
    /// The file carries inline unit tests (a Rust `#[cfg(..)]` naming `test`).
    pub const INLINE_TESTS: u32 = 1 << 6;
}

/// Raised whenever extraction changes its output, so stored indexes rebuild.
pub const EXTRACTOR_VERSION: i64 = 11;
const BINARY_SNIFF: usize = 8 * 1024;
const MAX_LINE: usize = 4 * 1024;
const MAX_TOKENIZE_BYTES: usize = 1 << 20;
const MAX_UNIQUE_TOKENS: usize = 65_536;
const MINIFIED_AVERAGE_LINE: usize = 300;
const MINIFIED_MIN_BYTES: usize = 8 * 1024;
const MINIFIED_PREFIX: usize = 64 * 1024;
/// Symbols beyond this many per file are dropped and the file is truncated.
pub const MAX_SYMBOLS: usize = 20_000;

/// An open, lowercase language name. Known names select outline rules; any
/// other well-formed name is kept and indexed as text.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LanguageTag(Cow<'static, str>);

impl LanguageTag {
    pub const TEXT: Self = Self(Cow::Borrowed("text"));

    /// Accept a user-supplied tag: 1 to 32 ASCII letters, digits, `+`, `#`,
    /// `-` or `_`, compared lowercase.
    pub fn new(tag: &str) -> Option<Self> {
        let valid = (1..=32).contains(&tag.len())
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+#-_".contains(&b));
        valid.then(|| Self(Cow::Owned(tag.to_ascii_lowercase())))
    }

    /// The tag a person's name for a language means: `js`, `C++` and `elisp`
    /// are `javascript`, `cpp` and `emacs-lisp`. `code` is every language read
    /// by its shape alone. `None` for a name no file would ever carry.
    pub fn named(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "text" => Some(Self::TEXT),
            "code" => Some(Self(Cow::Borrowed("code"))),
            name => generic::named(name).map(|grammar| Self(Cow::Borrowed(grammar.tag()))),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The language a root-relative path most likely holds.
    pub fn detect(path: &str) -> Self {
        Self(Cow::Borrowed(Grammar::detect(path).tag()))
    }
}

impl fmt::Display for LanguageTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// True when the path holds source in a language whose files reach each
/// other through module imports, so a same-directory file can use a name
/// without importing it. Prose, data and build files never qualify.
pub fn is_module_source(path: &str) -> bool {
    match Grammar::detect(path) {
        Grammar::Rust
        | Grammar::TypeScript
        | Grammar::JavaScript
        | Grammar::Python
        | Grammar::Go
        | Grammar::C
        | Grammar::Cpp
        | Grammar::Java
        | Grammar::Kotlin
        | Grammar::CSharp
        | Grammar::Zig => true,
        Grammar::Listed(spec) => spec.role == generic::Role::Code,
        Grammar::Text => !generic::is_prose_name(path),
        _ => false,
    }
}

/// True when the path holds prose or structured data rather than executable
/// source code. An ending nobody listed says neither: its text decides.
pub(crate) fn is_prose_or_data(path: &str) -> bool {
    match Grammar::detect(path) {
        Grammar::Markdown | Grammar::Json | Grammar::Toml | Grammar::Yaml => true,
        Grammar::Listed(spec) => spec.role == generic::Role::Data,
        Grammar::Text => generic::is_prose_name(path),
        _ => false,
    }
}

/// Whether two files are written in languages that call each other by name.
pub(crate) fn same_family(a: &str, b: &str) -> bool {
    Grammar::detect(a).family() == Grammar::detect(b).family()
}

/// How far the imports of `path` can be followed, so an answer can tell
/// "nothing imports it" from "cannot tell".
pub fn import_support(path: &str) -> ImportSupport {
    match Grammar::detect(path) {
        Grammar::Rust
        | Grammar::TypeScript
        | Grammar::JavaScript
        | Grammar::Python
        | Grammar::Go
        | Grammar::C
        | Grammar::Cpp
        | Grammar::Java
        | Grammar::Kotlin
        | Grammar::Zig => ImportSupport::Understood,
        Grammar::CSharp | Grammar::Shell | Grammar::Makefile => ImportSupport::Generic,
        Grammar::Listed(spec) => match spec.like {
            Some(_) => ImportSupport::Understood,
            None if spec.imports.is_empty() && spec.inner.is_empty() => {
                ImportSupport::NotUnderstood
            }
            None => ImportSupport::Generic,
        },
        Grammar::Markdown
        | Grammar::Toml
        | Grammar::Yaml
        | Grammar::Json
        | Grammar::Sql
        | Grammar::Dockerfile => ImportSupport::NotUnderstood,
        Grammar::Text if generic::is_prose_name(path) => ImportSupport::NotUnderstood,
        Grammar::Text => ImportSupport::Generic,
    }
}

/// Outline rules selected for one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Grammar {
    Rust,
    TypeScript,
    JavaScript,
    Python,
    Go,
    C,
    Cpp,
    Java,
    CSharp,
    Kotlin,
    Zig,
    Shell,
    Markdown,
    Toml,
    Yaml,
    Json,
    Sql,
    Makefile,
    Dockerfile,
    /// A language described by a row of `generic::table`, or guessed.
    Listed(&'static generic::Spec),
    Text,
}

/// Endings that say a file is a sample of what the name before them is.
const SAMPLES: &str = "in example sample dist template orig bak default flow";

impl Grammar {
    /// The language a path alone suggests.
    pub(crate) fn detect(path: &str) -> Self {
        let name = path.rsplit('/').next().unwrap_or(path);
        if let Some(grammar) = Self::by_name(name) {
            return grammar;
        }
        let Some((stem, ext)) = name.rsplit_once('.') else {
            return Self::Text;
        };
        let ext = ext.to_ascii_lowercase();
        if generic::listed(SAMPLES, &ext) && stem.contains('.') {
            return Self::detect(stem);
        }
        Self::by_extension(&ext)
    }

    /// The language of a file whose text is at hand: the path decides unless
    /// its ending is shared or unknown.
    pub(crate) fn detect_in(path: &str, text: &str) -> Self {
        generic::by_text(path, Self::detect(path), text)
    }

    /// The built-in language whose rules read this file's code: itself,
    /// unless a row says it is written like another or carries one.
    pub(crate) fn base(self) -> Self {
        let Self::Listed(spec) = self else {
            return self;
        };
        spec.like
            .or_else(|| generic::by_tag(spec.inner).map(Self::Listed))
            .unwrap_or(self)
    }

    /// The row describing this language, when it has one.
    pub(crate) fn listed(self) -> Option<&'static generic::Spec> {
        match self {
            Self::Listed(spec) => Some(spec),
            _ => None,
        }
    }

    /// The name shared by languages that call each other by name.
    fn family(self) -> &'static str {
        match self {
            Self::JavaScript => Self::TypeScript.tag(),
            Self::C => Self::Cpp.tag(),
            Self::Kotlin => Self::Java.tag(),
            Self::Listed(spec) => spec.family(),
            other => other.tag(),
        }
    }

    /// The built-in language with this tag.
    fn built_in(tag: &str) -> Option<Self> {
        const ALL: [Grammar; 19] = [
            Grammar::Rust,
            Grammar::TypeScript,
            Grammar::JavaScript,
            Grammar::Python,
            Grammar::Go,
            Grammar::C,
            Grammar::Cpp,
            Grammar::Java,
            Grammar::CSharp,
            Grammar::Kotlin,
            Grammar::Zig,
            Grammar::Shell,
            Grammar::Markdown,
            Grammar::Toml,
            Grammar::Yaml,
            Grammar::Json,
            Grammar::Sql,
            Grammar::Makefile,
            Grammar::Dockerfile,
        ];
        ALL.into_iter().find(|grammar| grammar.tag() == tag)
    }

    fn by_name(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "makefile" | "gnumakefile") {
            return Some(Self::Makefile);
        }
        if lower == "dockerfile" || lower.starts_with("dockerfile.") {
            return Some(Self::Dockerfile);
        }
        let built_in = match lower.as_str() {
            "cargo.lock" | "pipfile" => Self::Toml,
            "kbuild" => Self::Makefile,
            "containerfile" => Self::Dockerfile,
            ".bashrc" | ".bash_profile" | ".bash_aliases" | ".zshrc" | ".zshenv" | ".zprofile"
            | ".profile" | ".envrc" | "pkgbuild" => Self::Shell,
            ".clang-format" | ".clang-tidy" => Self::Yaml,
            ".babelrc" | ".eslintrc" | ".prettierrc" | ".swcrc" => Self::Json,
            "sconstruct" | "sconscript" | "wscript" => Self::Python,
            _ => return generic::by_name(&lower).map(Self::Listed),
        };
        Some(built_in)
    }

    fn by_extension(ext: &str) -> Self {
        match ext {
            "rs" => Self::Rust,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "js" | "jsx" | "mjs" | "cjs" | "es6" | "jsm" => Self::JavaScript,
            "py" | "pyi" | "pyw" | "pyx" | "pxd" | "pxi" | "gyp" | "gypi" => Self::Python,
            "go" => Self::Go,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" | "ipp" | "c++" | "h++" | "inl" | "tpp"
            | "tcc" | "txx" | "ixx" | "cppm" | "ino" | "pde" => Self::Cpp,
            "java" => Self::Java,
            "cs" | "csx" => Self::CSharp,
            "kt" | "kts" => Self::Kotlin,
            "zig" => Self::Zig,
            "sh" | "bash" | "zsh" | "ksh" | "ash" | "dash" | "bats" | "ebuild" | "eclass" => {
                Self::Shell
            }
            "md" | "markdown" => Self::Markdown,
            "toml" => Self::Toml,
            "yaml" | "yml" => Self::Yaml,
            "json" | "jsonc" => Self::Json,
            "sql" | "psql" | "pgsql" | "ddl" | "dml" | "plsql" | "pls" | "pks" | "pkb" | "tsql"
            | "mysql" | "hql" | "cql" | "bteq" => Self::Sql,
            "mk" | "mak" => Self::Makefile,
            "dockerfile" => Self::Dockerfile,
            _ => generic::by_extension(ext).map_or(Self::Text, Self::Listed),
        }
    }

    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Java => "java",
            Self::CSharp => "csharp",
            Self::Kotlin => "kotlin",
            Self::Zig => "zig",
            Self::Shell => "shell",
            Self::Markdown => "markdown",
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Json => "json",
            Self::Sql => "sql",
            Self::Makefile => "makefile",
            Self::Dockerfile => "dockerfile",
            Self::Listed(spec) => spec.tag,
            Self::Text => "text",
        }
    }
}

/// One import spelling as written, before resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportSpec {
    pub spelling: String,
    pub kind: ImportKind,
    pub reexport: bool,
    /// Structured wildcard, selective `(source, exported)`, and namespace
    /// re-export bindings for this spelling.
    pub reexport_spec: reexport::ReexportSpec,
}

/// How an import was written; stored as `imp.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportKind {
    /// `use`, `import`, `from ... import`, `#include` and similar.
    Import = 1,
    /// A child module declaration such as Rust `mod foo;`.
    Module = 2,
    /// A runtime load such as `require()` or `import()`.
    Dynamic = 3,
}

impl ImportKind {
    /// The kind stored as `code` in `imp.kind`.
    pub fn from_code(code: i64) -> Option<Self> {
        [Self::Import, Self::Module, Self::Dynamic]
            .into_iter()
            .find(|kind| *kind as i64 == code)
    }
}

/// Everything extracted from one file.
#[derive(Debug)]
pub struct Extracted {
    pub lang: LanguageTag,
    pub flags: u32,
    /// BLAKE3 of the bytes read.
    pub hash: [u8; 32],
    /// Lowercase tokens with their term frequency, sorted by token.
    pub tokens: Vec<(String, u32)>,
    pub accuracy: Accuracy,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<ImportSpec>,
}

/// The 16-byte stable key of a root-relative path.
pub fn file_key(path: &str) -> [u8; 16] {
    let digest = blake3::hash(path.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest.as_bytes()[..16]);
    key
}

/// Extract one file. `prefix_only` reports that the reader kept only the
/// leading bytes of a larger file. A panic anywhere in extraction is
/// contained: the file keeps its path tokens and is flagged `EXTRACT_FAILED`.
pub fn extract(path: &str, bytes: &[u8], prefix_only: bool) -> Extracted {
    std::panic::catch_unwind(|| extract_guarded(path, bytes, prefix_only))
        .unwrap_or_else(|_| failed(path, bytes))
}

fn shell(grammar: Grammar, bytes: &[u8], flags: u32, counts: HashMap<String, u32>) -> Extracted {
    Extracted {
        lang: LanguageTag(Cow::Borrowed(grammar.tag())),
        flags,
        hash: *blake3::hash(bytes).as_bytes(),
        tokens: tokens::sorted(counts),
        accuracy: outline::accuracy_of(grammar),
        symbols: Vec::new(),
        imports: Vec::new(),
    }
}

fn failed(path: &str, bytes: &[u8]) -> Extracted {
    let mut counts = HashMap::new();
    tokens::tokenize(path, &mut counts);
    shell(Grammar::detect(path), bytes, flags::EXTRACT_FAILED, counts)
}

fn extract_guarded(path: &str, bytes: &[u8], prefix_only: bool) -> Extracted {
    let grammar = Grammar::detect(path);
    let mut counts = HashMap::new();
    tokens::tokenize(path, &mut counts);
    if bytes[..bytes.len().min(BINARY_SNIFF)].contains(&0) {
        return shell(grammar, bytes, flags::BINARY, counts);
    }
    let body = bytes.strip_prefix("\u{feff}".as_bytes()).unwrap_or(bytes);
    let text = String::from_utf8_lossy(body);
    let grammar = generic::by_text(path, grammar, &text);
    if minified(&text) {
        tokens::tokenize(char_prefix(&text, MINIFIED_PREFIX), &mut counts);
        return shell(grammar, bytes, flags::TRUNCATED | flags::MINIFIED, counts);
    }
    if lock_file(path) {
        // Generated dependency pins: searchable, but an outline is noise.
        tokens::tokenize(&text, &mut counts);
        return shell(grammar, bytes, flags::GENERATED, counts);
    }
    if prefix_only {
        tokens::tokenize(char_prefix(&text, MINIFIED_PREFIX), &mut counts);
        return shell(grammar, bytes, flags::TRUNCATED, counts);
    }
    match std::panic::catch_unwind(|| extract_text(path, &text, grammar)) {
        Ok(full) => {
            for (token, tf) in full.tokens {
                *counts.entry(token).or_insert(0) += tf;
            }
            let mut out = shell(grammar, bytes, full.flags, counts);
            out.symbols = full.symbols;
            out.imports = full.imports;
            out
        }
        Err(_) => shell(grammar, bytes, flags::EXTRACT_FAILED, counts),
    }
}

struct FullText {
    tokens: HashMap<String, u32>,
    flags: u32,
    symbols: Vec<Symbol>,
    imports: Vec<ImportSpec>,
}

fn insert_synthetic_token(tokens: &mut HashMap<String, u32>, token: String) {
    let token = token.to_lowercase();
    if token.len() > tokens::MAX_TOKEN_BYTES {
        return;
    }
    if let Some(tf) = tokens.get_mut(&token) {
        *tf = tf.saturating_add(1);
    } else if tokens.len() < MAX_UNIQUE_TOKENS {
        tokens.insert(token, 1);
    }
}

fn is_ident_start(c: char, allow_dollar: bool) -> bool {
    c.is_alphabetic() || c == '_' || (allow_dollar && c == '$')
}

fn is_ident_cont(c: char, allow_dollar: bool) -> bool {
    c.is_alphanumeric() || c == '_' || (allow_dollar && c == '$')
}

fn is_go_keyword(word: &str) -> bool {
    matches!(
        word,
        "break"
            | "case"
            | "chan"
            | "const"
            | "continue"
            | "default"
            | "defer"
            | "else"
            | "fallthrough"
            | "for"
            | "func"
            | "go"
            | "goto"
            | "if"
            | "import"
            | "interface"
            | "map"
            | "package"
            | "range"
            | "return"
            | "select"
            | "struct"
            | "switch"
            | "type"
            | "var"
    )
}

fn read_ident(text: &str, start: usize, allow_dollar: bool) -> Option<(&str, usize)> {
    let rest = text.get(start..)?;
    let first = rest.chars().next()?;
    if !is_ident_start(first, allow_dollar) {
        return None;
    }
    let rel_end = rest
        .char_indices()
        .find(|(_, c)| !is_ident_cont(*c, allow_dollar))
        .map_or(rest.len(), |(i, _)| i);
    Some((&rest[..rel_end], start + rel_end))
}

fn skip_ws(text: &str, pos: usize) -> usize {
    let Some(rest) = text.get(pos..) else {
        return pos;
    };
    pos + rest
        .char_indices()
        .find(|(_, c)| !c.is_whitespace())
        .map_or(rest.len(), |(i, _)| i)
}

fn ends_with_word(before: &str, word: &str) -> bool {
    let Some(prefix) = before.strip_suffix(word) else {
        return false;
    };
    prefix
        .chars()
        .next_back()
        .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
}

fn member_separator(grammar: Grammar, tail: &str) -> Option<usize> {
    match grammar {
        Grammar::JavaScript | Grammar::TypeScript => {
            if tail.starts_with("?.") && !tail.starts_with("?..") {
                Some(2)
            } else if tail.starts_with('.') && !tail.starts_with("..") {
                Some(1)
            } else {
                None
            }
        }
        Grammar::Python | Grammar::Go => {
            (tail.starts_with('.') && !tail.starts_with("..")).then_some(1)
        }
        Grammar::Rust => (tail.starts_with("::") && !tail.starts_with(":::")).then_some(2),
        _ => None,
    }
}

fn record_qualified_member_tokens(
    grammar: Grammar,
    masked: &str,
    tokens: &mut HashMap<String, u32>,
) {
    if !matches!(
        grammar,
        Grammar::JavaScript | Grammar::TypeScript | Grammar::Python | Grammar::Rust | Grammar::Go
    ) {
        return;
    }
    if grammar == Grammar::Go
        && let Some(pkg) = go::package_name(masked)
    {
        insert_synthetic_token(tokens, format!(".@{pkg}"));
    }
    let allow_dollar = matches!(grammar, Grammar::JavaScript | Grammar::TypeScript);
    let mut pos = 0usize;
    while pos < masked.len() {
        let Some((recv, recv_end)) = read_ident(masked, pos, allow_dollar) else {
            let step = masked
                .get(pos..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            pos += step;
            continue;
        };
        let before = masked[..pos].trim_end();
        let after_dot = before.ends_with('.');
        if grammar == Grammar::Go
            && !after_dot
            && !is_go_keyword(recv)
            && !ends_with_word(before, "package")
        {
            insert_synthetic_token(tokens, format!(".!{recv}"));
        }
        let sep_pos = skip_ws(masked, recv_end);
        let tail = masked.get(sep_pos..).unwrap_or("");
        if let Some(sep_len) = member_separator(grammar, tail) {
            let mem_pos = skip_ws(masked, sep_pos + sep_len);
            if let Some((member, _)) = read_ident(masked, mem_pos, allow_dollar)
                && (grammar != Grammar::Go || !after_dot)
            {
                insert_synthetic_token(tokens, format!(".{recv}.{member}"));
                pos = mem_pos;
                continue;
            }
        }
        pos = recv_end;
    }
}

fn extract_text(path: &str, text: &str, grammar: Grammar) -> FullText {
    let mut tokens = HashMap::new();
    let mut tokens_truncated = text.len() > MAX_TOKENIZE_BYTES;
    let body = if tokens_truncated {
        char_prefix(text, MAX_TOKENIZE_BYTES)
    } else {
        text
    };
    if tokens::tokenize_bounded(body, &mut tokens, MAX_UNIQUE_TOKENS) {
        tokens_truncated = true;
    }
    let masked = lex::mask_for(grammar, text);
    record_qualified_member_tokens(grammar.base(), &masked, &mut tokens);
    if let Some(spec) = grammar.base().listed() {
        generic::punctuated_names(spec, &masked, |name| {
            if !tokens.contains_key(&name.to_lowercase()) {
                insert_synthetic_token(&mut tokens, name.to_owned());
            }
        });
    }
    let (mut symbols, truncated) = generic::embed::outline(grammar, path_stem(path), text)
        .unwrap_or_else(|| outline::outline(grammar.base(), text, &masked));
    outline::assign_keys(path, &mut symbols);
    let (imports, imports_truncated) = imports::extract_imports(grammar, text, &masked);
    for imp in &imports {
        if imp.reexport_spec.dynamic_default {
            insert_synthetic_token(&mut tokens, format!(".={}", imp.spelling));
        }
    }
    for symbol in &symbols {
        if !symbol.name.is_empty() {
            *tokens.entry(symbol.name.to_lowercase()).or_insert(0) += 1;
        }
    }
    let mut flags = covers::test_flags(path, &masked);
    if truncated || imports_truncated || tokens_truncated {
        flags |= self::flags::TRUNCATED;
    }
    if generated(path, text) {
        flags |= self::flags::GENERATED;
    }
    FullText {
        tokens,
        flags,
        symbols,
        imports,
    }
}

/// The file's name without its folder and ending.
fn path_stem(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.split('.').next().unwrap_or(name)
}

fn minified(text: &str) -> bool {
    let mut non_empty = 0usize;
    let mut long_lines = 0usize;
    let mut normal_lines = 0usize;
    let mut longest = 0usize;
    for line in text.split('\n') {
        let len = line.len();
        longest = longest.max(len);
        if line.trim().is_empty() {
            continue;
        }
        non_empty += 1;
        if len > MINIFIED_AVERAGE_LINE {
            long_lines += 1;
        }
        if len <= MAX_LINE {
            normal_lines += 1;
        }
    }
    if non_empty == 0 {
        return false;
    }
    (non_empty == 1 && longest > MAX_LINE)
        || (text.len() >= MINIFIED_MIN_BYTES && (normal_lines == 0 || long_lines * 2 > non_empty))
}

const LOCK_FILES: &str = "Cargo.lock package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock poetry.lock Pipfile.lock uv.lock Gemfile.lock composer.lock go.sum flake.lock";

fn lock_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    LOCK_FILES.split(' ').any(|lock| lock == name)
}

fn generated(path: &str, text: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let head = char_prefix(text, 1024);
    name.ends_with(".min.js")
        || name.ends_with(".pb.go")
        || name.contains("_generated.")
        || name == "package-lock.json"
        || head.contains("@generated")
        || head.contains("DO NOT EDIT")
}

/// The longest prefix of at most `limit` bytes that ends on a char boundary.
pub fn char_prefix(text: &str, limit: usize) -> &str {
    &text[..text.floor_char_boundary(limit)]
}
