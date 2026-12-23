//! Outline rules for C, C++, Java, C#, Kotlin and Zig: type declarations,
//! namespaces, functions and methods recognized by their parameter list,
//! enum values, and the fields and globals recognized by a type before a name.
use super::{
    members::{Part, Place, offset_in, split_top},
    outline::{Decl, Scope, SymbolKind, before_paren, ident, keyword, skip_group},
};

const MODIFIERS: &[&str] = &[
    "public",
    "private",
    "protected",
    "internal",
    "static",
    "final",
    "abstract",
    "sealed",
    "open",
    "data",
    "inline",
    "virtual",
    "override",
    "extern",
    "constexpr",
    "consteval",
    "friend",
    "explicit",
    "export",
    "partial",
    "readonly",
    "async",
    "unsafe",
    "synchronized",
    "native",
    "transient",
    "volatile",
    "strictfp",
    "suspend",
    "operator",
    "infix",
    "tailrec",
    "lateinit",
    "annotation",
    "value",
    "inner",
    "default",
    "typedef",
    "pub",
    "noinline",
    "crossinline",
];

/// Words that start a statement, never a declaration.
const CONTROL: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "using",
    "lock",
    "foreach",
    "else",
    "do",
    "new",
    "throw",
    "case",
    "try",
    "when",
    "defer",
    "fixed",
    "checked",
    "unchecked",
    "assert",
    "delete",
    "goto",
    "await",
    "yield",
];

/// Words that look like a called name but never name a function.
const NOT_NAMES: &[&str] = &[
    "void",
    "sizeof",
    "typeof",
    "nameof",
    "alignof",
    "decltype",
    "static_assert",
    "synchronized",
];

pub(crate) fn classify_c(header: &str, _raw: &str, scope: Scope) -> Option<Decl> {
    let text = strip_preamble(header, true);
    let exported = scope.top_level && !text.split_whitespace().any(|w| w == "static");
    if let Some(value) = enum_value(text, scope) {
        return Some(value);
    }
    let rest = skip_modifiers(skip_access(text));
    if let Some(decl) = type_decl(rest, scope, exported, false) {
        return Some(decl);
    }
    if scope.outer()
        && !scope.statement
        && let Some(decl) = macro_function(rest)
    {
        return Some(decl);
    }
    if !(scope.outer() || scope.in_type()) {
        return (!scope.statement)
            .then(|| function(rest, scope, exported))
            .flatten();
    }
    let pointer = before_paren(rest).is_some_and(|before| rest[before.len()..].starts_with("(*"));
    (!pointer)
        .then(|| function(rest, scope, exported))
        .flatten()
        .or_else(|| variables(text, scope, exported))
}

pub(crate) fn classify_managed(header: &str, _raw: &str, scope: Scope) -> Option<Decl> {
    let text = strip_preamble(header, false);
    if let Some(value) = enum_value(text, scope) {
        return Some(value);
    }
    let exported = text.split_whitespace().any(|w| w == "public");
    let rest = skip_modifiers(text);
    if let Some(after) = keyword(rest, "record") {
        let decl = Decl::new(ident(after.trim_start()), SymbolKind::Class, exported)?;
        return Some(decl.with_parts(parameter_fields(header, after, last_word)));
    }
    if let Some(decl) = type_decl(rest, scope, exported, false) {
        return Some(decl);
    }
    if !scope.in_type() {
        return (!scope.statement)
            .then(|| function(rest, scope, exported))
            .flatten();
    }
    function(rest, scope, exported).or_else(|| variables(text, scope, exported))
}

pub(crate) fn classify_kotlin(header: &str, _raw: &str, scope: Scope) -> Option<Decl> {
    let text = strip_preamble(header, false);
    if let Some(value) = enum_value(text, scope) {
        return Some(value);
    }
    let exported = !text
        .split_whitespace()
        .any(|w| w == "private" || w == "internal");
    let rest = skip_modifiers(text);
    if let Some(name) = kotlin_property(rest) {
        let constant = name.chars().all(|c| !c.is_lowercase());
        let kind = match (scope.in_type(), scope.top_level) {
            (true, _) => SymbolKind::Field,
            (false, true) if constant => SymbolKind::Const,
            (false, true) => SymbolKind::Variable,
            (false, false) => return None,
        };
        return Decl::new(name, kind, exported);
    }
    if let Some(after) = keyword(rest, "fun") {
        let signature = before_paren(after)?;
        let signature = signature.trim();
        let signature = if signature.starts_with('<') {
            skip_group(signature, b'<', b'>').trim_start()
        } else {
            signature
        };
        let name = ident(signature.rsplit('.').next().unwrap_or(signature));
        let kind = method_or_function(scope);
        return Decl::new(name, kind, exported);
    }
    if let Some(after) = keyword(rest, "companion") {
        let rest = after.trim_start();
        let name = ident(keyword(rest, "object").unwrap_or(rest).trim_start());
        let name = if name.is_empty() { "Companion" } else { name };
        return Decl::new(name, SymbolKind::Class, exported);
    }
    let decl = type_decl(rest, scope, exported, true)?;
    Some(decl.with_parts(parameter_fields(header, rest, kotlin_property)))
}

/// The name a `val` or `var` declares, past the receiver of an extension.
fn kotlin_property(text: &str) -> Option<&str> {
    let text = skip_modifiers(strip_preamble(text, false));
    let text = keyword(text, "const").map_or(text, str::trim_start);
    let after = keyword(text, "val").or_else(|| keyword(text, "var"))?;
    let after = skip_group(after.trim_start(), b'<', b'>').trim_start();
    let end = after
        .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.')))
        .unwrap_or(after.len());
    let name = after[..end].rsplit('.').next()?;
    (!name.is_empty()).then_some(name)
}

/// The fields a type's own parameter list declares: a Kotlin `class A(val x:
/// Int)`, a Java or C# `record A(int x)`.
fn parameter_fields<'h>(
    header: &'h str,
    rest: &'h str,
    name_of: impl Fn(&'h str) -> Option<&'h str>,
) -> Vec<Part> {
    let Some(before) = before_paren(rest) else {
        return Vec::new();
    };
    let params = &rest[before.len()..];
    let inner = &params[1..params.len() - skip_group(params, b'(', b')').len()];
    split_top(inner.strip_suffix(')').unwrap_or(inner), b',')
        .into_iter()
        .filter_map(|param| {
            let name = name_of(param.trim())?;
            let start = offset_in(header, param.trim_start());
            let span = (start, start + param.trim().len());
            Some(Part::new(name, SymbolKind::Field, Place::Inside, span))
        })
        .collect()
}

/// The last word of a `Type name` parameter.
fn last_word(param: &str) -> Option<&str> {
    let param = param.split('=').next()?.trim_end();
    let name = trailing_ident(param);
    let typed = !param[..param.len() - name.len()].trim_end().is_empty();
    (typed && !name.is_empty()).then_some(name)
}

pub(crate) fn classify_zig(header: &str, raw: &str, scope: Scope) -> Option<Decl> {
    let exported = header.trim_start().starts_with("pub ");
    let rest = skip_modifiers(header.trim_start());
    if let Some(after) = rest.strip_prefix("fn ") {
        return Decl::new(
            ident(after.trim_start()),
            method_or_function(scope),
            exported,
        );
    }
    if keyword(rest, "test").is_some() && !scope.statement {
        let name = raw.split('"').nth(1).unwrap_or("test");
        return Decl::new(name, SymbolKind::Test, false);
    }
    let Some(after) = rest
        .strip_prefix("const ")
        .or_else(|| rest.strip_prefix("var "))
    else {
        let entry = scope.entries.filter(|_| scope.statement)?;
        let name = ident(rest);
        let tail = rest[name.len()..].trim_start();
        let fits = match entry {
            SymbolKind::Variant => tail.is_empty() || tail.starts_with('='),
            // A tag of a `union(enum)` may carry nothing.
            _ => tail.is_empty() || tail.starts_with(':'),
        };
        return fits.then(|| Decl::new(name, entry, exported)).flatten();
    };
    let name = ident(after.trim_start());
    let value = after.split_once('=').map_or("", |(_, value)| value).trim();
    if value.starts_with("@import") {
        return None;
    }
    let value = value
        .trim_start_matches("extern ")
        .trim_start_matches("packed ");
    let kind = match ident(value) {
        "struct" | "union" => SymbolKind::Struct,
        "enum" => SymbolKind::Enum,
        "opaque" => SymbolKind::Type,
        _ if scope.outer() || scope.in_type() => SymbolKind::Const,
        _ => return None,
    };
    Decl::new(name, kind, exported)
}

fn method_or_function(scope: Scope) -> SymbolKind {
    if scope.in_type() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    }
}

/// Drop preprocessor lines, annotations, attributes and `template<...>`.
fn strip_preamble(header: &str, preprocessor: bool) -> &str {
    let mut text = header.trim_start();
    loop {
        if preprocessor && text.starts_with('#') {
            text = text
                .split_once('\n')
                .map_or("", |(_, rest)| rest)
                .trim_start();
        } else if let Some(rest) = text.strip_prefix('@') {
            let name = rest
                .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
                .unwrap_or(rest.len());
            if &rest[..name] == "interface" {
                return text;
            }
            let after = rest[name..].trim_start();
            text = if after.starts_with('(') {
                skip_group(after, b'(', b')').trim_start()
            } else {
                after
            };
        } else if text.starts_with('[') {
            text = skip_group(text, b'[', b']').trim_start();
        } else if let Some(rest) = keyword(text, "template") {
            text = skip_group(rest.trim_start(), b'<', b'>').trim_start();
        } else {
            return text;
        }
    }
}

fn skip_modifiers(mut text: &str) -> &str {
    loop {
        let word_end = text
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(text.len());
        let word = &text[..word_end];
        if word.is_empty() || !MODIFIERS.contains(&word) {
            return text;
        }
        let rest = &text[word_end..];
        if !rest.starts_with(char::is_whitespace) {
            return text;
        }
        text = rest.trim_start();
    }
}

fn type_decl(rest: &str, scope: Scope, exported: bool, kotlin: bool) -> Option<Decl> {
    let (word, after) = rest.split_once(char::is_whitespace)?;
    let mut after = after.trim_start();
    let kind = match word {
        "class" | "record" | "object" => SymbolKind::Class,
        "struct" | "union" => SymbolKind::Struct,
        "interface" | "@interface" | "trait" => SymbolKind::Interface,
        "namespace" => SymbolKind::Namespace,
        "enum" => {
            after = after
                .strip_prefix("class ")
                .or_else(|| after.strip_prefix("struct "))
                .unwrap_or(after)
                .trim_start();
            SymbolKind::Enum
        }
        _ => return None,
    };
    if scope.statement && !kotlin {
        return None;
    }
    let name = if kind == SymbolKind::Namespace {
        qualified(after)
    } else {
        ident(after)
    };
    Decl::new(name, kind, exported)
}

fn qualified(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.' || c == ':'))
        .unwrap_or(text.len());
    &text[..end]
}

fn function(rest: &str, scope: Scope, exported: bool) -> Option<Decl> {
    let before = before_paren(rest)?.trim_end();
    if before.contains('=') && !before.contains("operator") {
        return None;
    }
    let mut tokens = before.split_whitespace();
    let last = tokens.next_back()?;
    let has_type = tokens.next().is_some();
    let qualified_member = last.contains("::");
    if !(has_type || qualified_member || scope.in_type()) {
        return None;
    }
    let tail = last
        .rsplit("::")
        .next()
        .unwrap_or(last)
        .rsplit('.')
        .next()
        .unwrap_or(last);
    let name = ident(tail.trim_start_matches(['*', '&', '~']));
    let reserved = NOT_NAMES.contains(&name) || CONTROL.contains(&name);
    if name.is_empty() || reserved || starts_with_control(before) {
        return None;
    }
    let kind = if scope.in_type() || qualified_member {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    Decl::new(name, kind, exported)
}

fn starts_with_control(before: &str) -> bool {
    before
        .split_whitespace()
        .next()
        .is_some_and(|first| CONTROL.contains(&first))
}

/// One value of the enclosing enum: a bare name, with a value, arguments or a
/// body of its own.
fn enum_value(text: &str, scope: Scope) -> Option<Decl> {
    let entry = scope.entries?;
    let name = ident(text);
    let tail = text[name.len()..].trim_start();
    let fits = tail.is_empty() || tail.starts_with(['=', '(']);
    let named = !name.starts_with(|c: char| c.is_ascii_digit());
    // A C enum with no name leaves its values in the scope around it.
    let exported = entry == SymbolKind::Const;
    (fits && named)
        .then(|| Decl::new(name, entry, exported))
        .flatten()
}

/// `text` past a C++ `public:`, `private:` or `protected:` label.
fn skip_access(mut text: &str) -> &str {
    while let Some(rest) = ["public", "private", "protected"]
        .into_iter()
        .find_map(|label| text.strip_prefix(label)?.trim_start().strip_prefix(':'))
        .filter(|rest| !rest.starts_with(':'))
    {
        text = rest.trim_start();
    }
    text
}

/// Statements that name a type before a word without declaring a variable.
const NOT_VARIABLES: &[&str] = &[
    "using",
    "friend",
    "namespace",
    "template",
    "import",
    "package",
    "goto",
    "break",
    "continue",
];

/// `Type name`, `Type a, *b = 1` or `Type (*name)(...)`: a field inside a
/// type, a global outside one, or the names of a `typedef`.
fn variables(text: &str, scope: Scope, exported: bool) -> Option<Decl> {
    let text = skip_access(text);
    let alias = keyword(text, "typedef");
    let rest = skip_modifiers(alias.map_or(text, str::trim_start));
    if starts_with_control(rest) || NOT_VARIABLES.contains(&ident(rest)) {
        return using_alias(rest, exported);
    }
    let mut declared = split_top(rest, b',').into_iter();
    let first = declared.next()?;
    let (name, typed) = declarator(first)?;
    if !typed {
        return None;
    }
    let forward = matches!(ident(first), "struct" | "class" | "enum" | "union");
    if forward && first.split_whitespace().count() < 3 && !first.contains(['*', '=']) {
        return None;
    }
    let constant = text.contains("const ") || text.contains("constexpr ");
    let kind = if alias.is_some() {
        SymbolKind::Type
    } else if scope.in_type() {
        SymbolKind::Field
    } else if constant {
        SymbolKind::Const
    } else {
        SymbolKind::Variable
    };
    let parts = declared
        .filter_map(|next| {
            let (name, _) = declarator(next)?;
            let start = offset_in(rest, next.trim_start()) + offset_in(text, rest);
            let span = (start, start + next.trim().len());
            Some(Part::new(name, kind, Place::Beside, span).within(text))
        })
        .collect();
    Decl::new(name, kind, exported).map(|decl| decl.with_parts(parts))
}

/// The name one declarator declares, and whether a type stands before it.
fn declarator(text: &str) -> Option<(&str, bool)> {
    let text = value_start(text).map_or(text, |at| &text[..at]).trim_end();
    if let Some((before, inner)) = text.split_once("(*").or_else(|| text.split_once("(^")) {
        let name = ident(inner.trim_start());
        return (!name.is_empty()).then_some((name, !before.trim().is_empty()));
    }
    let mut text = text;
    while text.ends_with(']') {
        text = text[..text.rfind('[')?].trim_end();
    }
    if before_paren(text).is_some() {
        return None;
    }
    let name = trailing_ident(text);
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let before = text[..text.len() - name.len()].trim_end();
    let typed = before
        .ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '>' | '*' | '&' | ']' | '?'));
    Some((name, typed))
}

/// Where a declarator's initializer or bit width starts, outside `<...>`.
fn value_start(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    (0..bytes.len()).find(|&at| match bytes[at] {
        b'=' => true,
        b':' => bytes.get(at + 1) != Some(&b':') && at > 0 && bytes[at - 1] != b':',
        _ => false,
    })
}

/// The identifier `text` ends with.
fn trailing_ident(text: &str) -> &str {
    let start = text
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
        .map_or(0, |(at, c)| at + c.len_utf8());
    &text[start..]
}

/// `using Name = Type`.
fn using_alias(text: &str, exported: bool) -> Option<Decl> {
    let after = keyword(text, "using")?.trim_start();
    let name = ident(after);
    after[name.len()..]
        .trim_start()
        .starts_with('=')
        .then(|| Decl::new(name, SymbolKind::Type, exported))
        .flatten()
}

/// `TEST(Suite, Name) {` and `SYSCALL_DEFINE3(read, ...) {`: a body whose
/// function an all-capitals macro names.
fn macro_function(rest: &str) -> Option<Decl> {
    let name = ident(rest);
    let args = rest[name.len()..].trim_start();
    let shouted = name.len() > 2 && !name.contains(|c: char| c.is_lowercase());
    if !shouted || !args.starts_with('(') || !skip_group(args, b'(', b')').trim().is_empty() {
        return None;
    }
    let inner = args.get(1..args.len().checked_sub(1)?)?;
    let mut args = split_top(inner, b',').into_iter().map(str::trim);
    let first = args.next().map(ident)?;
    if name.starts_with("TEST") || name.ends_with("TEST") {
        let test = args.next().map(ident).filter(|second| !second.is_empty());
        return Decl::new(test.unwrap_or(first), SymbolKind::Test, false);
    }
    Decl::new(first, SymbolKind::Function, true)
}

/// The macro a `#define` line names. A name with nothing after it that ends
/// like an include guard marks the file, not a macro.
pub(crate) fn define(line: &str) -> Option<Decl> {
    let after = line.strip_prefix('#')?.trim_start();
    let after = keyword(after, "define")?.trim_start();
    let name = ident(after);
    let guard = [
        "_H",
        "_H_",
        "_H__",
        "_HPP",
        "_HPP_",
        "_HH",
        "_INCLUDED",
        "_INCLUDED_",
    ];
    if after.len() == name.len() && guard.iter().any(|end| name.ends_with(end)) {
        return None;
    }
    Decl::new(name, SymbolKind::Macro, true)
}

/// Bytes read past an unnamed `typedef struct {` for the name after its `}`.
const MAX_TYPEDEF_BYTES: usize = 64 * 1024;

/// `typedef struct {...} Name;`, named by what follows the block at `open`.
pub(crate) fn anonymous_typedef(header: &str, masked: &str, open: usize) -> Option<Decl> {
    let rest = keyword(header, "typedef")?.trim_start();
    let (kind, tail) = ["struct", "union", "enum"]
        .into_iter()
        .find_map(|word| Some((word, keyword(rest, word)?)))?;
    let end = masked.floor_char_boundary(masked.len().min(open + MAX_TYPEDEF_BYTES));
    let after = skip_group(masked.get(open..end)?, b'{', b'}').trim_start();
    let name = ident(after);
    let kind = if kind == "enum" {
        SymbolKind::Enum
    } else {
        SymbolKind::Struct
    };
    tail.trim()
        .is_empty()
        .then(|| Decl::new(name, kind, true))
        .flatten()
}

/// Whether a block's header is an `enum` with no name of its own.
pub(crate) fn anonymous_enum(header: &str) -> bool {
    let header = keyword(header, "typedef").map_or(header, str::trim_start);
    let after = keyword(header, "enum").map(str::trim_start);
    after.is_some_and(|after| {
        after.is_empty() || after.starts_with(':') || matches!(after, "class" | "struct")
    })
}

/// The names after a `typedef struct {...}`, but the one already recorded.
pub(crate) fn typedef_names(text: &str, known: Option<&str>) -> Vec<Decl> {
    split_top(text, b',')
        .into_iter()
        .filter_map(|name| {
            let name = trailing_ident(name.trim());
            Decl::new(name, SymbolKind::Type, true).filter(|_| Some(name) != known)
        })
        .collect()
}

/// Whether a block only groups declarations: `extern "C" {` and an unnamed
/// C++ `namespace {`.
pub(crate) fn groups_declarations(header: &str) -> bool {
    let linkage = keyword(header, "extern").is_some_and(|rest| rest.trim().starts_with('"'));
    let inline = keyword(header, "inline").map_or(header, str::trim_start);
    linkage || inline == "namespace"
}
