//! Rust outline rules: items, `impl` blocks named by their self type, trait
//! and impl methods, bodyless `mod`, `struct`, `type`, `const` items, enum
//! values and struct fields.
pub(crate) mod macros;

use super::outline::{self, Decl, Scope, SymbolKind, skip_group};

/// Words that name something only as `r#word`.
const RESERVED: &str = "as break const continue else enum extern false fn for if impl in let loop match mod \
    move mut pub ref return static struct trait true type unsafe use where while async await dyn abstract \
    become box do final gen macro override priv try typeof unsized virtual yield";

/// The name that leads `text`. A raw one keeps its `r#` where the bare word
/// is a keyword, so a search for its uses is not a search for every `match`;
/// `r#start` and `start` are one name.
pub(super) fn ident(text: &str) -> &str {
    let Some(rest) = text.strip_prefix("r#") else {
        return outline::ident(text);
    };
    let name = outline::ident(rest);
    if RESERVED.split_ascii_whitespace().any(|word| word == name) {
        text.get(..2 + name.len()).unwrap_or(name)
    } else {
        name
    }
}

/// Each keyword used as a name, spelled `r#match`.
pub(super) fn raw_names(masked: &str) -> impl Iterator<Item = &str> {
    let raw = masked.match_indices("r#").map(|(at, _)| at);
    raw.filter(|at| !masked[..*at].ends_with(is_name))
        .filter_map(|at| masked.get(at..).map(ident))
        .filter(|name| name.starts_with("r#"))
}

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

pub(crate) fn classify(header: &str, _raw: &str, scope: Scope) -> Option<Decl> {
    let rest = strip_attributes(header);
    let (exported, visible) = visibility(rest);
    let rest = qualifiers(visible);
    let (keyword, after) = split_word(rest);
    let after = after.trim_start();
    let (name, kind) = match keyword {
        "fn" if scope.in_type() => (ident(after), SymbolKind::Method),
        "impl" if !scope.statement => (impl_name(after), SymbolKind::Impl),
        "enum" | "trait" if scope.statement => return None,
        "macro_rules!" => (ident(after), SymbolKind::Macro),
        // `static ref NAME`, as lazily built statics are written.
        "static" => {
            let after = ["ref ", "mut "]
                .into_iter()
                .find_map(|word| after.strip_prefix(word))
                .map_or(after, str::trim_start);
            (ident(after), SymbolKind::Variable)
        }
        _ => match (item_kind(keyword), scope.entries) {
            (Some(kind), _) => (ident(after), kind),
            (None, Some(entry)) => return member(visible, entry, scope, exported),
            (None, None) => return None,
        },
    };
    // `$name` in a macro's rules stands for no name of its own.
    if name == "_" || name.contains('$') {
        return None;
    }
    Decl::new(name, kind, exported && kind != SymbolKind::Impl)
}

/// The kind an item keyword declares.
fn item_kind(keyword: &str) -> Option<SymbolKind> {
    Some(match keyword {
        "fn" => SymbolKind::Function,
        "struct" | "union" => SymbolKind::Struct,
        "enum" => SymbolKind::Enum,
        "trait" => SymbolKind::Interface,
        "mod" => SymbolKind::Module,
        "type" => SymbolKind::Type,
        "const" => SymbolKind::Const,
        "static" => SymbolKind::Variable,
        _ => return None,
    })
}

/// A value of the enclosing enum (`Name`, `Name(..)`, `Name { .. }`,
/// `Name = 1`) or a field of the enclosing struct (`name: Type`).
fn member(text: &str, entry: SymbolKind, scope: Scope, exported: bool) -> Option<Decl> {
    let text = text.strip_prefix("r#").unwrap_or(text);
    let name = ident(text);
    let tail = text[name.len()..].trim_start();
    let fits = match entry {
        SymbolKind::Variant => tail.is_empty() || tail.starts_with(['(', '=']),
        _ => scope.statement && tail.starts_with(':') && !tail.starts_with("::"),
    };
    let named = !name.contains('$') && !name.starts_with(|c: char| c.is_ascii_digit());
    (fits && named)
        .then(|| Decl::new(name, entry, exported))
        .flatten()
}

pub(super) fn strip_attributes(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        let Some(rest) = text.strip_prefix('#') else {
            return text;
        };
        let rest = rest.strip_prefix('!').unwrap_or(rest).trim_start();
        if !rest.starts_with('[') {
            return text;
        }
        text = skip_group(rest, b'[', b']');
    }
}

/// `pub` exports; `pub(crate)` and other restricted forms do not.
fn visibility(text: &str) -> (bool, &str) {
    let Some(rest) = text.strip_prefix("pub") else {
        return (false, text);
    };
    let trimmed = rest.trim_start();
    if trimmed.starts_with('(') {
        return (false, skip_group(trimmed, b'(', b')').trim_start());
    }
    if rest.starts_with(char::is_whitespace) {
        return (true, trimmed);
    }
    (false, text)
}

/// Drop `const`, `async`, `unsafe`, `default` and `extern "ABI"` when they
/// qualify a following `fn`, `impl` or `trait`.
fn qualifiers(mut text: &str) -> &str {
    loop {
        let (word, rest) = split_word(text);
        let qualifier = matches!(word, "async" | "unsafe" | "default" | "extern")
            || (word == "const" && next_is_item(rest));
        if !qualifier || (word == "extern" && rest.trim_start().starts_with("crate")) {
            return text;
        }
        text = skip_abi(rest.trim_start());
    }
}

fn next_is_item(rest: &str) -> bool {
    let (next, _) = split_word(rest);
    matches!(
        next,
        "fn" | "unsafe" | "async" | "extern" | "impl" | "trait"
    )
}

/// Skip a masked ABI string such as `"C"` (its interior is blank).
fn skip_abi(text: &str) -> &str {
    let Some(rest) = text.strip_prefix('"') else {
        return text;
    };
    rest.find('"')
        .map_or(rest, |close| &rest[close + 1..])
        .trim_start()
}

fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    let end = text
        .find(|c: char| c.is_whitespace() || c == '<' || c == '(' || c == '{')
        .unwrap_or(text.len());
    (&text[..end], &text[end..])
}

/// The self type of an `impl` header: `impl<T> Trait for path::Type<T>` names
/// `Type`.
fn impl_name(after: &str) -> &str {
    let path = impl_path(after);
    ident(path.rsplit("::").next().unwrap_or(path))
}

/// The self type of what follows `impl`, with the modules written before it.
pub(crate) fn impl_path(after: &str) -> &str {
    let mut rest = after.trim_start();
    if rest.starts_with('<') {
        rest = skip_group(rest, b'<', b'>').trim_start();
    }
    let target = top_level_for(rest).map_or(rest, |at| &rest[at + 3..]);
    let target = target
        .trim_start()
        .trim_start_matches(['&', ' '])
        .trim_start_matches("mut ")
        .trim_start_matches("dyn ");
    let path_end = target
        .find(|c: char| c == '<' || c.is_whitespace() || c == '{')
        .unwrap_or(target.len());
    &target[..path_end]
}

fn top_level_for(text: &str) -> Option<usize> {
    let mut depth = 0i32;
    let bytes = text.as_bytes();
    let space = |at: Option<&u8>| at.is_some_and(u8::is_ascii_whitespace);
    for i in 0..bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b'f' if depth == 0
                && text[i..].starts_with("for")
                && i > 0
                && space(bytes.get(i - 1))
                && space(bytes.get(i + 3)) =>
            {
                return Some(i);
            }
            _ => {}
        }
    }
    None
}

/// Extract module prefixes of inline qualified Rust paths (such as
/// `se_core::remote::plan_launch(...)` or `crate::foo::bar()`) outside `use`
/// statements, skipping stdlib roots, PascalCase types, and primitive prefixes.
pub(crate) fn inline_paths(masked: &str, use_spans: &[(usize, usize)]) -> Vec<String> {
    let bytes = masked.as_bytes();
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80;
    // The end of a path segment at `at`, `r#type` being one too.
    let segment_end = |at: usize| {
        let raw = bytes[at..].starts_with(b"r#") && bytes.get(at + 2).copied().is_some_and(is_id);
        let rest = &bytes[at + if raw { 2 } else { 0 }..];
        let end = rest.iter().position(|b| !is_id(*b));
        end.map_or(bytes.len(), |end| bytes.len() - rest.len() + end)
    };
    let mut out = Vec::new();
    let mut i = 0;
    let mut span_idx = 0;
    while i < bytes.len() {
        while span_idx < use_spans.len() && use_spans[span_idx].1 <= i {
            span_idx += 1;
        }
        if let Some(&(start, end)) = use_spans.get(span_idx)
            && i >= start
            && i < end
        {
            i = end;
            continue;
        }
        if !is_id(bytes[i]) || bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let prev = start.checked_sub(1).map(|p| bytes[p]);
        i = segment_end(i);
        if prev.is_some_and(|b| b == b'.' || b == b':' || b == b'\'' || is_id(b)) {
            continue;
        }
        if !bytes[i..].starts_with(b"::") {
            continue;
        }
        let mut segments = vec![&masked[start..i]];
        while bytes[i..].starts_with(b"::") {
            let seg_start = i + 2;
            let j = segment_end(seg_start);
            if j == seg_start {
                break;
            }
            segments.push(&masked[seg_start..j]);
            i = j;
        }
        if segments.len() < 2 {
            continue;
        }
        let first = segments[0];
        if first.starts_with(|c: char| c.is_ascii_uppercase())
            || matches!(first, "std" | "core" | "alloc")
        {
            continue;
        }
        let prefix_len = segments
            .iter()
            .position(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
            .unwrap_or(segments.len() - 1);
        if prefix_len == 0 {
            continue;
        }
        let prefix = &segments[..prefix_len];
        if prefix.len() == 1 && is_non_crate_prefix(prefix[0]) {
            continue;
        }
        out.push(prefix.join("::"));
    }
    out
}

fn is_non_crate_prefix(name: &str) -> bool {
    matches!(
        name,
        "fmt"
            | "io"
            | "fs"
            | "env"
            | "path"
            | "sync"
            | "time"
            | "mem"
            | "ptr"
            | "slice"
            | "str"
            | "cmp"
            | "iter"
            | "vec"
            | "collections"
            | "marker"
            | "cell"
            | "rc"
            | "pin"
            | "task"
            | "future"
            | "thread"
            | "net"
            | "ffi"
            | "os"
            | "hash"
            | "num"
            | "char"
            | "bool"
            | "f32"
            | "f64"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "fn"
            | "mod"
            | "use"
            | "pub"
            | "let"
            | "mut"
            | "ref"
            | "if"
            | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "return"
            | "break"
            | "continue"
            | "as"
            | "in"
            | "where"
            | "impl"
            | "trait"
            | "struct"
            | "enum"
            | "type"
            | "const"
            | "static"
            | "async"
            | "await"
            | "move"
            | "dyn"
            | "unsafe"
            | "extern"
            | "true"
            | "false"
    )
}
