//! Outer and inner attributes of a Rust file as small meta trees, read from
//! the file's token stream as proc-macro2 lexes it, so comments, string
//! literals, every Rust whitespace character (Pattern_White_Space, U+200E
//! included), raw identifiers and escaped literals mean what rustc says.
//! Attributes inside macro token trees (`macro_rules!` templates included) are
//! read too: for a shrink-only ratchet an over-count is only ever stricter,
//! so a macro cannot launder an attribute out of sight.
use proc_macro2::{Delimiter, Ident, TokenStream, TokenTree};
use syn::{Expr, ExprLit, Lit};

use super::*;

/// One attribute meta item: `word`, `name(items...)` or `name = "value"`.
/// A name-value whose value is not a string literal keeps `None`, so a caller
/// can refuse what it cannot read instead of guessing. Names drop `r#`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Meta {
    Word(String),
    List(String, Vec<Meta>),
    NameValue(String, Option<String>),
    Other,
}

/// The file as tokens; a file rustc could not lex is refused by name.
pub(crate) fn token_stream(bytes: &[u8]) -> Result<TokenStream, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| format!("not UTF-8: {error}"))?;
    text.parse::<TokenStream>()
        .map_err(|error| format!("cannot tokenize: {error}"))
}

/// An identifier as written without its raw prefix: `r#allow` is `allow`.
pub(crate) fn plain(ident: &Ident) -> String {
    let text = ident.to_string();
    text.strip_prefix("r#").map_or(text.clone(), str::to_owned)
}

fn path_name(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| plain(&segment.ident))
        .collect::<Vec<_>>()
        .join("::")
}

/// A parsed `syn` meta in this module's shape; list items are parsed one by
/// one, so a single unusual item never hides its neighbours.
pub(crate) fn convert(meta: &syn::Meta) -> Meta {
    match meta {
        syn::Meta::Path(path) => Meta::Word(path_name(path)),
        syn::Meta::List(list) => Meta::List(path_name(&list.path), items(list.tokens.clone())),
        syn::Meta::NameValue(pair) => Meta::NameValue(
            path_name(&pair.path),
            match &pair.value {
                Expr::Lit(ExprLit {
                    lit: Lit::Str(text),
                    ..
                }) => Some(text.value()),
                _ => None,
            },
        ),
    }
}

fn items(tokens: TokenStream) -> Vec<Meta> {
    let mut out = Vec::new();
    let mut chunk = TokenStream::new();
    let mut flush = |chunk: &mut TokenStream| {
        let taken = std::mem::take(chunk);
        if !taken.is_empty() {
            let item = syn::parse2::<syn::Meta>(taken.clone())
                .map(|meta| convert(&meta))
                .or_else(|_| {
                    syn::parse2::<syn::LitBool>(taken)
                        .map(|lit| Meta::Word(if lit.value { "true" } else { "false" }.into()))
                })
                .unwrap_or(Meta::Other);
            out.push(item);
        }
    };
    for token in tokens {
        if matches!(&token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            flush(&mut chunk);
        } else {
            chunk.extend([token]);
        }
    }
    flush(&mut chunk);
    out
}

/// Every attribute the compiler could apply under some configuration, with
/// `cfg_attr(predicate, a, b)` opened into `a` and `b` (nested wrappers too).
pub(crate) fn attributes(bytes: &[u8]) -> Result<Vec<Meta>, String> {
    let mut out = Vec::new();
    walk(token_stream(bytes)?, &mut out);
    Ok(out)
}

fn walk(stream: TokenStream, out: &mut Vec<Meta>) {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut index = 0;
    while index < tokens.len() {
        if let Some((found, next)) = attribute_at(&tokens, index) {
            expand(found, out);
            index = next;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            walk(group.stream(), out);
        }
        index += 1;
    }
}

/// `#[...]` or `#![...]` starting at `index`: its items and the next index.
fn attribute_at(tokens: &[TokenTree], index: usize) -> Option<(Vec<Meta>, usize)> {
    let is_punct = |at: usize, wanted: char| matches!(tokens.get(at), Some(TokenTree::Punct(punct)) if punct.as_char() == wanted);
    if !is_punct(index, '#') {
        return None;
    }
    let bracket = if is_punct(index + 1, '!') {
        index + 2
    } else {
        index + 1
    };
    match tokens.get(bracket) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => {
            Some((items(group.stream()), bracket + 1))
        }
        _ => None,
    }
}

/// `items` with every `cfg_attr(predicate, a, b)` opened into `a` and `b`.
pub(crate) fn expand(items: Vec<Meta>, out: &mut Vec<Meta>) {
    for item in items {
        match item {
            Meta::List(name, inner) if name == "cfg_attr" => {
                expand(inner.into_iter().skip(1).collect(), out);
            }
            other => out.push(other),
        }
    }
}

#[test]
fn attributes_are_read_through_layout_comments_and_cfg_attr() -> Result<(), Box<dyn Error>> {
    let source = "
// #[allow(dead_code)]
/* #[path = \"../hidden.rs\"] */
const TEXT: &str = \"#[allow(dead_code)]\";
#![allow(unused_imports)]
#[cfg(test)] #[path = \"../a.rs\"] mod a;
# [ path
    = /* note */ \"../b.rs\" ]
mod b;
#[cfg_attr(not(windows), cfg_attr(test, allow(dead_code, reason = \"x\")), path = \"c.rs\")]
#[allow(
    clippy :: too_many_arguments,
)]
fn f<'a>(x: &'a str) {}
#\u{200e}[allow(\u{200f}dead_code\u{2028})]
macro_rules! m { () => { #[allow(unused)] fn g() {} }; }
";
    let metas = attributes(source.as_bytes())?;
    let word = |name: &str| Meta::Word(name.to_owned());
    let value = |name: &str, text: &str| Meta::NameValue(name.to_owned(), Some(text.to_owned()));
    let allow = |items: Vec<Meta>| Meta::List("allow".to_owned(), items);
    assert_eq!(
        metas,
        vec![
            allow(vec![word("unused_imports")]),
            Meta::List("cfg".to_owned(), vec![word("test")]),
            value("path", "../a.rs"),
            value("path", "../b.rs"),
            allow(vec![word("dead_code"), value("reason", "x")]),
            value("path", "c.rs"),
            allow(vec![word("clippy::too_many_arguments")]),
            allow(vec![word("dead_code")]),
            allow(vec![word("unused")]),
        ]
    );
    Ok(())
}

#[test]
fn escaped_values_and_raw_names_are_read_by_meaning() -> Result<(), Box<dyn Error>> {
    let source = br##"
#[path = "\x2e\x2e/hex.rs"] mod hex;
#[path = ".\x2e/half.rs"] mod half;
#[path = "\u{2e}\u{2E}/unicode.rs"] mod unicode;
#[path = ".\
        ./continued.rs"] mod continued;
#[r#path = r"..\raw.rs"] mod raw;
#[path = concat!("../", "x.rs")] mod unreadable;
#[r#cfg_attr(test, r#allow(r#dead_code))]
#[r#expect(r#clippy::r#too_many_arguments)]
fn f() {}
"##;
    let value = |text: &str| Meta::NameValue("path".to_owned(), Some(text.to_owned()));
    let word = |name: &str| Meta::Word(name.to_owned());
    assert_eq!(
        attributes(source)?,
        vec![
            value("../hex.rs"),
            value("../half.rs"),
            value("../unicode.rs"),
            value("../continued.rs"),
            value(r"..\raw.rs"),
            Meta::NameValue("path".to_owned(), None),
            Meta::List("allow".to_owned(), vec![word("dead_code")]),
            Meta::List(
                "expect".to_owned(),
                vec![word("clippy::too_many_arguments")]
            ),
        ]
    );
    Ok(())
}

#[test]
fn a_file_rustc_could_not_lex_is_refused() {
    assert!(attributes(br#"#[path = "\q.rs"] mod x;"#).is_err());
    assert!(attributes(b"fn f() { ").is_err());
}
