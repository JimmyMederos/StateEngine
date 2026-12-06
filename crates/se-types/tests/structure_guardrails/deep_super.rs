//! Reaching three levels up with `super::super::super` means the module is
//! reaching past two boundary layers into a distant ancestor's private state.
//! The files that do so today are listed in `deep-super-ratchet.json` and the
//! list may only shrink: a new file reaching that far is refused, and a listed
//! file that stopped reaching that far has a stale entry.
use proc_macro2::{TokenStream, TokenTree};

use super::attributes::{plain, token_stream};
use super::*;

const RATCHET: &str = include_str!("../deep-super-ratchet.json");
const RATCHET_PATH: &str = "crates/se-types/tests/deep-super-ratchet.json";

fn listed(source: &str) -> Result<BTreeSet<String>, String> {
    let document: Value =
        serde_json::from_str(source).map_err(|error| format!("{RATCHET_PATH}: {error}"))?;
    let rows = document["files"]
        .as_array()
        .ok_or_else(|| format!("{RATCHET_PATH}: files must be an array"))?;
    let mut out = BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        let path = row
            .as_str()
            .ok_or_else(|| format!("{RATCHET_PATH}: files[{index}] must be a string"))?;
        if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.contains("..") {
            return Err(format!(
                "{RATCHET_PATH}: files[{index}] must be a normalized repository-relative path"
            ));
        }
        out.insert(path.to_owned());
    }
    Ok(out)
}

/// How many `super::super::super` paths the file's tokens hold: comments and
/// literals are not tokens of code, and spacing such as `super :: super`
/// cannot hide a reach.
fn deep_super_sites(bytes: &[u8]) -> Result<usize, String> {
    Ok(count(token_stream(bytes)?))
}

fn count(stream: TokenStream) -> usize {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let is_super = |at: usize| matches!(tokens.get(at), Some(TokenTree::Ident(ident)) if plain(ident) == "super");
    let is_colon = |at: usize| matches!(tokens.get(at), Some(TokenTree::Punct(punct)) if punct.as_char() == ':');
    let mut found = 0;
    for (index, token) in tokens.iter().enumerate() {
        if (0..3).all(|step| is_super(index + 3 * step))
            && (0..2).all(|step| is_colon(index + 3 * step + 1) && is_colon(index + 3 * step + 2))
        {
            found += 1;
        }
        if let TokenTree::Group(group) = token {
            found += count(group.stream());
        }
    }
    found
}

#[test]
fn deep_super_reach_only_shrinks() -> Result<(), Box<dyn Error>> {
    let root = workspace_root();
    let inventory = rust_source_inventory(&root)?;
    let allowed = listed(RATCHET)?;
    let mut found = BTreeSet::new();
    for (path, bytes) in &inventory {
        if deep_super_sites(bytes).map_err(|error| format!("{path}: {error}"))? > 0 {
            found.insert(path.clone());
        }
    }
    let mut problems = Vec::new();
    for path in &found {
        if !allowed.contains(path) {
            problems.push(format!(
                "{path}: new file reaches three levels up with super::super::super; move the responsibility or re-export the boundary"
            ));
        }
    }
    for path in &allowed {
        if !found.contains(path) {
            problems.push(format!(
                "{path}: no longer reaches three levels up; delete it from {RATCHET_PATH}"
            ));
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

#[test]
fn deep_super_detection_ignores_prose_and_counts_code() -> Result<(), Box<dyn Error>> {
    let prose = br#"
// super::super::super::x in a comment
/* super::super::super::x in a block comment */
fn main() {
    let a = "super::super::super::x";
    let b = b"super::super::super::x";
    let c = r"super::super::super::x";
}
"#;
    assert_eq!(deep_super_sites(prose)?, 0);

    let code = br#"
fn main() {
    let a = super::super::super::value;
    let b = super :: super
        :: /* spaced */ super::value;
    let c = super::super::value;
}
"#;
    assert_eq!(deep_super_sites(code)?, 2);
    Ok(())
}
