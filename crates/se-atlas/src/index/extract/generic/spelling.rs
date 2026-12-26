//! Names written with a scope or a sigil: `s:save`, `shop::pay`, `$count`.
//!
//! A symbol is stored under its last plain part. What stood before it is
//! still in the declaration's header, so the full spelling finds the
//! symbol too, and only the one declared that way.
use super::{Grammar, Spec};
use crate::index::extract::declared::norm_segment;

/// What may part a scope from its name, or mark one.
const MARKS: &str = ":#~/\\.>$@%& ";

/// The last plain part of `text`; `None` when it is plain already.
pub(crate) fn plain(text: &str) -> Option<&str> {
    let part = text.rsplit(|c| MARKS.contains(c)).next()?;
    (!part.is_empty() && part.len() < text.len()).then_some(part)
}

/// Spellings a plain word may stand for where a mark belongs to the name:
/// `--brand` in CSS, `.text` in a linker script, `*level*` and `+max+` in
/// Lisps, `r#match` in Rust.
pub(crate) fn decorated(text: &str) -> [String; 5] {
    [
        format!("r#{text}"),
        format!("--{text}"),
        format!(".{text}"),
        format!("*{text}*"),
        format!("+{text}+"),
    ]
}

/// Whether a declaration's header writes `text` itself, sigil and all.
pub(crate) fn writes(header: &str, text: &str) -> bool {
    scripted(header).contains(&scripted(text))
}

/// Whether a declaration's header gives its name the scope `text` does:
/// `web` in `resource "aws_instance" "web"` is `aws_instance.web`.
pub(crate) fn declares(header: &str, text: &str) -> bool {
    let (header, text) = (scripted(header), scripted(text));
    let (have, want) = (parts(&header), parts(&text));
    let Some((name, scope)) = want.split_last() else {
        return false;
    };
    let Some(at) = have.iter().position(|part| part == name) else {
        return false;
    };
    let before = have.get(..at).unwrap_or_default();
    scope.len() <= before.len()
        && before
            .iter()
            .rev()
            .zip(scope.iter().rev())
            // `var.region` is declared by `variable "region"`.
            .all(|(have, want)| have == want || want.len() > 2 && have.starts_with(want))
}

/// Lowercase, with Vim's `<SID>` as the `s:` it stands for.
fn scripted(text: &str) -> String {
    text.to_lowercase().replace("<sid>", "s:")
}

fn parts(text: &str) -> Vec<&str> {
    text.split(|c: char| MARKS.contains(c) || c.is_whitespace() || "\"'`<(),[]{};=".contains(c))
        .filter(|part| !part.is_empty())
        .collect()
}

/// The scopes a header writes before `name`, as a reference may repeat them.
/// Vim's also come as written (`s:`, `notes#`), since they choose the
/// variable or function rather than describe it.
pub(crate) fn scopes(grammar: Grammar, header: &str, name: &str) -> Vec<String> {
    let spec = match grammar {
        Grammar::Listed(spec) => spec,
        Grammar::Shell => &Spec::NONE,
        _ => return Vec::new(),
    };
    let header = scripted(header);
    let name = name.to_lowercase();
    let written = header
        .match_indices(&name)
        .map(|(at, _)| trailing(spec, header.get(..at).unwrap_or_default()))
        .find(|scope| !scope.is_empty())
        .unwrap_or_default();
    let mut out: Vec<String> = parts(written).into_iter().map(norm_segment).collect();
    if spec.tag == "vim" && written.ends_with([':', '#']) {
        out.push(written.to_owned());
    }
    out
}

/// The run of names and marks that ends `text`, when a mark ends it.
fn trailing<'t>(spec: &Spec, text: &'t str) -> &'t str {
    if !text.ends_with([':', '#', '~', '/', '\\', '.', '>']) {
        return "";
    }
    let part = |c: char| spec.name_char(c) || ":#~/\\.".contains(c);
    let from = text
        .char_indices()
        .rev()
        .take_while(|(_, c)| part(*c))
        .last();
    from.and_then(|(at, _)| text.get(at..)).unwrap_or_default()
}

/// Whether a mention in Vim script, by what stands glued before it, is of
/// the scope the target was declared in. `g:` goes without saying.
pub(crate) fn same_scope<'e>(before: &str, expected: impl Iterator<Item = &'e String>) -> bool {
    let before = scripted(before);
    let scope = if before.ends_with('#') {
        let from = before.rfind(|c: char| !(c.is_alphanumeric() || c == '_' || c == '#'));
        before
            .get(from.map_or(0, |at| at + 1)..)
            .unwrap_or_default()
    } else if before.ends_with(':') {
        before
            .get(before.len().saturating_sub(2)..)
            .unwrap_or_default()
    } else {
        ""
    };
    let global = |scope: &str| matches!(scope, "" | "g:");
    let mut declared = expected.filter(|one| one.ends_with([':', '#'])).peekable();
    if declared.peek().is_none() {
        return global(scope);
    }
    declared.any(|one| one == scope || global(one) && global(scope))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_spelling_names_only_what_was_declared_that_way() {
        for (header, text, name) in [
            ("function! s:AlignText(col)", "s:AlignText", "AlignText"),
            ("function! <SID>Jump() abort", "s:Jump", "Jump"),
            ("(defun shop::pay (x) x)", "shop::pay", "pay"),
            ("METHOD zif_order~save.", "zif_order~save", "save"),
            (
                "resource \"aws_instance\" \"web\"",
                "aws_instance.web",
                "web",
            ),
            ("variable \"region\"", "var.region", "region"),
            ("function script:Get-Thing", "script:Get-Thing", "Get-Thing"),
        ] {
            assert_eq!(plain(text), Some(name));
            assert!(declares(header, text), "{header} is {text}");
        }
        assert!(!declares("function! g:AlignText()", "s:AlignText"));
        assert!(!declares("pub fn config(from: foo::config)", "foo::config"));
        assert_eq!(plain("AlignText"), None);
    }
}
