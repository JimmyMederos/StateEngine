//! Lexical-aware reference line scanning and classification for `query::refs`.
use super::confirm::{FileRead, hit_text, read_masked_lines};
use crate::index::{
    custody::IndexSourceRoot,
    extract::{Grammar, declared::norm_segment, find_words},
};
use se_types::code::ReferenceKind as K;
use std::collections::HashSet;

const DECL_KW: &str =
    "fn def function func struct enum trait class interface type mod namespace macro_rules";
const EXPR_KW: &str = "case if elif while in return yield not and or";
const TYPE_KW: &str = "impl for as is extends implements new dyn";
const BIND_KW: &str = "let mut var const static";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetProfile {
    File,
    Callable(bool),
    Type,
    Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberFilter<'a> {
    /// Ordinary identifier match (member or standalone).
    Any,
    /// Dot-member access specifically on `receiver` (e.g. `mod.default`).
    Receiver(&'a str),
    /// Direct `.default` access chained on dynamic `import(<spelling>)` / `require(<spelling>)`.
    DynamicSpelling(&'a str),
}

pub(crate) struct RefScanSpec<'a> {
    /// Active `(name, case_exact, member_filter)` spellings scanned in one pass.
    pub names: &'a [(&'a str, bool, MemberFilter<'a>)],
    pub profile: TargetProfile,
    pub declarations: &'a HashSet<(i64, u32)>,
    pub expected_qualifiers: &'a HashSet<String>,
    pub kinds: &'a [K],
}

pub(crate) fn scan_ref_file(
    root: &IndexSourceRoot,
    path: &str,
    file_id: i64,
    name_only: bool,
    spec: &RefScanSpec<'_>,
    mut emit: impl FnMut(u32, String, K),
) -> FileRead {
    let mut imp_block = None;
    let mut line_tail = LineTail::default();
    let mut locals: Vec<Vec<i32>> = vec![Vec::new(); spec.names.len()];
    let mut depth = 0i32;
    let is_file = spec.profile == TargetProfile::File;
    read_masked_lines(root, path, is_file, |grammar, line, raw, code, comments| {
        let indent = code.bytes().take_while(u8::is_ascii_whitespace).count() as i32;
        if grammar == Grammar::Python && !code.trim().is_empty() {
            for stack in &mut locals {
                stack.retain(|&d| d <= indent);
            }
        }
        let imp = import_state(code, &mut imp_block);
        let kind = if spec.declarations.contains(&(file_id, line)) {
            None
        } else if is_file {
            let has = |s: &str| {
                spec.names
                    .iter()
                    .any(|&(name, case_exact, _)| !find_words(s, name, case_exact).is_empty())
            };
            if has(code) {
                Some(imp.unwrap_or(K::ValueUse))
            } else {
                imp.filter(|_| comments.is_some_and(has))
            }
        } else {
            let mut best = None;
            for (&(name, case_exact, member_filter), stack) in spec.names.iter().zip(&mut locals) {
                if let Some(k) = symbol_line(
                    raw,
                    code,
                    name,
                    (case_exact, member_filter, &line_tail),
                    (grammar, name_only, imp, depth, indent),
                    spec,
                    stack,
                ) {
                    best = pick(best, k);
                }
            }
            best
        };
        if grammar != Grammar::Python {
            for b in code.bytes() {
                depth = (depth + i32::from(b == b'{') - i32::from(b == b'}')).max(0);
                if b == b'}' || (b == b';' && depth == 0) {
                    for stack in &mut locals {
                        stack.retain(|&d| d <= depth && b != b';');
                    }
                }
            }
        }
        line_tail.update(raw, code);
        let Some(k) = kind.filter(|k| spec.kinds.is_empty() || spec.kinds.contains(k)) else {
            return false;
        };
        emit(line, hit_text(raw), k);
        true
    })
}

fn symbol_line(
    raw: &str,
    code: &str,
    name: &str,
    (case_exact, member_filter, line_tail): (bool, MemberFilter<'_>, &LineTail),
    (grammar, name_only, imp, depth, indent): (Grammar, bool, Option<K>, i32, i32),
    spec: &RefScanSpec<'_>,
    locals: &mut Vec<i32>,
) -> Option<K> {
    let (mut best, mut bound) = (None, None);
    for (start, end) in find_words(code, name, case_exact) {
        let (before, after) = (code[..start].trim_end(), code[end..].trim_start());
        let raw_before = raw.get(..before.len()).unwrap_or("");
        match member_filter {
            MemberFilter::Any => {}
            MemberFilter::Receiver(want) => {
                if dot_receiver_before(before, line_tail) != Some(want) {
                    continue;
                }
            }
            MemberFilter::DynamicSpelling(want) => {
                if dot_dynamic_spelling_before(raw_before, before, line_tail) != Some(want) {
                    continue;
                }
            }
        }
        if let Some(kind) = imp {
            if !bad_qual(before, name_only, spec.expected_qualifiers) {
                best = pick(best, kind);
            }
            continue;
        }
        let prev = prev_ident(before);
        if kw(DECL_KW, prev) {
            continue;
        }
        let colon = after.starts_with(':')
            && !after.starts_with("::")
            && !before.ends_with(['?', '>', '<', '=', '+', '-', '*', '/', '&', '|'])
            && !kw(EXPR_KW, prev);
        if colon || (kw(BIND_KW, prev) && after.starts_with(['=', ':', ';', ','])) {
            let param = before.ends_with(['(', ',']) || (before.ends_with("mut") && depth == 0);
            bound = Some(match grammar {
                Grammar::Python => indent + i32::from(code.trim_start().starts_with("def ")),
                _ if param => depth + 1,
                _ => depth.max(1),
            });
            continue;
        }
        let sh = !locals.is_empty() || bound.is_some();
        let use_before = if !matches!(member_filter, MemberFilter::Any)
            && before.is_empty()
            && (line_tail.dot_receiver.is_some() || line_tail.dot_dynamic_spelling.is_some())
        {
            "."
        } else {
            before
        };
        if let Some(k) = classify_use(
            name,
            use_before,
            after,
            prev,
            (grammar, name_only, sh),
            spec,
        ) {
            best = pick(best, k);
        }
    }
    locals.extend(bound);
    best
}

fn import_state(line: &str, block: &mut Option<(K, i32)>) -> Option<K> {
    let t = line.trim_start();
    let d: i32 = t
        .bytes()
        .map(|b| i32::from(matches!(b, b'{' | b'(')) - i32::from(matches!(b, b'}' | b')')))
        .sum();
    if let Some((active, depth)) = *block {
        *block = (depth + d > 0 && !t.contains(';')).then_some((active, depth + d));
        return Some(active);
    }
    let lead = t.strip_prefix("pub").map_or(t, |r| {
        let r = r.trim_start();
        r.strip_prefix('(')
            .and_then(|i| i.split_once(')'))
            .map_or(r, |(_, s)| s.trim_start())
    });
    let exp = (lead.len() != t.len() && (lead.starts_with("use ") || lead.starts_with("use\t")))
        || t.starts_with("export {")
        || t.starts_with("export *")
        || t.starts_with("export type {");
    let imp = [
        "use ", "import ", "import(", "import{", "from ", "#include", "require(", "mod ",
    ];
    let started = if exp {
        Some(K::Export)
    } else if imp.iter().any(|p| lead.starts_with(p)) {
        Some(K::Import)
    } else {
        None
    };
    if let Some(k) = started
        && d > 0
        && !t.contains(';')
    {
        *block = Some((k, d));
    }
    started
}

fn classify_use(
    name: &str,
    before: &str,
    after: &str,
    prev: &str,
    (grammar, name_only, shadowed): (Grammar, bool, bool),
    spec: &RefScanSpec<'_>,
) -> Option<K> {
    let call = after.starts_with('(') || after.starts_with("::<") || after.starts_with("!(");
    if before.ends_with("::") {
        let ok = !bad_qual(before, name_only, spec.expected_qualifiers);
        return ok.then_some(if call {
            K::Call
        } else if spec.profile == TargetProfile::Type {
            K::TypeUse
        } else {
            K::ValueUse
        });
    }
    if before.ends_with('.') && !before.ends_with("..") {
        let recv = prev_ident(before.trim_end_matches('.').trim_end());
        return match (call, spec.profile) {
            (true, TargetProfile::Callable(true)) if grammar == Grammar::Rust => None,
            (true, _) => Some(K::Call),
            (false, TargetProfile::Callable(_)) => spec
                .expected_qualifiers
                .contains(&norm_segment(recv))
                .then_some(K::ValueUse),
            _ => Some(K::ValueUse),
        };
    }
    if call {
        return Some(K::Call);
    }
    match spec.profile {
        TargetProfile::Callable(_) => {
            (!(after.starts_with('.') || shadowed || name_only)).then_some(K::ValueUse)
        }
        TargetProfile::Type
            if !name.bytes().any(|b| b.is_ascii_uppercase()) && after.starts_with('.') =>
        {
            None
        }
        TargetProfile::Type => {
            let ty = name.bytes().any(|b| b.is_ascii_uppercase())
                || before.ends_with([':', '<'])
                || before.ends_with("->")
                || kw(TYPE_KW, prev)
                || after.starts_with("::")
                || after.starts_with(['<', '{']);
            Some(if ty { K::TypeUse } else { K::ValueUse })
        }
        TargetProfile::Value | TargetProfile::File => {
            (!(shadowed && name_only)).then_some(K::ValueUse)
        }
    }
}

fn bad_qual(before: &str, name_only: bool, expected: &HashSet<String>) -> bool {
    let Some(p) = before
        .strip_suffix("::")
        .filter(|_| name_only && !expected.is_empty())
    else {
        return false;
    };
    let q = prev_ident(p.trim_end());
    !q.is_empty()
        && !matches!(q, "self" | "Self" | "super" | "crate")
        && !expected.contains(&norm_segment(q))
}

fn pick(cur: Option<K>, next: K) -> Option<K> {
    let ord = [K::ValueUse, K::TypeUse, K::Call, K::Import, K::Export];
    let r = |k| ord.iter().position(|x| *x == k);
    Some(cur.filter(|&p| r(p) >= r(next)).unwrap_or(next))
}

fn kw(list: &str, w: &str) -> bool {
    !w.is_empty() && list.split(' ').any(|k| k == w)
}

fn prev_ident(text: &str) -> &str {
    let id = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let at = text
        .char_indices()
        .rev()
        .find(|(_, c)| !id(*c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    &text[at..]
}

#[derive(Default)]
struct LineTail {
    dot_receiver: Option<String>,
    end_ident: Option<String>,
    dot_dynamic_spelling: Option<String>,
    end_dynamic_spelling: Option<String>,
}

impl LineTail {
    fn update(&mut self, raw: &str, code: &str) {
        let trimmed = code.trim_end();
        if trimmed.is_empty() {
            return;
        }
        let raw_trimmed = raw.get(..trimmed.len()).unwrap_or("");
        if let Some(after_dot) = trimmed.strip_suffix('.').filter(|p| !p.ends_with('.')) {
            let prefix = after_dot.trim_end();
            let prefix = prefix.strip_suffix('?').unwrap_or(prefix).trim_end();
            let recv = if prefix.is_empty() {
                self.end_ident.as_deref().unwrap_or("")
            } else {
                prev_ident(prefix)
            };
            let dyn_sp = if prefix.is_empty() {
                self.end_dynamic_spelling.clone()
            } else {
                dynamic_call_spelling(raw_trimmed.get(..prefix.len()).unwrap_or(""), prefix)
                    .map(str::to_owned)
            };
            self.dot_receiver = Some(recv.to_owned());
            self.dot_dynamic_spelling = dyn_sp;
            self.end_ident = None;
            self.end_dynamic_spelling = None;
        } else {
            self.dot_receiver = None;
            self.dot_dynamic_spelling = None;
            let prefix = trimmed.strip_suffix('?').unwrap_or(trimmed).trim_end();
            let ident = prev_ident(prefix);
            self.end_ident = (!ident.is_empty()).then(|| ident.to_owned());
            self.end_dynamic_spelling =
                dynamic_call_spelling(raw_trimmed.get(..prefix.len()).unwrap_or(""), prefix)
                    .map(str::to_owned);
        }
    }
}

fn dot_receiver_before<'a>(before: &'a str, tail: &'a LineTail) -> Option<&'a str> {
    if let Some(after_dot) = before.strip_suffix('.').filter(|p| !p.ends_with('.')) {
        let prefix = after_dot.trim_end();
        let prefix = prefix.strip_suffix('?').unwrap_or(prefix).trim_end();
        Some(if prefix.is_empty() {
            tail.end_ident.as_deref().unwrap_or("")
        } else {
            prev_ident(prefix)
        })
    } else if before.is_empty() {
        tail.dot_receiver.as_deref()
    } else {
        None
    }
}

fn dot_dynamic_spelling_before<'a>(
    raw_before: &'a str,
    before: &'a str,
    tail: &'a LineTail,
) -> Option<&'a str> {
    if let Some(after_dot) = before.strip_suffix('.').filter(|p| !p.ends_with('.')) {
        let prefix = after_dot.trim_end();
        let prefix = prefix.strip_suffix('?').unwrap_or(prefix).trim_end();
        if prefix.is_empty() {
            tail.end_dynamic_spelling.as_deref()
        } else {
            dynamic_call_spelling(raw_before.get(..prefix.len()).unwrap_or(""), prefix)
        }
    } else if before.is_empty() {
        tail.dot_dynamic_spelling.as_deref()
    } else {
        None
    }
}

/// Extract the module spelling when `prefix` (masked) ends with a dynamic
/// `import('<spelling>')` or `require('<spelling>')` call (optionally wrapped in parens).
fn dynamic_call_spelling<'a>(raw_prefix: &'a str, masked_prefix: &str) -> Option<&'a str> {
    let mut rest = masked_prefix.trim_end();
    let mut closed = 0usize;
    while let Some(r) = rest.strip_suffix(')') {
        closed += 1;
        rest = r.trim_end();
    }
    if closed == 0 {
        return None;
    }
    let quote = rest.as_bytes().last().copied()?;
    if !matches!(quote, b'\'' | b'"' | b'`') {
        return None;
    }
    let close = rest.len() - 1;
    let open = rest[..close].rfind(quote as char)?;
    let before_quote = rest[..open].trim_end();
    let before_paren = before_quote.strip_suffix('(')?.trim_end();
    let call_kw = prev_ident(before_paren);
    if !matches!(call_kw, "import" | "require") {
        return None;
    }
    raw_prefix.get(open + 1..close)
}
