//! Lexical-aware reference line scanning and classification for `query::refs`.
use super::{
    confirm::{FileRead, hit_text, read_masked_lines_with},
    ref_listed::line_use,
    ref_members::{Member, scan_member_file},
    ref_scope::{
        FileContext, ImplTracker, LineTail, ParamScope, build_file_context, dot_receiver_before,
        prev_ident, single_arrow_param,
    },
};
use crate::index::{
    custody::IndexSourceRoot,
    extract::{Grammar, declared::norm_segment, find_words, generic},
};
use crate::query::trace::commands;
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
    /// A field or an enum value, which a bare word does not name.
    Member(Member),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberFilter<'a> {
    /// Ordinary identifier match (member or standalone).
    Any,
    /// Dot-member access specifically on `receiver` (e.g. `mod.default`).
    Receiver(&'a str),
    /// Module namespace access specifically qualified by `namespace`
    /// (`ns.member` or `ns::member`), never matching bare `member`.
    Namespace(&'a str),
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

impl RefScanSpec<'_> {
    /// Whether a line declares the target, or only names its own package.
    pub fn declares(&self, place: (i64, u32), code: &str) -> bool {
        let file = self.profile == TargetProfile::File;
        self.declarations.contains(&place) || !file && names_package(code)
    }
}

#[derive(Clone, Copy)]
struct LocalEntry {
    depth: i32,
    until_line: Option<u32>,
}

pub(crate) fn scan_ref_file(
    root: &IndexSourceRoot,
    path: &str,
    file_id: i64,
    name_only: bool,
    spec: &RefScanSpec<'_>,
    emit: impl FnMut(u32, String, K),
) -> FileRead {
    match spec.profile {
        TargetProfile::Member(member) => scan_member_file(root, path, file_id, member, spec, emit),
        _ => scan_declared_file(root, path, file_id, name_only, spec, emit),
    }
}

fn scan_declared_file(
    root: &IndexSourceRoot,
    path: &str,
    file_id: i64,
    name_only: bool,
    spec: &RefScanSpec<'_>,
    mut emit: impl FnMut(u32, String, K),
) -> FileRead {
    let mut imp_block = None;
    let mut line_tail = LineTail::default();
    let mut impl_tracker = ImplTracker::default();
    let mut locals: Vec<Vec<LocalEntry>> = vec![Vec::new(); spec.names.len()];
    let mut depth = 0i32;
    let is_file = spec.profile == TargetProfile::File;
    let need_dynamic = spec
        .names
        .iter()
        .any(|(_, _, f)| matches!(f, MemberFilter::DynamicSpelling(_)));
    read_masked_lines_with(
        root,
        path,
        is_file,
        |grammar, raw, masked| {
            build_file_context(grammar.base(), raw, masked, is_file, need_dynamic)
        },
        |ctx, line_start, grammar, line, raw, code, comments| {
            // A component file is read by the rules of the code it carries.
            let grammar = grammar.base();
            let indent = code.bytes().take_while(u8::is_ascii_whitespace).count() as i32;
            let in_py_header = grammar == Grammar::Python
                && ctx
                    .py_param_ranges
                    .iter()
                    .any(|&(open, close)| line_start > open && line_start <= close);
            for stack in &mut locals {
                stack.retain(|e| e.until_line.is_none_or(|end| line <= end));
                if grammar == Grammar::Python && !code.trim().is_empty() && !in_py_header {
                    stack.retain(|e| e.depth <= indent);
                }
            }
            let imp = match grammar.listed() {
                Some(listed) => {
                    (is_file && generic::imports::is_import(listed, raw, code)).then_some(K::Import)
                }
                None => import_state(code, &mut imp_block),
            };
            let kind = if spec.declares((file_id, line), code) {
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
                for (&(name, case_exact, member_filter), stack) in
                    spec.names.iter().zip(&mut locals)
                {
                    let env = LineEnv {
                        case_exact,
                        member_filter,
                        line_tail: &line_tail,
                        impl_tracker: &impl_tracker,
                        ctx,
                        line_start,
                        line,
                        grammar,
                        name_only,
                        imp,
                        depth,
                        indent,
                    };
                    let used = match grammar.listed() {
                        Some(listed) => line_use(listed, raw, code, name, &env, spec),
                        None => symbol_line(code, name, env, spec, stack),
                    };
                    if let Some(k) = used {
                        best = pick(best, k);
                    }
                }
                best
            };
            if grammar == Grammar::Rust {
                impl_tracker.advance_line(code, depth);
            }
            if grammar != Grammar::Python {
                for b in code.bytes() {
                    depth = (depth + i32::from(b == b'{') - i32::from(b == b'}')).max(0);
                    if b == b'}' || (b == b';' && depth == 0) {
                        for stack in &mut locals {
                            stack.retain(|e| e.depth <= depth && b != b';');
                        }
                    }
                }
            }
            line_tail.update(code);
            let Some(k) = kind.filter(|k| spec.kinds.is_empty() || spec.kinds.contains(k)) else {
                return false;
            };
            emit(line, hit_text(raw, first_spot(spec, code)), k);
            true
        },
    )
}

/// Whether a line only names a package: `package a.notes` uses no field
/// `notes`. Swift opens declarations with the same word.
fn names_package(line: &str) -> bool {
    let mut words = line.split_whitespace();
    matches!(words.next(), Some("package" | "namespace"))
        && words.next().is_some_and(|name| !name.contains(['(', '=']))
        && words.next().is_none()
}

/// Where a line says `name`; a `member`'s not in a package's name, as in an
/// import of `a.notes.B`. C# also opens statements with `using`.
pub(crate) fn said_at(line: &str, name: &str, member: bool) -> Vec<(usize, usize)> {
    let mut spots = find_words(line, name, true);
    let first = line.split_whitespace().next();
    if member && matches!(first, Some("import" | "using" | "from" | "use")) {
        let path = line.find(['(', '=', ';']).unwrap_or(line.len());
        let part = |end| line.get(end..path).unwrap_or_default();
        spots.retain(|(_, end)| !part(*end).starts_with(['.', ':', '/', '\\']));
    }
    if member && names_package(line) {
        spots.clear();
    }
    spots
}

/// Where the first of the names stands in a line. Masked code keeps every
/// byte where it was, so the place holds for the raw line too.
pub(super) fn first_spot(spec: &RefScanSpec<'_>, code: &str) -> usize {
    let names = spec.names.iter();
    let spots = names.filter_map(|&(name, case_exact, _)| {
        find_words(code, name, case_exact)
            .first()
            .map(|(at, _)| *at)
    });
    spots.min().unwrap_or(0)
}

pub(super) struct LineEnv<'a> {
    pub case_exact: bool,
    pub member_filter: MemberFilter<'a>,
    line_tail: &'a LineTail,
    impl_tracker: &'a ImplTracker,
    ctx: &'a FileContext,
    line_start: usize,
    line: u32,
    grammar: Grammar,
    pub name_only: bool,
    imp: Option<K>,
    depth: i32,
    indent: i32,
}

struct UseSite<'a> {
    code: &'a str,
    start: usize,
    name: &'a str,
    before: &'a str,
    after: &'a str,
    prev: &'a str,
    shadowed: bool,
    verified_member: bool,
}

pub(super) fn matches_member_filter(env: &LineEnv<'_>, before: &str, start: usize) -> bool {
    match env.member_filter {
        MemberFilter::Any => true,
        MemberFilter::Receiver(want) => dot_receiver_before(before, env.line_tail) == Some(want),
        MemberFilter::Namespace(want) => {
            dot_receiver_before(before, env.line_tail) == Some(want)
                || before
                    .strip_suffix("::")
                    .is_some_and(|p| prev_ident(p.trim_end()) == want)
        }
        MemberFilter::DynamicSpelling(want) => env
            .ctx
            .dynamic_sites
            .get(want)
            .is_some_and(|offs| offs.contains(&(env.line_start + start))),
    }
}

fn binding_entry(
    code: &str,
    before: &str,
    env: &LineEnv<'_>,
    param_hit: Option<(ParamScope, i32)>,
) -> (Option<LocalEntry>, bool) {
    match param_hit {
        Some((ParamScope::UntilLine(end_line), _)) if end_line == env.line => (None, true),
        Some((ParamScope::UntilLine(end_line), _)) => (
            Some(LocalEntry {
                depth: env.depth + 1,
                until_line: Some(end_line),
            }),
            false,
        ),
        Some((ParamScope::Block, header_indent)) => (
            Some(LocalEntry {
                depth: if env.grammar == Grammar::Python {
                    header_indent + 1
                } else {
                    env.depth + 1
                },
                until_line: None,
            }),
            false,
        ),
        None => {
            let param = before.ends_with(['(', ',']) || (before.ends_with("mut") && env.depth == 0);
            let target_depth = match env.grammar {
                Grammar::Python => env.indent + i32::from(code.trim_start().starts_with("def ")),
                _ if param => env.depth + 1,
                _ => env.depth.max(1),
            };
            (
                Some(LocalEntry {
                    depth: target_depth,
                    until_line: None,
                }),
                false,
            )
        }
    }
}

fn symbol_line(
    code: &str,
    name: &str,
    env: LineEnv<'_>,
    spec: &RefScanSpec<'_>,
    locals: &mut Vec<LocalEntry>,
) -> Option<K> {
    let (mut best, mut bound, mut line_shadowed) = (None, None, false);
    for (start, end) in find_words(code, name, env.case_exact) {
        let (before, after) = (code[..start].trim_end(), code[end..].trim_start());
        if !matches_member_filter(&env, before, start) {
            continue;
        }
        // `re-run-job` is one name in a shell script, and `--run-job` none.
        let dashed = code[..start].ends_with('-') || code[end..].starts_with('-');
        if env.grammar == Grammar::Shell && dashed {
            continue;
        }
        if let Some(kind) = env.imp {
            if !bad_qual(
                code,
                start,
                before,
                spec.expected_qualifiers,
                env.grammar,
                env.impl_tracker,
                env.depth,
            ) {
                best = pick(best, kind);
            }
            continue;
        }
        let prev = prev_ident(before);
        if kw(DECL_KW, prev) {
            if env.depth > 0 {
                bound = Some(LocalEntry {
                    depth: env.depth,
                    until_line: None,
                });
            }
            continue;
        }
        let colon = after.starts_with(':')
            && !after.starts_with("::")
            && !before.ends_with(['?', '>', '<', '=', '+', '-', '*', '/', '&', '|', '.'])
            && !kw(EXPR_KW, prev);
        let param_hit = env
            .ctx
            .param_sites
            .get(&(env.line_start + start))
            .copied()
            .or_else(|| single_arrow_param(code, start, before, after, env.grammar, env.line));
        if colon
            || param_hit.is_some()
            || (kw(BIND_KW, prev) && after.starts_with(['=', ':', ';', ',']))
        {
            let (entry, same_line) = binding_entry(code, before, &env, param_hit);
            bound = entry.or(bound);
            line_shadowed |= same_line;
            continue;
        }
        let use_before = if before.is_empty()
            && (matches!(env.member_filter, MemberFilter::DynamicSpelling(_))
                || (matches!(
                    env.member_filter,
                    MemberFilter::Receiver(_) | MemberFilter::Namespace(_)
                ) && env.line_tail.dot_receiver.is_some()))
        {
            "."
        } else {
            before
        };
        let site = UseSite {
            code,
            start,
            name,
            before: use_before,
            after,
            prev,
            shadowed: !locals.is_empty() || bound.is_some() || line_shadowed,
            verified_member: !matches!(env.member_filter, MemberFilter::Any),
        };
        if let Some(k) = classify_use(&site, &env, spec) {
            best = pick(best, k);
        }
    }
    locals.extend(bound);
    best
}

pub(super) fn import_state(line: &str, block: &mut Option<(K, i32)>) -> Option<K> {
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

fn classify_use(site: &UseSite<'_>, env: &LineEnv<'_>, spec: &RefScanSpec<'_>) -> Option<K> {
    let call = site.after.starts_with('(')
        || site.after.starts_with("::<")
        || site.after.starts_with("!(");
    let callable = matches!(spec.profile, TargetProfile::Callable(_));
    let (code, start) = (site.code, site.start);
    let end = start + site.name.len();
    if env.grammar == Grammar::Shell && callable && commands(code, start, end) {
        let (quals, tracker) = (spec.expected_qualifiers, env.impl_tracker);
        let other = bad_qual(
            code,
            start,
            site.before,
            quals,
            env.grammar,
            tracker,
            env.depth,
        );
        return (!other).then_some(K::Call);
    }
    if site.before.ends_with("::") {
        let ok = !bad_qual(
            site.code,
            site.start,
            site.before,
            spec.expected_qualifiers,
            env.grammar,
            env.impl_tracker,
            env.depth,
        );
        return ok.then_some(if call {
            K::Call
        } else if spec.profile == TargetProfile::Type {
            K::TypeUse
        } else {
            K::ValueUse
        });
    }
    if site.before.ends_with('.') && !site.before.ends_with("..") {
        let recv = prev_ident(site.before.trim_end_matches('.').trim_end());
        return match (call, spec.profile) {
            (true, TargetProfile::Callable(true)) if env.grammar == Grammar::Rust => None,
            (true, _) => Some(K::Call),
            (false, TargetProfile::Callable(_)) => (site.verified_member
                || spec.expected_qualifiers.contains(&norm_segment(recv)))
            .then_some(K::ValueUse),
            _ => Some(K::ValueUse),
        };
    }
    if call {
        return (!site.shadowed).then_some(K::Call);
    }
    match spec.profile {
        TargetProfile::Callable(_) => {
            (!(site.after.starts_with('.') || site.shadowed || env.name_only))
                .then_some(K::ValueUse)
        }
        TargetProfile::Type
            if !site.name.bytes().any(|b| b.is_ascii_uppercase())
                && site.after.starts_with('.') =>
        {
            None
        }
        TargetProfile::Type => {
            let ty = site.name.bytes().any(|b| b.is_ascii_uppercase())
                || site.before.ends_with([':', '<'])
                || site.before.ends_with("->")
                || kw(TYPE_KW, site.prev)
                || site.after.starts_with("::")
                || site.after.starts_with(['<', '{']);
            Some(if ty { K::TypeUse } else { K::ValueUse })
        }
        // A member's lines are read by `ref_members`.
        TargetProfile::Value | TargetProfile::File | TargetProfile::Member(_) => {
            (!(site.shadowed && env.name_only)).then_some(K::ValueUse)
        }
    }
}

fn bad_qual(
    code: &str,
    start: usize,
    before: &str,
    expected: &HashSet<String>,
    grammar: Grammar,
    impl_tracker: &ImplTracker,
    depth: i32,
) -> bool {
    let Some(p) = before.strip_suffix("::").filter(|_| !expected.is_empty()) else {
        return false;
    };
    let q = prev_ident(p.trim_end());
    if q.is_empty() || matches!(q, "self" | "super" | "crate") {
        return false;
    }
    if q == "Self" {
        if grammar == Grammar::Rust {
            return !impl_tracker.self_matches_at(code, start, depth, expected);
        }
        return false;
    }
    !expected.contains(&norm_segment(q))
}

pub(super) fn pick(cur: Option<K>, next: K) -> Option<K> {
    let ord = [K::ValueUse, K::TypeUse, K::Call, K::Import, K::Export];
    let r = |k| ord.iter().position(|x| *x == k);
    Some(cur.filter(|&p| r(p) >= r(next)).unwrap_or(next))
}

fn kw(list: &str, w: &str) -> bool {
    !w.is_empty() && list.split(' ').any(|k| k == w)
}
