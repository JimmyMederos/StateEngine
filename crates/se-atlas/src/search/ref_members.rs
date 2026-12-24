//! How a line uses a field or an enum value.
//!
//! A bare word says nothing about a member: `depth` is as likely a local. A
//! field is used through a value (`x.depth`), or by naming it in a literal or
//! a pattern of its type (`Env { depth, .. }`); an enum value through its enum
//! (`Kind::Open`), or bare where the enum's values are in scope. Which type a
//! value has is not known here, so `x.depth` is a use of every field `depth`:
//! callers rank the files that name the type before the ones that do not.
use super::{
    confirm::{FileRead, hit_text, read_masked_lines_with},
    ref_lines::{RefScanSpec, first_spot, import_state, names_package, pick},
    ref_listed::mentions,
    ref_scope::{ImplTracker, prev_ident},
};
use crate::index::{
    custody::IndexSourceRoot,
    extract::{
        Grammar,
        declared::norm_segment,
        find_words,
        generic::{self, Spec, trait_of},
    },
};
use se_types::code::ReferenceKind as K;
use std::collections::HashSet;

/// Which kind of member a scan looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Member {
    Field,
    Variant,
}

/// Keep the lines of one file that use the member `spec` names.
pub(super) fn scan_member_file(
    root: &IndexSourceRoot,
    path: &str,
    file_id: i64,
    member: Member,
    spec: &RefScanSpec<'_>,
    mut emit: impl FnMut(u32, String, K),
) -> FileRead {
    let mut names: Vec<(&str, bool)> = spec.names.iter().map(|&(name, ex, _)| (name, ex)).collect();
    names.sort_unstable();
    names.dedup();
    let mut import_block = None;
    let mut brackets = Brackets::default();
    let mut impls = ImplTracker::default();
    let mut depth = 0i32;
    let declared_here = spec.declarations.iter().any(|(file, _)| *file == file_id);
    read_masked_lines_with(
        root,
        path,
        false,
        |grammar, _, masked| opened_enums(grammar.base(), masked),
        |opened, _, grammar, line, raw, code, _| {
            // A component file is read by the rules of the code it carries.
            let grammar = grammar.base();
            let listed = grammar.listed();
            let import = match listed {
                Some(row) => generic::imports::is_import(row, raw, code).then_some(K::Import),
                None => import_state(code, &mut import_block),
            };
            let mut best = None;
            if !spec.declarations.contains(&(file_id, line)) && !names_package(code) {
                for (start, end) in names.iter().flat_map(|(name, exact)| match listed {
                    Some(row) => {
                        let exact = *exact && !row.is(trait_of::FOLDS_CASE);
                        mentions(row, code, name, exact)
                    }
                    None => find_words(code, name, *exact),
                }) {
                    let site = MemberSite {
                        grammar,
                        code,
                        start,
                        before: code[..start].trim_end(),
                        after: code[end..].trim_start(),
                        import,
                        brackets: &brackets,
                        opened,
                        owners: spec.expected_qualifiers,
                        self_is_owner: match listed {
                            Some(_) => declared_here,
                            None => {
                                impls.self_matches_at(code, start, depth, spec.expected_qualifiers)
                            }
                        },
                    };
                    if let Some(kind) = site.classify(member) {
                        best = pick(best, kind);
                    }
                }
            }
            if grammar == Grammar::Rust {
                impls.advance_line(code, depth);
                for byte in code.bytes() {
                    depth = (depth + i32::from(byte == b'{') - i32::from(byte == b'}')).max(0);
                }
            }
            brackets.advance(grammar, code);
            let kept = best.filter(|kind| spec.kinds.is_empty() || spec.kinds.contains(kind));
            if let Some(kind) = kept {
                emit(line, hit_text(raw, first_spot(spec, code)), kind);
            }
            kept.is_some()
        },
    )
}

/// What stands before an open bracket.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Head {
    /// `Env {`, `Kind::Open {`, `Point(`: its last name.
    Named(String),
    /// The body of a declaration, a function or a statement.
    Body,
    /// Nothing that names a type: an anonymous literal or pattern.
    Bare,
}

/// The brackets open around a place in a file, innermost last.
#[derive(Clone, Default)]
pub(super) struct Brackets {
    open: Vec<(u8, Head)>,
}

impl Brackets {
    pub fn advance(&mut self, grammar: Grammar, code: &str) {
        for (at, byte) in code.bytes().enumerate() {
            match byte {
                b'(' | b'[' | b'{' => self.open.push((byte, head(grammar, &code[..at], byte))),
                b')' | b']' | b'}' => {
                    self.open.pop();
                }
                _ => {}
            }
        }
    }

    /// The innermost bracket open at `start` of the line `code`.
    fn around(&self, grammar: Grammar, code: &str, start: usize) -> Option<(u8, Head)> {
        let mut here = self.clone();
        here.advance(grammar, &code[..start]);
        here.open.pop()
    }
}

/// Words that introduce a body or an expression, never a type.
const STATEMENTS: &[&str] = &[
    "else",
    "try",
    "loop",
    "unsafe",
    "async",
    "move",
    "do",
    "finally",
    "struct",
    "interface",
    "enum",
    "union",
    "static",
];
const EXPRESSIONS: &[&str] = &[
    "return", "const", "let", "var", "default", "yield", "await", "in", "of", "case", "throw",
];
const DECLARES: &[&str] = &[
    "impl",
    "for",
    "struct",
    "enum",
    "union",
    "trait",
    "mod",
    "class",
    "interface",
    "extends",
    "implements",
    "namespace",
    "dyn",
    "func",
    "fn",
];

fn head(grammar: Grammar, before: &str, open: u8) -> Head {
    let text = without_types(before.trim_end());
    let text = text.strip_suffix("::").unwrap_or(text);
    let name = prev_ident(text);
    if name.is_empty() || EXPRESSIONS.contains(&name) {
        let body = open == b'{' && (text.ends_with([')', '>']) || text.is_empty());
        return if body { Head::Body } else { Head::Bare };
    }
    if STATEMENTS.contains(&name) {
        return Head::Body;
    }
    let lead = text[..text.len() - name.len()].trim_end();
    let from = lead.rfind([';', '{', '}']).map_or(0, |at| at + 1);
    let body = open == b'{'
        && (DECLARES.contains(&prev_ident(lead))
            || lead[from..].contains("->")
            || (lead.ends_with(')') && grammar == Grammar::Go));
    if body {
        Head::Body
    } else {
        Head::Named(name.to_owned())
    }
}

/// `text` without the `<...>` list it may end with.
fn without_types(text: &str) -> &str {
    if !text.ends_with('>') || text.ends_with("->") || text.ends_with("=>") {
        return text;
    }
    let mut depth = 0u32;
    for (at, byte) in text.bytes().enumerate().rev() {
        match byte {
            b'>' => depth += 1,
            b'<' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return text[..at].trim_end().trim_end_matches("::");
                }
            }
            _ => {}
        }
    }
    text
}

/// One place the member's name stands in code.
pub(super) struct MemberSite<'a> {
    pub grammar: Grammar,
    pub code: &'a str,
    pub start: usize,
    /// Code before and after the name, trimmed towards it.
    pub before: &'a str,
    pub after: &'a str,
    /// The line belongs to an import.
    pub import: Option<K>,
    pub brackets: &'a Brackets,
    /// Enums whose values the file brings into scope by themselves.
    pub opened: &'a HashSet<String>,
    /// The normalized names of the type, its aliases included.
    pub owners: &'a HashSet<String>,
    /// Whether `Self` here is the type.
    pub self_is_owner: bool,
}

impl MemberSite<'_> {
    pub fn classify(&self, member: Member) -> Option<K> {
        match (member, self.import) {
            (Member::Field, Some(_)) => None,
            (_, None) if self.grammar.listed().is_some() => self.listed(member),
            (Member::Field, None) => self.field(),
            (Member::Variant, Some(kind)) => self.imported().then_some(kind),
            (Member::Variant, None) => self.variant(),
        }
    }

    fn owns(&self, name: &str) -> bool {
        let own = self.grammar.listed().is_some() && matches!(name, "self" | "static");
        if name == "Self" || own {
            return self.self_is_owner;
        }
        !name.is_empty() && self.owners.contains(&norm_segment(name))
    }

    /// The value or type the name is reached through: `x` in `x.name`,
    /// `x?.name` and `x->name`.
    fn receiver(&self) -> Option<&str> {
        let through = self
            .before
            .strip_suffix("->")
            .or_else(|| self.before.strip_suffix('.').filter(|p| !p.ends_with('.')))?;
        let through = through.trim_end();
        Some(prev_ident(
            through.strip_suffix(['?', '!']).unwrap_or(through),
        ))
    }

    /// A use in a language that a row of `generic::table` describes.
    fn listed(&self, member: Member) -> Option<K> {
        const SIGNS: &[&str] = &["::", "->", "?.", "&.", ".", "@"];
        let is = |traits| {
            self.grammar
                .listed()
                .is_some_and(|row: &Spec| row.is(traits))
        };
        let glued = self.before.len() == self.start;
        // `Order::$total` and `@total` name a property too.
        let before = self.before.strip_suffix('$').unwrap_or(self.before);
        let through = SIGNS.iter().find_map(|sign| before.strip_suffix(sign));
        let receiver = through
            .filter(|rest| glued && !rest.ends_with('.'))
            .map(|rest| prev_ident(rest.trim_end()));
        match (member, receiver) {
            (Member::Field, Some(_)) if self.after.starts_with('(') => Some(K::Call),
            (Member::Field, Some(_)) => Some(K::ValueUse),
            // A record's field is a function of the record.
            (Member::Field, None) if is(trait_of::EQUATIONS) => Some(K::ValueUse),
            (Member::Field, None) => self.field(),
            // `.open` leaves out an enum the compiler infers.
            (Member::Variant, Some(name)) => {
                (name.is_empty() || self.owns(name)).then_some(K::ValueUse)
            }
            // A lowercase word is as likely a local, unless this language
            // writes its values bare.
            (Member::Variant, None) => {
                let bare = trait_of::SUM_TYPES | trait_of::EQUATIONS | trait_of::FOLDS_CASE;
                let named = self.code[self.start..].starts_with(char::is_uppercase);
                (named || is(bare)).then_some(K::ValueUse)
            }
        }
    }

    fn field(&self) -> Option<K> {
        if self.receiver().is_some() {
            let called = self.after.starts_with('(');
            return match (called, self.grammar) {
                // `x.name(` calls a method; a field is called `(x.name)(`.
                (true, Grammar::Rust) => None,
                (true, _) => Some(K::Call),
                (false, _) => Some(K::ValueUse),
            };
        }
        let listed = self.grammar.listed().is_some();
        let named_argument = self.after.starts_with('=') && !self.after.starts_with("==");
        let keyed = self.after.starts_with(':') && !self.after.starts_with("::")
            || listed && named_argument;
        let script = matches!(self.grammar, Grammar::JavaScript | Grammar::TypeScript);
        let leads = self.before.is_empty()
            || self.before.ends_with(['{', ','])
            || matches!(prev_ident(self.before), "ref" | "mut");
        let ends = self.after.is_empty()
            || self.after.starts_with([',', '}'])
            || (script && self.after.starts_with('=') && !self.after.starts_with("=="));
        if !(leads || self.before.ends_with('(')) || !(keyed || ends || named_argument) {
            return None;
        }
        let (open, head) = self.brackets.around(self.grammar, self.code, self.start)?;
        let used = match (open, head) {
            (b'{', Head::Named(name)) => leads && (keyed || ends) && self.owns(&name),
            // An object literal or a pattern that names no type may be one.
            (b'{', Head::Bare) => {
                let go = self.grammar == Grammar::Go;
                leads && (keyed || ends && !listed) && (script || go || listed)
            }
            (b'(', Head::Named(name)) => (named_argument || listed && keyed) && self.owns(&name),
            _ => false,
        };
        used.then_some(K::ValueUse)
    }

    fn variant(&self) -> Option<K> {
        if let Some(path) = self.before.strip_suffix("::") {
            return self
                .owns(prev_ident(without_types(path.trim_end())))
                .then_some(K::ValueUse);
        }
        if let Some(receiver) = self.receiver() {
            let inferred = receiver.is_empty() && self.grammar == Grammar::Zig;
            return (inferred || self.owns(receiver)).then_some(K::ValueUse);
        }
        let in_scope = match self.grammar {
            Grammar::C | Grammar::Cpp | Grammar::Java | Grammar::Kotlin => true,
            Grammar::Rust => self.opened.iter().any(|name| self.owns(name)),
            _ => false,
        };
        let key = self.after.starts_with(':') && self.grammar == Grammar::Rust;
        (in_scope && !key).then_some(K::ValueUse)
    }

    /// Whether an import line brings in this very value: `use Kind::Open`,
    /// `use Kind::{Open, Shut}`.
    fn imported(&self) -> bool {
        if let Some(path) = self.before.strip_suffix("::") {
            return self.owns(prev_ident(path.trim_end()));
        }
        let around = self.brackets.around(self.grammar, self.code, self.start);
        matches!(around, Some((b'{', Head::Named(name))) if self.owns(&name))
    }
}

/// Enums a Rust file brings values of into scope: `use Kind::*`,
/// `use Kind::{Open, Shut}`, `use Kind::Open`.
pub(super) fn opened_enums(grammar: Grammar, masked: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    if grammar != Grammar::Rust {
        return out;
    }
    for (at, _) in masked.match_indices("use ") {
        let end = masked[at..].find(';').map_or(masked.len(), |n| at + n);
        let path = &masked[at + 4..end];
        for (colons, _) in path.match_indices("::") {
            let name = prev_ident(&path[..colons]);
            if name.starts_with(|c: char| c.is_uppercase()) {
                out.insert(name.to_owned());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How line `at` (1-based) of `text` uses `name`, a member of `Env`.
    fn uses(grammar: Grammar, member: Member, text: &str, name: &str) -> Vec<(usize, K)> {
        let owners = HashSet::from(["env".to_owned()]);
        let opened = opened_enums(grammar, text);
        let mut brackets = Brackets::default();
        let mut out = Vec::new();
        for (at, code) in text.lines().enumerate() {
            for (start, end) in crate::index::extract::find_words(code, name, true) {
                let site = MemberSite {
                    grammar,
                    code,
                    start,
                    before: code[..start].trim_end(),
                    after: code[end..].trim_start(),
                    import: code.starts_with("use ").then_some(K::Import),
                    brackets: &brackets,
                    opened: &opened,
                    owners: &owners,
                    self_is_owner: true,
                };
                out.extend(site.classify(member).map(|kind| (at + 1, kind)));
            }
            brackets.advance(grammar, code);
        }
        out
    }

    #[test]
    fn a_field_is_used_through_a_value_or_in_its_types_literal() {
        let text = "let a = env.depth + self.inner.depth;\nlet depth = 3;\nrun(depth);\nx.depth();\nlet e = Env { depth, line: 1 };\nlet e = Env {\n    line,\n    depth: 4,\n};\nlet o = Other { depth: 1 };\nfn f(depth: u8) -> Env {\n    depth\n}\nlet Env::<T> { depth, .. } = e;\n(x.depth)(1);\n";
        let lines: Vec<usize> = uses(Grammar::Rust, Member::Field, text, "depth")
            .into_iter()
            .map(|(line, _)| line)
            .collect();
        assert_eq!(lines, [1, 1, 5, 8, 14, 15]);
    }

    #[test]
    fn an_object_literal_or_pattern_may_name_a_script_field() {
        let text = "const { depth } = env;\nrender({ depth: 1 });\nconst depth = 1;\nenv?.depth;\nfunction f(depth: number) {}\nreturn {\n  depth,\n};\n";
        let lines: Vec<usize> = uses(Grammar::TypeScript, Member::Field, text, "depth")
            .into_iter()
            .map(|(line, _)| line)
            .collect();
        assert_eq!(lines, [1, 2, 4, 7]);
    }

    #[test]
    fn an_enum_value_needs_its_enum() {
        let text = "Env::Open => 1,\nOther::Open => 1,\nSelf::Open,\nlet x: Open = 1;\n";
        assert_eq!(
            uses(Grammar::Rust, Member::Variant, text, "Open"),
            [(1, K::ValueUse), (3, K::ValueUse)]
        );
        let bare = "use super::Env::{Open, Shut};\nmatch x { Open => 1 }\n";
        assert_eq!(
            uses(Grammar::Rust, Member::Variant, bare, "Open"),
            [(1, K::Import), (2, K::ValueUse)]
        );
        let script = "x === Env.Open;\nOther.Open;\nOpen;\n";
        assert_eq!(
            uses(Grammar::TypeScript, Member::Variant, script, "Open"),
            [(1, K::ValueUse)]
        );
    }
}
