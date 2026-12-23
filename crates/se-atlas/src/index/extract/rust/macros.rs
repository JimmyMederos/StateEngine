//! Types, values and functions declared by a macro call.
//!
//! `opaque_id! { SessionId, "ses" }` declares `SessionId` though no keyword
//! says so. A call where an item could stand is recorded as the possible
//! declaration of each argument it leads with ([`declared`]); what the macro
//! really makes is read from its own rules ([`makes`]) and noted in its
//! signature, so a query can tell `opaque_id!(SessionId)` from
//! `impl_display!(SessionId)` whichever files the two live in.
use super::{item_kind, split_word, strip_attributes, visibility};
use crate::index::extract::{
    char_prefix,
    kind::SymbolKind,
    members::{angle_after, offset_in},
    outline::{ident, skip_group},
    symbols::collapse,
};

/// Arguments of one call recorded at most.
const MAX_ARGS: usize = 4_096;
/// Marks a stored accuracy as a macro argument's place; see [`CallArg::code`].
const CODE_BASE: i64 = 16;

/// What stands before an argument in its call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Separator {
    None = 0,
    Comma = 1,
    Semicolon = 2,
}

/// Which argument of a macro call names a symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CallArg {
    /// Zero-based, counting every `,` and `;` outside brackets.
    pub index: u16,
    pub after: Separator,
}

impl CallArg {
    /// The value stored in `sym.accuracy`: the declaration is only as sure as
    /// the macro's rules make this argument.
    pub fn code(self) -> i64 {
        CODE_BASE + i64::from(self.index) * 4 + self.after as i64
    }

    pub fn from_code(code: i64) -> Option<Self> {
        let place = code.checked_sub(CODE_BASE).filter(|place| *place >= 0)?;
        let after = match place % 4 {
            0 => Separator::None,
            1 => Separator::Comma,
            2 => Separator::Semicolon,
            _ => return None,
        };
        Some(Self {
            index: u16::try_from(place / 4).ok()?,
            after,
        })
    }
}

/// One declaration a call may make.
pub(crate) struct Made {
    pub name: String,
    pub kind: SymbolKind,
    /// `None` when the argument spells its own keyword (`pub struct Name`).
    pub arg: Option<CallArg>,
    /// Byte range of the whole argument, and of the name, in the call's
    /// arguments.
    pub span: (usize, usize),
    pub name_at: usize,
    pub by: String,
    /// The values or fields in the `{...}` right after the name.
    pub members: Vec<(String, SymbolKind, (usize, usize))>,
}

/// The macro a header ending in `!` calls, without its path.
pub(crate) fn called(header: &str) -> Option<&str> {
    let path = strip_attributes(header).trim().strip_suffix('!')?;
    let valid = |c: char| c.is_alphanumeric() || matches!(c, '_' | ':' | '$');
    let name = path.rsplit("::").next()?;
    (!name.is_empty() && path.chars().all(valid) && name != "macro_rules").then_some(name)
}

/// What a call to `by` with these masked arguments may declare. The outline
/// scanner already reads the items spelled out in a `{...}` call.
pub(crate) fn declared(by: &str, args: &str, braced: bool) -> Vec<Made> {
    let mut out = Vec::new();
    for (index, (after, entry)) in entries(args).into_iter().take(MAX_ARGS).enumerate() {
        let (_, rest) = visibility(strip_attributes(entry));
        let (word, tail) = split_word(rest);
        let spelled = item_kind(word);
        if spelled.is_some() && braced {
            continue;
        }
        let from = if spelled.is_some() {
            tail.trim_start()
        } else {
            rest
        };
        let name = ident(from);
        if !names_item(name) || !ends_name(&from[name.len()..]) {
            continue;
        }
        let Ok(index) = u16::try_from(index) else {
            break;
        };
        let start = offset_in(args, rest);
        out.push(Made {
            name: name.to_owned(),
            kind: spelled.unwrap_or_else(|| guess(name)),
            arg: spelled.is_none().then_some(CallArg { index, after }),
            span: (start, offset_in(args, entry) + entry.trim_end().len()),
            name_at: offset_in(args, from),
            by: by.to_owned(),
            members: members(args, &from[name.len()..]),
        });
    }
    out
}

/// `args` cut at each `,` and `;` outside brackets, with what came before.
fn entries(args: &str) -> Vec<(Separator, &str)> {
    let bytes = args.as_bytes();
    let (mut depth, mut angle, mut from) = (0u32, 0u32, 0usize);
    let mut after = Separator::None;
    let mut out = Vec::new();
    for (at, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'<' | b'>' => angle = angle_after(bytes, at, angle),
            b',' | b';' if depth == 0 && angle == 0 => {
                out.push((after, &args[from..at]));
                after = if *byte == b',' {
                    Separator::Comma
                } else {
                    Separator::Semicolon
                };
                from = at + 1;
            }
            _ => {}
        }
    }
    out.push((after, &args[from..]));
    out
}

/// Whether a word can be the name of a declaration.
fn names_item(name: &str) -> bool {
    let reserved = matches!(
        name,
        "" | "_" | "crate" | "self" | "super" | "Self" | "true" | "false" | "dyn" | "impl" | "mut"
    );
    !reserved && !name.contains('$') && !name.starts_with(|c: char| c.is_ascii_digit())
}

/// Whether a leading word stands alone as an argument, rather than starting a
/// path, a call chain or an expression.
fn ends_name(rest: &str) -> bool {
    let rest = rest.trim_start();
    let expression = rest.starts_with("::") || rest.starts_with("==");
    !expression && (rest.is_empty() || rest.starts_with([':', '=', '(', '{', '<', '[']))
}

/// What a name most likely is until the macro's rules say.
fn guess(name: &str) -> SymbolKind {
    let upper = name.starts_with(|c: char| c.is_uppercase());
    match (upper, name.contains(|c: char| c.is_lowercase())) {
        (true, true) => SymbolKind::Type,
        (true, false) if name.len() > 1 => SymbolKind::Const,
        (true, false) => SymbolKind::Type,
        (false, _) => SymbolKind::Function,
    }
}

/// The entries of a `{...}` directly after a name: `Name { A => "a" }` lists
/// values, `Name { a: u8 }` fields.
fn members(args: &str, rest: &str) -> Vec<(String, SymbolKind, (usize, usize))> {
    let open = rest.trim_start();
    if !open.starts_with('{') {
        return Vec::new();
    }
    let body = open.len() - skip_group(open, b'{', b'}').len();
    let inner = open.get(1..body.saturating_sub(1)).unwrap_or("");
    entries(inner)
        .into_iter()
        .take(MAX_ARGS)
        .filter_map(|(_, entry)| {
            let (_, text) = visibility(strip_attributes(entry));
            let name = ident(text);
            let tail = text[name.len()..].trim_start();
            let field = tail.starts_with(':') && !tail.starts_with("::");
            let value = tail.is_empty() || tail.starts_with(['=', '(', '{']);
            let kind = if field {
                SymbolKind::Field
            } else if value {
                SymbolKind::Variant
            } else {
                return None;
            };
            let start = offset_in(args, text);
            let span = (start, start + text.trim_end().len());
            names_item(name).then(|| (name.to_owned(), kind, span))
        })
        .collect()
}

/// One declaration a macro makes, as its signature notes it:
/// `struct @1`, `variant @1,+ of Kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Makes {
    pub kind: SymbolKind,
    /// One-based argument that names it.
    arg: u16,
    /// The argument repeats, each after this separator.
    repeats: Option<Separator>,
    /// The enum holding it, when the macro names one.
    pub owner: Option<String>,
}

const NOTE: &str = " [makes ";
/// Longest signature stored.
const MAX_SIG: usize = 120;

impl Makes {
    /// Whether the rule makes the argument at `place`.
    pub fn covers(&self, place: CallArg) -> bool {
        let first = self.arg.saturating_sub(1);
        place.index == first
            || place.index > first && self.repeats.is_some_and(|by| by == place.after)
    }

    fn text(&self) -> String {
        let repeats = match self.repeats {
            None => "",
            Some(Separator::Comma) => ",+",
            Some(Separator::Semicolon) => ";+",
            Some(Separator::None) => "+",
        };
        let owner = self.owner.as_deref();
        let owner = owner.map_or_else(String::new, |owner| format!(" of {owner}"));
        format!("{} @{}{repeats}{owner}", self.kind.name(), self.arg)
    }

    fn parse(text: &str) -> Option<Self> {
        let (rule, owner) = match text.split_once(" of ") {
            Some((rule, owner)) => (rule, Some(owner.to_owned())),
            None => (text, None),
        };
        let (word, arg) = rule.split_once(" @")?;
        let digits = arg.trim_end_matches(['+', ',', ';']);
        Some(Self {
            kind: MADE_KINDS.into_iter().find(|kind| kind.name() == word)?,
            arg: digits.parse().ok()?,
            repeats: match &arg[digits.len()..] {
                "" => None,
                ",+" => Some(Separator::Comma),
                ";+" => Some(Separator::Semicolon),
                "+" => Some(Separator::None),
                _ => return None,
            },
            owner,
        })
    }
}

const MADE_KINDS: [SymbolKind; 9] = [
    SymbolKind::Struct,
    SymbolKind::Enum,
    SymbolKind::Interface,
    SymbolKind::Type,
    SymbolKind::Module,
    SymbolKind::Function,
    SymbolKind::Const,
    SymbolKind::Variable,
    SymbolKind::Variant,
];

/// `sig` with what the macro makes, as many notes as the signature holds.
pub(crate) fn noted(sig: &str, makes: &[Makes]) -> String {
    let mut out = sig.to_owned();
    for (at, made) in makes.iter().enumerate() {
        let text = made.text();
        let lead = if at == 0 { NOTE } else { ", " };
        if out.len() + lead.len() + text.len() + 1 > MAX_SIG {
            break;
        }
        out.push_str(lead);
        out.push_str(&text);
    }
    if out.len() > sig.len() {
        out.push(']');
    }
    out
}

/// What the macro with this stored signature makes.
pub(crate) fn makes_of(sig: &str) -> Vec<Makes> {
    let Some((_, notes)) = sig.split_once(NOTE) else {
        return Vec::new();
    };
    let notes = notes.strip_suffix(']').unwrap_or(notes);
    notes.split(", ").filter_map(Makes::parse).collect()
}

/// The signature of a declaration made by a call: its own argument, then the
/// macro, which [`made_by`] reads back.
pub(crate) fn made_sig(argument: &str, by: &str) -> String {
    let tail = format!(" [made by {by}!]");
    let text = collapse(argument);
    let room = MAX_SIG.saturating_sub(tail.len());
    let shown = char_prefix(&text, room);
    let out = format!("{shown}{tail}");
    char_prefix(&out, MAX_SIG).to_owned()
}

/// The macro named by a signature [`made_sig`] wrote.
pub(crate) fn made_by(sig: &str) -> Option<&str> {
    let (_, by) = sig.rsplit_once(" [made by ")?;
    by.strip_suffix("!]")
}

/// What a `macro_rules!` body declares from its arguments: each rule's
/// `struct $name`, `enum $name` and the like, and the values of its enums.
/// Rules starting with `@` are the macro's own helpers, never called by name.
/// `known` gives what another macro makes, for a rule that hands its argument
/// on: `counter!($name)`.
pub(crate) fn makes(rules: &str, known: impl Fn(&str) -> Vec<Makes>) -> Vec<Makes> {
    let mut out: Vec<Makes> = Vec::new();
    let mut rest = rules;
    while let Some((pattern, after)) = next_group(rest) {
        let Some((body, after)) = next_group(after) else {
            break;
        };
        rest = after;
        if pattern.trim_start().starts_with('@') {
            continue;
        }
        let places = places(pattern);
        let mut made = made_vars(body);
        made.extend(handed_on(body, &known));
        for (kind, var, owner) in made {
            let Some(place) = places.iter().find(|place| place.var == var) else {
                continue;
            };
            let made = Makes {
                kind,
                arg: place.index.saturating_add(1),
                repeats: place.repeats,
                owner,
            };
            if !out.contains(&made) {
                out.push(made);
            }
        }
    }
    out
}

/// The inside of the next bracket group in `text`, and what follows it.
fn next_group(text: &str) -> Option<(&str, &str)> {
    let open = text.find(['(', '[', '{'])?;
    let group = &text[open..];
    let rest = match group.as_bytes().first() {
        Some(b'(') => skip_group(group, b'(', b')'),
        Some(b'[') => skip_group(group, b'[', b']'),
        _ => skip_group(group, b'{', b'}'),
    };
    let inner = group.get(1..group.len() - rest.len()).unwrap_or("");
    Some((
        inner.get(..inner.len().saturating_sub(1)).unwrap_or(""),
        rest,
    ))
}

/// A `$name` leading one argument of a rule's pattern.
struct Position<'t> {
    var: &'t str,
    index: u16,
    repeats: Option<Separator>,
}

/// The `$name`s that lead an argument of `pattern`. Past a repetition no
/// argument has a fixed place.
fn places(pattern: &str) -> Vec<Position<'_>> {
    let mut out = Vec::new();
    let (mut index, mut leads) = (0u16, true);
    let mut rest = pattern.trim_start();
    while let Some(first) = rest.chars().next() {
        if let Some(group) = rest.strip_prefix("$(") {
            let after = skip_group(&rest[1..], b'(', b')');
            let inner = &group[..(group.len() - after.len()).saturating_sub(1)];
            let (explicit, operator, tail) = repetition(after);
            rest = tail.trim_start();
            if inner.trim_start().starts_with('#') {
                continue;
            }
            if operator == Some('?') {
                let optional = inner.trim_start();
                if let Some(next) = optional.strip_prefix([',', ';']) {
                    index = index.saturating_add(1);
                    if let Some(var) = leading_var(next) {
                        out.push(Position {
                            var,
                            index,
                            repeats: None,
                        });
                    }
                    leads = false;
                }
                continue;
            }
            if leads && let Some(var) = leading_var(inner) {
                let trailing = match inner.trim_end().chars().next_back() {
                    Some(',') => Separator::Comma,
                    Some(';') => Separator::Semicolon,
                    _ => Separator::None,
                };
                out.push(Position {
                    var,
                    index,
                    repeats: Some(explicit.unwrap_or(trailing)),
                });
            }
            return out;
        }
        if let Some((var, fragment, tail)) = variable(rest) {
            rest = tail.trim_start();
            if fragment == "vis" {
                continue;
            }
            if leads {
                out.push(Position {
                    var,
                    index,
                    repeats: None,
                });
            }
            leads = false;
            continue;
        }
        rest = match first {
            ',' | ';' => {
                index = index.saturating_add(1);
                leads = true;
                &rest[1..]
            }
            '(' => skip_group(rest, b'(', b')'),
            '[' => skip_group(rest, b'[', b']'),
            '{' => skip_group(rest, b'{', b'}'),
            _ => &rest[first.len_utf8()..],
        };
        leads &= matches!(first, ',' | ';') || first.is_whitespace();
        rest = rest.trim_start();
    }
    out
}

/// The separator and operator after a `$(...)`, and what follows them.
fn repetition(after: &str) -> (Option<Separator>, Option<char>, &str) {
    let operator = |c: char| matches!(c, '+' | '*' | '?');
    let mut chars = after.char_indices();
    let Some((_, first)) = chars.next() else {
        return (None, None, after);
    };
    if operator(first) {
        return (None, Some(first), &after[1..]);
    }
    let separator = match first {
        ',' => Some(Separator::Comma),
        ';' => Some(Separator::Semicolon),
        _ => None,
    };
    match after[first.len_utf8()..].find(operator) {
        // `=>` and other multi-character separators are at most a few bytes.
        Some(at) if at < 4 => {
            let at = first.len_utf8() + at;
            let sign = after[at..].chars().next();
            (separator, sign, &after[at + 1..])
        }
        _ => (None, None, after),
    }
}

/// `$name:fragment` at the start of `text`, and what follows it.
fn variable(text: &str) -> Option<(&str, &str, &str)> {
    let rest = text.strip_prefix('$')?;
    let var = word(rest);
    let tail = rest[var.len()..].trim_start().strip_prefix(':')?;
    let tail = tail.trim_start();
    let fragment = word(tail);
    (!var.is_empty()).then(|| (var, fragment, &tail[fragment.len()..]))
}

/// The variable a repeated argument starts with, past attributes and
/// visibility.
fn leading_var(text: &str) -> Option<&str> {
    let mut rest = text.trim_start();
    loop {
        if rest.starts_with("$(") {
            let after = skip_group(&rest[1..], b'(', b')');
            rest = repetition(after).2.trim_start();
            continue;
        }
        let (var, fragment, tail) = variable(rest)?;
        if fragment != "vis" {
            return Some(var);
        }
        rest = tail.trim_start();
    }
}

/// The leading `[A-Za-z0-9_]*` of `text`.
fn word(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

/// A variable a rule declares, as what, and the enum holding it.
type MadeVar<'t> = (SymbolKind, &'t str, Option<String>);

/// Every `$name` a rule's body passes to a macro that declares it.
fn handed_on<'t>(body: &'t str, known: &impl Fn(&str) -> Vec<Makes>) -> Vec<MadeVar<'t>> {
    let mut out = Vec::new();
    for (at, _) in body.match_indices('!') {
        let callee = trailing_word(&body[..at]);
        let rest = body[at + 1..].trim_start();
        if callee.is_empty() || !rest.starts_with(['(', '{', '[']) {
            continue;
        }
        let Some((args, _)) = next_group(rest) else {
            continue;
        };
        let makes = known(callee);
        if makes.is_empty() {
            continue;
        }
        for (index, (after, entry)) in entries(args).into_iter().take(MAX_ARGS).enumerate() {
            let (Some(var), Ok(index)) = (value_var(entry), u16::try_from(index)) else {
                continue;
            };
            let place = CallArg { index, after };
            let made = makes.iter().filter(|made| made.covers(place));
            out.extend(made.map(|made| (made.kind, var, made.owner.clone())));
        }
    }
    out
}

/// The `[A-Za-z0-9_]*` `text` ends with.
fn trailing_word(text: &str) -> &str {
    let start = text
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
        .map_or(0, |(at, c)| at + c.len_utf8());
    &text[start..]
}

/// Every `$name` a rule's body declares: `struct $name`, or `$name` leading a
/// value of an `enum`, with that enum's name.
fn made_vars(body: &str) -> Vec<MadeVar<'_>> {
    let mut out = Vec::new();
    for (at, _) in body.match_indices('$') {
        let var = word(&body[at + 1..]);
        let before = body[..at].trim_end();
        let before = ["mut", "ref"]
            .into_iter()
            .find_map(|word| before.strip_suffix(word))
            .map_or(before, str::trim_end);
        if let Some(kind) = item_kind(trailing_word(before)).filter(|_| !var.is_empty()) {
            out.push((kind, var, None));
        }
    }
    for (at, _) in body.match_indices("enum") {
        let rest = &body[at + 4..];
        let owner = word(rest.trim_start());
        let whole = !body[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
        if !whole || !rest.starts_with(char::is_whitespace) || owner.is_empty() {
            continue;
        }
        let tail = rest.trim_start()[owner.len()..].trim_start();
        if !tail.starts_with('{') {
            continue;
        }
        let Some((values, _)) = next_group(tail) else {
            continue;
        };
        if let Some(var) = value_var(values) {
            out.push((SymbolKind::Variant, var, Some(owner.to_owned())));
        }
    }
    out
}

/// The variable naming each value in an enum's body: `$( #[..] $name, )+`.
fn value_var(values: &str) -> Option<&str> {
    let mut rest = values.trim_start();
    loop {
        if let Some(group) = rest.strip_prefix("$(") {
            let attributes = group.trim_start().starts_with('#')
                && skip_group(group.trim_start().get(1..)?, b'[', b']')
                    .trim_start()
                    .starts_with(')');
            rest = if attributes {
                repetition(skip_group(&rest[1..], b'(', b')'))
                    .2
                    .trim_start()
            } else {
                group.trim_start()
            };
        } else if rest.starts_with('#') {
            rest = strip_attributes(rest).trim_start();
            if rest.starts_with('#') {
                return None;
            }
        } else {
            let var = word(rest.strip_prefix('$')?);
            return (!var.is_empty()).then_some(var);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notes(rules: &str) -> String {
        noted("m", &makes(rules, |_| Vec::new()))
    }

    #[test]
    fn a_macro_that_hands_its_argument_on_makes_what_the_other_does() {
        let counter = makes(
            "($name:ident, $zero:expr) => { pub struct $name(u64); };",
            |_| Vec::new(),
        );
        let known = |name: &str| {
            if name == "counter" {
                counter.clone()
            } else {
                Vec::new()
            }
        };
        let rules = "($name:ident) => { counter!($name, false); show!($name); };";
        assert_eq!(noted("m", &makes(rules, known)), "m [makes struct @1]");
        let second = "($why:expr, $name:ident) => { counter!(1, $name); };";
        assert_eq!(noted("m", &makes(second, known)), "m", "another argument");
    }

    #[test]
    fn a_macro_notes_the_arguments_it_declares() {
        let one = "($(#[$doc:meta])* $name:ident, $prefix:literal) => { $(#[$doc])* pub struct $name(String); impl $name {} };";
        assert_eq!(notes(one), "m [makes struct @1]");
        let two =
            "($a:ident($x:ty), $b:ident($y:ty)) => { pub struct $a($x); pub struct $b($y); };";
        assert_eq!(notes(two), "m [makes struct @1, struct @2]");
        let group = "($check:ident, $p:expr; $($name:ident => $max:literal),+ $(,)?) => {$( pub struct $name(String); )+};";
        assert_eq!(notes(group), "m [makes struct @3,+]");
        let values = "($($(#[$c:meta])* $v:ident => ($w:literal) { $($f:ident:$t:ty),* } => $m:literal;)+) => { pub enum Code { $(#[serde(rename=$w)] $v,)+ } };";
        assert_eq!(notes(values), "m [makes variant @1;+ of Code]");
        // Implementing a trait for an argument declares nothing.
        let implements =
            "($($ty:ty),+) => { $(impl Validate for $ty { fn validate(&self) {} })+ };";
        assert_eq!(notes(implements), "m");
    }

    #[test]
    fn a_note_reads_back_and_covers_only_its_own_arguments() {
        let sig = noted(
            "macro_rules! ids",
            &makes(
                "($($n:ident => $p:literal),+) => { $(struct $n;)+ };",
                |_| Vec::new(),
            ),
        );
        let [made] = makes_of(&sig)
            .try_into()
            .unwrap_or_else(|_| panic!("{sig}"));
        let place = |index, after| CallArg { index, after };
        assert!(made.covers(place(0, Separator::None)));
        assert!(made.covers(place(7, Separator::Comma)));
        assert!(!made.covers(place(7, Separator::Semicolon)));
        for arg in [place(0, Separator::None), place(9, Separator::Semicolon)] {
            assert_eq!(CallArg::from_code(arg.code()), Some(arg));
        }
        assert_eq!(CallArg::from_code(1), None, "a file's own accuracy");
    }

    #[test]
    fn a_call_offers_each_argument_that_could_be_a_name() {
        let names = |args, braced| -> Vec<(String, u16)> {
            declared("m", args, braced)
                .into_iter()
                .filter_map(|made| Some((made.name, made.arg?.index)))
                .collect()
        };
        assert_eq!(
            names("root, crate::Id, RootId", false),
            [("root".into(), 0), ("RootId".into(), 2)]
        );
        assert_eq!(
            names("A(u8) => 1, B => 2; C", true),
            [("A".into(), 0), ("B".into(), 1), ("C".into(), 2)]
        );
        assert!(names("\"   \", 32, a + b, x.y()", false).is_empty());
        let made = declared("m", "Kind { On => 1, Off => 2 }", true);
        let values: Vec<&str> = made[0].members.iter().map(|m| m.0.as_str()).collect();
        assert_eq!(values, ["On", "Off"]);
    }
}
