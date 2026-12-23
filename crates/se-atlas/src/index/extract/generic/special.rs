//! Declarations no leading word announces: equations, clauses, style rules,
//! markup elements, settings and TeX commands.
use super::{Spec, body, flow, outline::Found, pattern, source::Source, trait_of};
use crate::index::extract::{MAX_SYMBOLS, SymbolKind};
use std::collections::{HashMap, HashSet};

pub(super) fn add(spec: &Spec, source: &Source<'_>, found: &mut Vec<Found>) {
    if spec.is(trait_of::EQUATIONS) {
        equations(spec, source, found);
    }
    if spec.is(trait_of::CLAUSES) {
        clauses(spec, source, found);
    }
    if spec.is(trait_of::SELECTORS) {
        selectors(source, found);
    }
    if spec.is(trait_of::ELEMENTS) {
        elements(source, found);
    }
    if spec.is(trait_of::SETTINGS) {
        settings(source, found);
    }
    if spec.is(trait_of::TEX) {
        tex(source, found);
    }
    if spec.is(trait_of::SELECTOR_METHODS) {
        selector_methods(source, found);
    }
    if spec.is(trait_of::LABELS) {
        labels(spec, source, found);
    }
    if spec.is(trait_of::NAMED_CALLS) {
        named_calls(source, found);
    }
}

/// Whether the name at `at` leads a declaration of one of these forms on the
/// first line of `source`.
pub(super) fn leads(spec: &Spec, source: &Source<'_>, at: usize) -> bool {
    let Some(line) = source.lines.first() else {
        return false;
    };
    let margin = at == line.body && line.indent == 0;
    let text = source.slice(line.body, line.end);
    spec.is(trait_of::EQUATIONS) && margin && equation(spec, source, 0).is_some()
        || spec.is(trait_of::CLAUSES) && margin && (text.contains("->") || text.contains(":-"))
        || spec.is(trait_of::LABELS) && margin && text.contains(':')
        || spec.is(trait_of::SELECTORS) && text.ends_with(['{', ','])
        || spec.is(trait_of::SELECTOR_METHODS) && text.starts_with(['-', '+'])
        || spec.is(trait_of::SETTINGS) && at == line.body
}

/// Words that lead a line at the margin without naming a function.
const LEADERS: &str = "module import data type newtype class instance deriving infix infixl infixr foreign where \
    if let in case of then else default pattern port exposing effect family role via derive";

/// Functions written as equations, `name args = body` with an optional
/// `name :: Type` above them. All lines of one name are one declaration.
fn equations(spec: &Spec, source: &Source<'_>, found: &mut Vec<Found>) {
    let mut last: Option<usize> = None;
    let taken: Vec<(usize, usize, bool)> = found
        .iter()
        .map(|one| (one.start, one.end, one.kind == SymbolKind::Impl))
        .collect();
    let mut taken = taken.into_iter().peekable();
    for (index, line) in source.lines.iter().enumerate() {
        if line.is_blank() || line.inside != 0 {
            continue;
        }
        while taken.peek().is_some_and(|(_, end, _)| *end <= line.body) {
            taken.next();
        }
        let holder = taken.peek().filter(|(start, ..)| *start < line.body);
        // Class methods are signatures one step in; anything deeper is local.
        if line.indent > 0 && holder.is_none() {
            continue;
        }
        let Some((name, signature)) = equation(spec, source, index) else {
            if line.indent == 0 {
                last = None;
            }
            continue;
        };
        // An instance defines its methods in lines at its first step.
        let method = holder
            .filter(|(.., instance)| *instance)
            .is_some_and(|(start, ..)| {
                let first = source.next_line(source.line_at(*start));
                first.is_some_and(|first| source.lines[first].indent == line.indent)
            });
        if line.indent > 0 && !signature && !method {
            continue;
        }
        let end = body::indented(spec, source, index, line.indent);
        if let Some(open) = last
            && let Some(one) = found.get_mut(open)
            && one.name == name
        {
            one.end = end.max(one.end);
            continue;
        }
        if found.len() >= MAX_SYMBOLS {
            break;
        }
        last = Some(found.len());
        found.push(Found::new(
            name,
            SymbolKind::Function,
            line.body,
            line.end,
            end,
        ));
    }
}

/// The name an equation or signature on this line defines, and whether it is
/// a signature.
fn equation<'t>(spec: &Spec, source: &Source<'t>, index: usize) -> Option<(&'t str, bool)> {
    let line = source.lines.get(index)?;
    let text = source.slice(line.body, line.end);
    if let Some(rest) = text.strip_prefix('(') {
        // An operator's signature: `(<+>) :: a -> a`.
        let (name, after) = rest.split_once(')')?;
        let operator =
            !name.is_empty() && name.chars().all(|c| "!#$%&*+./<=>?@\\^|-~:".contains(c));
        return (operator && signature(after)).then_some((name, true));
    }
    let end = pattern::name_end(spec, source, line.body, line.end)?;
    let name = source.slice(line.body, end);
    let after = source.slice(end, line.end);
    let lower = name.starts_with(|c: char| c.is_lowercase() || c == '_');
    if !lower || super::listed(LEADERS, name) || flow::is_reserved(spec, name) {
        return None;
    }
    if signature(after) {
        return Some((name, true));
    }
    let guarded = after.contains(" | ")
        || source
            .next_line(index)
            .map(|next| source.lines[next])
            .is_some_and(|next| next.indent > line.indent && source.byte(next.body) == b'|');
    let next_defines = source
        .next_line(index)
        .map(|next| source.lines[next])
        .is_some_and(|next| next.indent > line.indent && source.byte(next.body) == b'=');
    let bare = after
        .trim_start()
        .starts_with(|c: char| "$.<>+*&".contains(c));
    ((defines(after) || guarded || next_defines) && !bare).then_some((name, false))
}

fn signature(after: &str) -> bool {
    let after = after.trim_start();
    after.starts_with("::") || after.starts_with(": ") || after == ":"
}

/// Whether an `=` that is not part of an operator stands outside brackets.
fn defines(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    for (at, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' if depth == 0 => {
                let sign = |b: Option<&u8>| b.is_some_and(|b| b"=<>/!:+-*|&.".contains(b));
                let before = at.checked_sub(1).and_then(|p| bytes.get(p));
                if !sign(before) && !sign(bytes.get(at + 1)) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Functions written as clauses, `name(args) -> body.` or `head :- body.`;
/// every clause of a name in a row is one declaration.
fn clauses(spec: &Spec, source: &Source<'_>, found: &mut Vec<Found>) {
    let mut last: Option<usize> = None;
    let mut past = 0;
    for line in &source.lines {
        if line.is_blank() || line.indent > 0 || line.inside != 0 || line.body < past {
            continue;
        }
        let head = pattern::name_end(spec, source, line.body, line.end)
            .filter(|_| source.byte(line.body).is_ascii_lowercase());
        let Some(mut end) = head else {
            last = None;
            continue;
        };
        let mut from = line.body;
        // `lists:first(X) :- ..` adds a clause to another module.
        while spec.scopes.contains(&":") && source.byte(end) == b':' {
            let Some(next) = pattern::name_end(spec, source, end + 1, line.end) else {
                break;
            };
            (from, end) = (end + 1, next);
        }
        let name = source.slice(from, end);
        let open = source.skip_blank(end);
        let after = match source.byte(open) {
            b'(' => source.close_of(open).map_or(line.end, |close| close + 1),
            _ => open,
        };
        let stop = full_stop(source, after);
        let body = spec.tag == "prolog" || arrow(source, after) < stop;
        if !body || super::listed("if case receive begin fun try", name) {
            last = None;
            continue;
        }
        past = stop;
        if let Some(one) = last.and_then(|open| found.get_mut(open))
            && one.name == name
        {
            one.end = stop.max(one.end);
            continue;
        }
        last = Some(found.len());
        let header = source.slice(line.body, line.end);
        let header = header.find("->").or_else(|| header.find(":-"));
        let header = header.map_or(line.end, |at| line.body + at).min(stop);
        found.push(Found::new(
            name,
            SymbolKind::Function,
            line.body,
            header,
            stop,
        ));
        if found.len() >= MAX_SYMBOLS {
            break;
        }
    }
}

/// Where the next `->` or `:-` stands.
fn arrow(source: &Source<'_>, from: usize) -> usize {
    let whole = source.masked.len();
    let next = |(nth, mark): (usize, &str)| {
        source.end_at((body::ARROW, nth), from, || {
            let text = source.slice(from, whole);
            from + text.find(mark).unwrap_or(text.len())
        })
    };
    next((0, "->")).min(next((1, ":-")))
}

fn full_stop(source: &Source<'_>, from: usize) -> usize {
    let bytes = source.masked.as_bytes();
    let ends =
        |at: &usize| bytes[*at] == b'.' && bytes.get(at + 1).is_none_or(u8::is_ascii_whitespace);
    let stop = source.end_at((body::CLAUSE_STOP, 0), from, || {
        (from..bytes.len()).find(ends).unwrap_or(bytes.len())
    });
    (stop + 1).min(bytes.len())
}

/// `.card`, `#main` and `%placeholder` rules. A name is declared by the first
/// rule for it alone, or failing that the first that ends in it; the other
/// rules refine it.
fn selectors(source: &Source<'_>, found: &mut Vec<Found>) {
    let bytes = source.masked.as_bytes();
    let mut rules: Vec<Found> = Vec::new();
    // `--edge: 2px` sets a property others read with `var(--edge)`.
    for (at, _) in source.masked.match_indices("--") {
        if at > 0 && bytes[at - 1] == b'-' {
            continue;
        }
        let before = source.slice(0, at).trim_end();
        if !(before.is_empty() || before.ends_with(['{', ';', '}'])) {
            continue;
        }
        let name = source.slice(at, source.masked.len());
        let len = name
            .find(|c: char| !(c.is_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(name.len());
        if source.byte(source.skip_blank(at + len)) == b':' && rules.len() < MAX_SYMBOLS {
            let end = statement_end(source, at + len);
            rules.push(Found::new(&name[..len], SymbolKind::Variable, at, end, end));
        }
    }
    // Each name's place in `rules`, and whether that rule is its own.
    let mut seen: HashMap<String, (usize, bool)> = HashMap::new();
    // The open rules and the class each one is for: `&__title` extends it.
    let mut open_rules: Vec<(usize, String)> = Vec::new();
    for (open, close) in source.braces() {
        // `#{...}` and `@{...}` splice a value into a name.
        if open > 0 && b"#@$".contains(&bytes[open - 1]) {
            continue;
        }
        while open_rules.last().is_some_and(|(end, _)| *end <= open) {
            open_rules.pop();
        }
        let outer = open_rules
            .last()
            .map_or("", |(_, name)| name.as_str())
            .to_owned();
        let from = bytes[..open]
            .iter()
            .rposition(|b| b"{};".contains(b))
            .map_or(0, |at| at + 1);
        let header = source.slice(from, open);
        if header.trim_start().starts_with('@') || header.len() > 2048 {
            continue;
        }
        let mut at = from;
        let mut own = None;
        for selector in header.split(',') {
            let start = at + (selector.len() - selector.trim_start().len());
            at += selector.len() + 1;
            let Some((name, kind, alone)) = selector_name(selector.trim(), &outer) else {
                continue;
            };
            own.get_or_insert_with(|| name.clone());
            let known = seen.get(&name).copied();
            if known.is_some_and(|(_, own)| own || !alone) || rules.len() >= MAX_SYMBOLS {
                continue;
            }
            let end = (close + 1).min(source.masked.len());
            let line = source.lines[source.line_at(start)];
            let rule = Found::new(
                &name,
                kind,
                line.body.max(from),
                line.end.min(open).max(start),
                end,
            );
            let place = known.map_or(rules.len(), |(place, _)| place);
            match rules.get_mut(place) {
                Some(slot) => *slot = rule,
                None => rules.push(rule),
            }
            seen.insert(name, (place, alone));
        }
        open_rules.push((close, own.unwrap_or(outer)));
    }
    found.append(&mut rules);
}

fn statement_end(source: &Source<'_>, from: usize) -> usize {
    let rest = source.slice(from, source.masked.len());
    from + rest.find([';', '}', '\n']).unwrap_or(rest.len())
}

/// The class or id a selector ends in, states and attributes aside, and
/// whether it selects nothing else. `outer` is the class of the rule around
/// it, which `&-active` continues.
fn selector_name(selector: &str, outer: &str) -> Option<(String, SymbolKind, bool)> {
    let last = selector
        .split([' ', '>', '+', '~', '\n', '\t'])
        .rfind(|part| !part.is_empty())?;
    let plain = &last[..last.find([':', '[', '(']).unwrap_or(last.len())];
    let named = |name: &str| {
        name.starts_with(|c: char| c.is_alphabetic() || c == '_' || c == '-')
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    };
    if let Some(rest) = plain.strip_prefix('&')
        && !outer.is_empty()
        && outer.len() + rest.len() <= MAX_SELECTOR
        && named(rest)
    {
        return Some((
            format!("{outer}{rest}"),
            SymbolKind::Class,
            selector == last,
        ));
    }
    let mark = plain.rfind(['.', '#', '%'])?;
    let kind = if plain[mark..].starts_with('#') {
        SymbolKind::Key
    } else {
        SymbolKind::Class
    };
    let name = &plain[mark + 1..];
    let alone = mark == 0 && selector == plain;
    named(name).then(|| (name.to_owned(), kind, alone))
}

const MAX_TAG: usize = 2048;
/// Longest name put together from the rules around it.
const MAX_SELECTOR: usize = 256;

/// Headings and named elements of a markup file.
fn elements(source: &Source<'_>, found: &mut Vec<Found>) {
    for (at, _) in source.masked.match_indices('<') {
        if found.len() >= MAX_SYMBOLS {
            break;
        }
        let stop = crate::index::extract::char_prefix(&source.masked[at..], MAX_TAG).len() + at;
        let raw = source.raw_slice(at, stop);
        let name_len = raw[1..]
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | ':' | '_' | '.')))
            .unwrap_or(raw.len() - 1);
        let tag = &raw[1..=name_len];
        let Some(close) = raw.find('>').filter(|_| !tag.is_empty()) else {
            continue;
        };
        let level = tag
            .strip_prefix(['h', 'H'])
            .and_then(|digit| digit.parse::<u8>().ok())
            .filter(|level| (1..=6).contains(level));
        if let Some(level) = level {
            let text = raw[close + 1..].split("</").next().unwrap_or("");
            let title = strip_tags(text);
            if !title.is_empty() {
                let mut one = Found::new(
                    &title,
                    SymbolKind::Section,
                    at,
                    at + close + 1 + text.len(),
                    at,
                );
                one.rank = Some(level);
                found.push(one);
            }
            continue;
        }
        let attributes = &raw[name_len + 1..close];
        if let Some(name) = [
            "id",
            "name",
            "android:id",
            "android:name",
            "x:Name",
            "x:Key",
            "key",
        ]
        .iter()
        .find_map(|key| attribute(attributes, key))
        {
            let name = name.trim_start_matches("@+id/");
            let end = at + close + 1;
            if !name.is_empty() && name.len() <= 128 && !name.contains(['{', '<', '$']) {
                found.push(Found::new(name, SymbolKind::Key, at, end, end));
            }
        }
    }
}

fn attribute<'x>(attributes: &'x str, key: &str) -> Option<&'x str> {
    attributes.match_indices(key).find_map(|(at, _)| {
        let bounded = attributes[..at].ends_with(|c: char| c.is_whitespace());
        let rest = attributes[at + key.len()..]
            .trim_start()
            .strip_prefix('=')?;
        let rest = rest.trim_start();
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let value = rest[1..].split(quote).next()?;
        bounded.then_some(value.trim())
    })
}

fn strip_tags(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in text.chars().take(200) {
        match c {
            '<' => inside = true,
            '>' => inside = false,
            _ if inside => {}
            c if c.is_whitespace() => {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            c => out.push(c),
        }
    }
    out.trim_end().to_owned()
}

/// `[section]` headers and the keys under them.
fn settings(source: &Source<'_>, found: &mut Vec<Found>) {
    for line in &source.lines {
        if line.is_blank() || found.len() >= MAX_SYMBOLS {
            continue;
        }
        let text = source.raw_slice(line.body, line.end);
        if let Some(inner) = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            let name = inner.trim_matches(['[', ']', ' ']);
            if !name.is_empty() {
                let mut one = Found::new(name, SymbolKind::Table, line.body, line.end, line.end);
                one.rank = Some(1);
                found.push(one);
            }
            continue;
        }
        let text = text.strip_prefix("export ").unwrap_or(text);
        let Some(cut) = text.find(['=', ':']) else {
            continue;
        };
        let key = text[..cut].trim_end();
        let plain = !key.is_empty()
            && key.len() <= 128
            && !key
                .contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '{' | '<'));
        if plain {
            let start = line.end - source.raw_slice(line.body, line.end).len();
            found.push(Found::new(key, SymbolKind::Key, start, line.end, line.end));
        }
    }
}

const TEX_LEVELS: &[&str] = &[
    "part",
    "chapter",
    "section",
    "subsection",
    "subsubsection",
    "paragraph",
];

/// Sectioning, labels and defined commands of a TeX file.
fn tex(source: &Source<'_>, found: &mut Vec<Found>) {
    for (at, _) in source.masked.match_indices('\\') {
        if found.len() >= MAX_SYMBOLS {
            break;
        }
        let word = source.masked[at + 1..]
            .split(|c: char| !(c.is_ascii_alphabetic() || c == '@'))
            .next()
            .unwrap_or("");
        let mut open = at + 1 + word.len();
        open += usize::from(source.byte(open) == b'*');
        if source.byte(open) == b'[' {
            open = source.close_of(open).map_or(open, |close| close + 1);
        }
        let group = || {
            let close = source
                .close_of(open)
                .filter(|_| source.byte(open) == b'{')?;
            Some((source.raw_slice(open + 1, close).trim(), close + 1))
        };
        if let Some(level) = TEX_LEVELS.iter().position(|name| *name == word) {
            if let Some((title, end)) = group().filter(|(title, _)| !title.is_empty()) {
                let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
                let mut one = Found::new(&title, SymbolKind::Section, at, end, end);
                one.rank = u8::try_from(level).ok();
                found.push(one);
            }
            continue;
        }
        let kind = match word {
            "newcommand"
            | "renewcommand"
            | "providecommand"
            | "DeclareMathOperator"
            | "def"
            | "newenvironment"
            | "newtheorem"
            | "NewDocumentCommand" => SymbolKind::Macro,
            "label" => SymbolKind::Key,
            _ => continue,
        };
        let named = group().or_else(|| {
            // `\def\name` and `\newcommand\name`.
            let rest = source.slice(open, source.masked.len()).strip_prefix('\\')?;
            let len = rest.find(|c: char| !c.is_ascii_alphabetic())?;
            Some((&rest[..len], open + 1 + len))
        });
        if let Some((name, end)) = named {
            let name = name.trim_start_matches('\\');
            if !name.is_empty() && name.len() <= 128 && !name.contains(['\\', '{', '#']) {
                found.push(Found::new(name, kind, at, end, end));
            }
        }
    }
}

/// `- (void)send:(id)message to:(id)target {`, named by its first part.
fn selector_methods(source: &Source<'_>, found: &mut Vec<Found>) {
    for line in &source.lines {
        let sign = source.byte(line.body);
        if line.is_blank() || !matches!(sign, b'-' | b'+') || line.inside == b'(' || line.indent > 4
        {
            continue;
        }
        let mut at = source.skip_blank(line.body + 1);
        if source.byte(at) != b'(' {
            continue;
        }
        let Some(close) = source.close_of(at) else {
            continue;
        };
        at = source.skip_blank(close + 1);
        let name = source.word(at);
        if name.is_empty() || found.len() >= MAX_SYMBOLS {
            continue;
        }
        let rest = source.slice(at, source.masked.len());
        let Some(stop) = rest.find(['{', ';']).map(|len| at + len) else {
            continue;
        };
        let end = match source.byte(stop) {
            b'{' => source.close_of(stop).map_or(stop, |close| close + 1),
            _ => stop + 1,
        };
        let end = end.min(source.masked.len());
        found.push(Found::new(name, SymbolKind::Method, line.body, stop, end));
    }
}

/// Directives that name a function: `.globl f`, `global f`, `.type f, ..`.
const GLOBAL: &str = ".globl .global global public .func .type";
/// Macros the kernel and others open a function with: `ENTRY(f)`.
const ENTRIES: &str = "entry func function proc sym_func_start sym_code_start sym_inner_label global_entry \
    entry_cfi endbr_entry begin_function";
/// Instructions that call a label rather than jump to it.
const CALLS: &str = "call callq bl blx jal jsr rcall lcall acall bsr brasl";
const CONSTANTS: &str = ".equ .set .equiv equ %define %assign";

/// Labels, macros and constants of an assembler file. A label a directive
/// makes public is a function up to the next one; the rest are places in it.
fn labels(spec: &Spec, source: &Source<'_>, found: &mut Vec<Found>) {
    let words = |line: usize| {
        let line = source.lines[line];
        let text = source.slice(line.body, line.end);
        let mut words = text.split_whitespace();
        let first = words.next().unwrap_or("");
        let second = words.next().unwrap_or("").trim_matches(',');
        (text, first, second)
    };
    let mut public: HashSet<&str> = HashSet::new();
    let mut called: HashSet<&str> = HashSet::new();
    for index in 0..source.lines.len() {
        let (_, first, second) = words(index);
        if super::listed(CALLS, &first.to_ascii_lowercase()) {
            called.insert(second);
        }
        if super::listed(GLOBAL, &first.to_ascii_lowercase()) {
            public.insert(second.split(',').next().unwrap_or(second));
        }
    }
    for (index, line) in source.lines.iter().enumerate() {
        if line.is_blank() || found.len() >= MAX_SYMBOLS {
            continue;
        }
        let (text, first, second) = words(index);
        let lower = first.to_ascii_lowercase();
        let mut declare = |name: &str, kind: SymbolKind, rank: Option<u8>| {
            let name = name.trim_matches([',', '(', ')', ':']);
            if name.chars().all(|c| spec.name_char(c)) && !name.is_empty() {
                let mut one = Found::new(name, kind, line.body, line.end, line.end);
                one.rank = rank;
                one.exported = public.is_empty() || public.contains(name);
                found.push(one);
            }
        };
        if matches!(lower.as_str(), ".macro" | "%macro" | "%imacro" | "macro") {
            declare(second, SymbolKind::Macro, None);
        } else if super::listed(CONSTANTS, &lower) {
            declare(
                second.split(',').next().unwrap_or(second),
                SymbolKind::Const,
                None,
            );
        } else if matches!(
            second.to_ascii_lowercase().as_str(),
            "equ" | "macro" | "proc"
        ) {
            let kind = match second.to_ascii_lowercase().as_str() {
                "equ" => SymbolKind::Const,
                "macro" => SymbolKind::Macro,
                _ => SymbolKind::Function,
            };
            declare(first, kind, (kind == SymbolKind::Function).then_some(1));
        } else if let Some((opener, rest)) = text.split_once('(')
            && super::listed(ENTRIES, &opener.trim().to_ascii_lowercase())
        {
            declare(
                rest.split([')', ',']).next().unwrap_or(rest),
                SymbolKind::Function,
                Some(1),
            );
        } else if let Some((name, _)) = text.split_once(':') {
            // `.L1:`, `1:` and `L42:` are targets of the jumps around them.
            let local = name.starts_with(['.', '$', '@', '%'])
                || name
                    .trim_start_matches('L')
                    .starts_with(|c: char| c.is_ascii_digit());
            if local || name.contains(char::is_whitespace) {
                continue;
            }
            if public.is_empty() || public.contains(name) || called.contains(name) {
                declare(name, SymbolKind::Function, Some(1));
            } else {
                declare(name, SymbolKind::Key, Some(2));
            }
        }
    }
}

/// Build targets: a call at the margin that is given `name = "..."`.
fn named_calls(source: &Source<'_>, found: &mut Vec<Found>) {
    for line in &source.lines {
        if line.is_blank() || line.indent > 0 || line.inside != 0 || found.len() >= MAX_SYMBOLS {
            continue;
        }
        let rule = source.slice(line.body, line.end);
        let len = rule
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
            .unwrap_or(0);
        let open = source.skip_blank(line.body + len);
        if len == 0 || source.byte(open) != b'(' {
            continue;
        }
        let Some(close) = source.close_of(open) else {
            continue;
        };
        let named = source
            .slice(open, close)
            .match_indices("name")
            .find_map(|(at, _)| {
                let at = open + at;
                let after = source.skip_blank(at + 4);
                let quote = source.skip_blank(after + 1);
                let bounded =
                    !source.masked[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
                let given = source.byte(after) == b'=' && source.byte(quote) == b'"' && bounded;
                let len = source
                    .raw
                    .get(quote + 1..close)?
                    .find('"')
                    .filter(|_| given)?;
                Some((quote + 1, quote + 1 + len))
            });
        if let Some((from, to)) = named {
            let name = source.raw_slice(from, to);
            if !name.is_empty() && !name.contains(['{', '%']) {
                let end = (close + 1).min(source.masked.len());
                found.push(Found::new(name, SymbolKind::Target, line.body, to, end));
            }
        }
    }
}
