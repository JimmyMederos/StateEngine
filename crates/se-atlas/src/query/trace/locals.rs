//! What a function's own variables, parameters and patterns make a name mean,
//! and how far each reaches. A name means the nearest of them that is still
//! in effect, whatever the file declares or imports under it. Worked out once
//! for a function and a name: a long function asks for the same few names at
//! every line.
use super::{
    bindings::{Binding, binds, expression_end},
    defs::script,
    resolve::Code,
    source::{Source, runs},
    text::{
        byte_at, byte_before, close_of, generic_end, ident_byte, skip_ws, top_level, trim_back,
        word_before, word_end,
    },
};
use crate::{index::extract::Grammar, search::Budget};
use std::rc::Rc;

/// Functions around one another that a name is looked for in.
const MAX_AROUND: usize = 16;
/// Farthest an open bracket is looked for before a name, and the type,
/// guard or bounds between a parameter list and its body.
const MAX_BACK: usize = 2_000;
const MAX_HEADER: usize = 600;
/// Brackets a pattern nests in at most.
const MAX_NESTED: usize = 8;

/// One place that gives a name a meaning.
#[derive(Clone, Copy, Debug)]
pub(super) struct Local {
    pub at: usize,
    /// Where it stops meaning that.
    pub until: usize,
    pub binding: Binding,
}

impl Code<'_> {
    /// Every place that binds `name` in the outermost function around `at`,
    /// in order. A script's callbacks can stand outside any function.
    fn locals(&mut self, source: &Rc<Source>, at: usize, name: &str) -> Rc<[Local]> {
        let outer = outermost(source, at);
        if outer.is_none() && !script(source.grammar) {
            return Rc::from([]);
        }
        let key = (source.id, outer, name.to_owned());
        if let Some(known) = self.locals.get(&key) {
            return Rc::clone(known);
        }
        let whole = match outer.and_then(|id| source.symbol(id)) {
            Some(symbol) => (source.start_of(symbol.line), source.end_of(symbol.id)),
            None => (0, source.masked().len()),
        };
        let found: Rc<[Local]> = find(source, whole, name, self.sources.budget()).into();
        if !self.sources.expired() {
            self.locals.insert(key, Rc::clone(&found));
        }
        found
    }

    /// What the enclosing functions make `name` mean at `at`: the nearest
    /// binding in effect there.
    pub(super) fn local(&mut self, source: &Rc<Source>, at: usize, name: &str) -> Option<Local> {
        let found = self.locals(source, at, name);
        let before = found.partition_point(|local| local.at < at);
        let mut before = found.get(..before)?.iter().rev();
        before
            .find(|local| {
                // `let name = name(..)`: the name is not bound yet there.
                let own = match local.binding {
                    Binding::Assigned(end) | Binding::Part(_, end) | Binding::Held(end) => {
                        matches!(source.grammar, Grammar::Rust | Grammar::Go) && at < end
                    }
                    Binding::Typed(..) | Binding::Taken(..) | Binding::Opaque => false,
                };
                at < local.until && !own
            })
            .copied()
    }

    /// Whether the name standing at `at` is being bound there, not used.
    pub(super) fn is_bound_at(&mut self, source: &Rc<Source>, at: usize, name: &str) -> bool {
        let found = self.locals(source, at, name);
        found.binary_search_by_key(&at, |local| local.at).is_ok()
    }
}

/// The outermost of the functions around `at`.
fn outermost(source: &Source, at: usize) -> Option<i64> {
    let mut outer = source.enclosing(at).filter(|symbol| runs(symbol.kind))?;
    for _ in 0..MAX_AROUND {
        let parent = outer.parent.and_then(|id| source.symbol(id));
        let Some(parent) = parent.filter(|parent| runs(parent.kind)) else {
            break;
        };
        outer = parent;
    }
    Some(outer.id)
}

fn find(source: &Source, (from, to): (usize, usize), name: &str, budget: &Budget) -> Vec<Local> {
    let text = source.masked();
    let body = text.get(from..to).unwrap_or("");
    let places = body.match_indices(name).take_while(|_| !budget.expired());
    let whole = places.filter_map(|(found, _)| {
        let at = from + found;
        let end = at + name.len();
        let whole = !ident_byte(byte_before(text, at)) && !ident_byte(byte_at(text, end));
        (whole && !source.in_import(at)).then_some((at, end))
    });
    whole
        .filter_map(|(at, end)| {
            let binding = binds(source.grammar, text, at, end)?;
            let until = until(source, at, end).min(to);
            Some(Local { at, until, binding })
        })
        .collect()
}

/// What an unclosed bracket before a name is.
enum Around {
    /// `(`, `[` or `{`.
    Bracket(usize),
    /// The `|` before a closure's parameters.
    Pipe,
}

fn around(grammar: Grammar, text: &str, at: usize) -> Option<Around> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for place in (at.saturating_sub(MAX_BACK)..at).rev() {
        match bytes.get(place)? {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' | b'[' | b'{' => return Some(Around::Bracket(place)),
            b'|' if depth == 0 && grammar == Grammar::Rust => {
                let alone = byte_before(text, place) != b'|' && byte_at(text, place + 1) != b'|';
                let (word, _) = word_before(text, place);
                let opens = word == "move"
                    || matches!(
                        byte_before(text, trim_back(text, place)),
                        b'(' | b',' | b'=' | b'{' | b';' | b'>' | 0
                    );
                return (alone && opens).then_some(Around::Pipe);
            }
            b';' if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

/// Where the name bound at `at..end` stops meaning what it is given there.
fn until(source: &Source, at: usize, end: usize) -> usize {
    let (grammar, text) = (source.grammar, source.masked());
    if grammar == Grammar::Python {
        return lambda_end(text, at).unwrap_or_else(|| {
            let function = source.enclosing(at).filter(|symbol| runs(symbol.kind));
            function.map_or(text.len(), |symbol| source.end_of(symbol.id))
        });
    }
    if script(grammar)
        && let Some(end) = arrow_body(grammar, text, end)
    {
        return end;
    }
    let block = source.block(at).1;
    let (mut place, mut after) = (at, end);
    for _ in 0..MAX_NESTED {
        let led = led(text, place);
        match around(grammar, text, place) {
            Some(Around::Pipe) => return closure_end(grammar, text, after).unwrap_or(block),
            Some(Around::Bracket(open)) => {
                let kind = byte_at(text, open);
                let Some(close) = close_of(text, open) else {
                    return block;
                };
                if kind == b'{' && (led || is_block(grammar, text, open, close)) {
                    break;
                }
                if kind != b'['
                    && let Some(end) = body_end(grammar, text, close + 1)
                {
                    return end;
                }
                (place, after) = (open, close + 1);
            }
            None => break,
        }
    }
    match grammar {
        Grammar::Rust => condition_end(text, place, after).unwrap_or(source.block(place).1),
        _ => source.block(place).1,
    }
}

/// Whether a word that starts a statement stands before `at`.
fn led(text: &str, at: usize) -> bool {
    let mut word = word_before(text, at);
    if matches!(word.0, "mut" | "ref") {
        word = word_before(text, word.1);
    }
    matches!(word.0, "let" | "const" | "var" | "val" | "static")
}

/// Whether `{ .. }` holds statements rather than a pattern's names.
fn is_block(grammar: Grammar, text: &str, open: usize, close: usize) -> bool {
    match grammar {
        Grammar::Rust => {
            let path = word_before(text, open).0;
            let next = skip_ws(text, close + 1);
            let made = path.starts_with(|c: char| c.is_uppercase())
                && matches!(byte_at(text, next), b'=' | b'|' | b')' | b',' | b'}' | b'i');
            !made
        }
        Grammar::TypeScript | Grammar::JavaScript => {
            let before = byte_before(text, trim_back(text, open));
            let next = skip_ws(text, close + 1);
            let destructured = led(text, open)
                || matches!(before, b'(' | b',' | b'[' | b'{' | b':')
                    && matches!(byte_at(text, next), b'=' | b')' | b',' | b']' | b'}' | b':');
            !destructured
        }
        _ => true,
    }
}

/// Where the body ends that follows a parameter list, a loop's head or a
/// pattern closing right before `from`; `None` when none follows.
fn body_end(grammar: Grammar, text: &str, from: usize) -> Option<usize> {
    let most = text.len().min(from.saturating_add(MAX_HEADER));
    let mut at = skip_ws(text, from);
    let guard = grammar == Grammar::Rust && text.get(at..word_end(text, at)) == Some("if");
    let mut before = byte_before(text, from);
    if script(grammar) && !matches!(byte_at(text, at), b':' | b'{' | b'=') {
        return None;
    }
    while at < most {
        let byte = byte_at(text, at);
        match byte {
            // `(): { a: string } {`: the first is a type.
            b'{' if script(grammar) && matches!(before, b':' | b'|' | b'&' | b'<') => {
                at = close_of(text, at)?;
            }
            b'<' => at = generic_end(text, at)? - 1,
            b'{' if !guard => return close_of(text, at),
            b'=' if byte_at(text, at + 1) == b'>' => return arrow_body(grammar, text, at),
            b'(' | b'[' | b'{' => at = close_of(text, at)?,
            b';' | b')' | b']' | b'}' | b',' => return None,
            b'=' if !guard => return None,
            _ => {}
        }
        if !byte.is_ascii_whitespace() {
            before = byte;
        }
        at += 1;
    }
    None
}

/// Where the body of `=> body` ends, the arrow coming next after `from`.
fn arrow_body(grammar: Grammar, text: &str, from: usize) -> Option<usize> {
    let arrow = skip_ws(text, from);
    if !text.get(arrow..)?.starts_with("=>") {
        return None;
    }
    let body = skip_ws(text, arrow + 2);
    match byte_at(text, body) {
        b'{' => close_of(text, body),
        _ => Some(expression_end(grammar, text, body)),
    }
}

/// Where a Rust closure ends, one of whose parameters ends at `from`.
fn closure_end(grammar: Grammar, text: &str, from: usize) -> Option<usize> {
    let rest = text.get(from..)?;
    let rest = rest
        .get(..rest.floor_char_boundary(MAX_HEADER))
        .unwrap_or(rest);
    let mut body = skip_ws(text, from + top_level(rest, "|")? + 1);
    if text.get(body..)?.starts_with("->") {
        body += text.get(body..)?.find('{')?;
    }
    match byte_at(text, body) {
        b'{' => close_of(text, body),
        _ => Some(expression_end(grammar, text, body)),
    }
}

/// Where the block ends that `if let`, `while let` or `for` runs with what
/// its pattern binds; `None` for a plain `let`.
fn condition_end(text: &str, place: usize, after: usize) -> Option<usize> {
    let from = text.floor_char_boundary(place.saturating_sub(MAX_HEADER));
    let head = text.get(from..place)?;
    let head = head.get(head.rfind([';', '{', '}']).map_or(0, |cut| cut + 1)..)?;
    let first = head.split_whitespace().next()?;
    if !matches!(first, "if" | "while" | "for" | "else") && !first.starts_with('\'') {
        return None;
    }
    let rest = text.get(after..)?;
    let rest = rest
        .get(..rest.floor_char_boundary(MAX_BACK))
        .unwrap_or(rest);
    close_of(text, after + top_level(rest, "{")?)
}

/// Where the `lambda` ends whose parameter stands at `at`.
fn lambda_end(text: &str, at: usize) -> Option<usize> {
    let from = text.floor_char_boundary(at.saturating_sub(MAX_HEADER));
    let head = text.get(from..at)?;
    let keyword = head.rfind("lambda")?;
    let between = head.get(keyword + "lambda".len()..)?;
    if between.contains([':', '\n', ')']) || ident_byte(byte_before(head, keyword)) {
        return None;
    }
    let rest = text.get(at..)?;
    let rest = rest
        .get(..rest.floor_char_boundary(MAX_HEADER))
        .unwrap_or(rest);
    let body = at + top_level(rest, ":")? + 1;
    Some(expression_end(Grammar::Python, text, body))
}
