//! Where a TypeScript `<...>` list ends, so a `{ ... }` or a line break inside
//! one (`S extends Schema = {}`) is read as part of the declaration's header
//! and never as its body.
use super::super::outline::skip_group;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
};

/// Longest list followed, the header's own cap.
const MAX_LIST_BYTES: usize = 4096;

/// Words that never stand in a type list outside brackets: a `<` followed by
/// one was a comparison.
const STATEMENT_WORDS: &[&str] = &[
    "function", "let", "var", "return", "class", "if", "else", "for", "while", "export",
];

/// Where `at` stands to the type lists opened in `masked[start..at]`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
    Outside,
    Inside,
    /// `at` is the `>` that closes one.
    Closes,
}

/// The type lists of one file. A header is asked about line by line, so what
/// each `<` was found to be is kept.
pub(crate) struct Lists<'t> {
    masked: &'t str,
    ends: RefCell<HashMap<usize, Option<usize>>>,
    /// Where the last search for a `>` began and what it found.
    closer: Cell<(usize, usize)>,
}

impl<'t> Lists<'t> {
    pub(crate) fn new(masked: &'t str) -> Self {
        Self {
            masked,
            ends: RefCell::default(),
            closer: Cell::new((0, 0)),
        }
    }

    fn end(&self, open: usize) -> Option<usize> {
        // Most comparisons have no `>` anywhere near.
        let (from, mut closer) = self.closer.get();
        if !(from..closer).contains(&open) {
            let rest = self.masked.as_bytes().get(open..).unwrap_or_default();
            let next = rest.iter().position(|byte| *byte == b'>');
            closer = next.map_or(self.masked.len(), |at| open + at);
            self.closer.set((open, closer));
        }
        if closer >= open + MAX_LIST_BYTES || closer >= self.masked.len() {
            return None;
        }
        let mut ends = self.ends.borrow_mut();
        *ends
            .entry(open)
            .or_insert_with(|| list_end(self.masked, open))
    }

    pub(crate) fn position(&self, start: usize, at: usize) -> Position {
        let bytes = self.masked.as_bytes();
        let (mut i, mut nested) = (start, 0usize);
        while i < at {
            match bytes.get(i) {
                Some(b'(' | b'[' | b'{') => nested += 1,
                Some(b')' | b']' | b'}') => nested = nested.saturating_sub(1),
                Some(b'<') if nested == 0 => {
                    if let Some(end) = self.end(i) {
                        if end > at {
                            return Position::Inside;
                        }
                        if end == at {
                            return Position::Closes;
                        }
                        i = end;
                    }
                }
                Some(_) => {}
                None => break,
            }
            i += 1;
        }
        Position::Outside
    }

    /// Whether the text from `start` to `at` opens a type list, closed there
    /// or not.
    pub(crate) fn any(&self, start: usize, at: usize) -> bool {
        let header = self.masked.get(start..at).unwrap_or("");
        header
            .match_indices('<')
            .any(|(open, _)| self.end(start + open).is_some())
    }
}

/// `text` after a leading `<...>` list; all of it when it opens with none.
pub(super) fn skip(text: &str) -> &str {
    match text.starts_with('<').then(|| list_end(text, 0)).flatten() {
        Some(end) => text.get(end + 1..).unwrap_or(""),
        None => skip_group(text, b'<', b'>'),
    }
}

/// The offset of the `>` closing the type list opened by the `<` at `open`, or
/// `None` when that `<` is a comparison or markup. A list follows its name
/// directly (`Map<`); one that follows nothing is a generic function's own, so
/// its parameters must come next.
fn list_end(masked: &str, open: usize) -> Option<usize> {
    let bytes = masked.as_bytes();
    let named = open
        .checked_sub(1)
        .and_then(|before| bytes.get(before))
        .is_some_and(|b| in_name(*b));
    let (mut nested, mut lists) = (0usize, 1usize);
    let mut word = open + 1;
    let limit = bytes.len().min(open + MAX_LIST_BYTES);
    for i in open + 1..limit {
        let byte = bytes[i];
        if in_name(byte) {
            continue;
        }
        if nested == 0
            && STATEMENT_WORDS
                .iter()
                .any(|w| w.as_bytes() == &bytes[word..i])
        {
            return None;
        }
        word = i + 1;
        match byte {
            b'(' | b'[' | b'{' => nested += 1,
            b')' | b']' | b'}' => nested = nested.checked_sub(1)?,
            _ if nested > 0 => {}
            b'<' => lists += 1,
            b'>' if bytes[i - 1] == b'=' => {}
            b'>' => {
                lists -= 1;
                if lists == 0 {
                    let called = || masked.get(i + 1..)?.trim_start().bytes().next();
                    return (named || called() == Some(b'(')).then_some(i);
                }
            }
            b';' | b'+' | b'*' | b'/' | b'%' | b'!' | b'^' | b'~' => return None,
            b'&' | b'|' | b'=' if bytes[i - 1] == byte => return None,
            _ => {}
        }
    }
    None
}

fn in_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}

#[cfg(test)]
mod tests {
    use crate::index::extract::{Grammar, lex, outline};

    /// `(name, first line, last line)` of every declaration.
    fn spans(text: &str) -> Vec<(String, u32, u32)> {
        let masked = lex::mask_for(Grammar::TypeScript, text);
        let (symbols, truncated) = outline::outline(Grammar::TypeScript, text, &masked);
        assert!(!truncated);
        symbols
            .into_iter()
            .map(|s| (s.name, s.line, s.end_line))
            .collect()
    }

    fn expect(text: &str, wanted: &[(&str, u32, u32)]) {
        let found = spans(text);
        let found: Vec<(&str, u32, u32)> =
            found.iter().map(|(n, a, b)| (n.as_str(), *a, *b)).collect();
        assert_eq!(found, wanted, "{text}");
    }

    #[test]
    fn braces_in_a_class_type_list_never_open_its_body() {
        expect(
            "export class Hono<\n  E extends Env = {},\n  S extends Schema = {},\n  BasePath extends string = '/'\n> {\n  routes: RouterRoute[] = []\n  get(path: string) {\n    return path\n  }\n  route<P extends string, O extends { a: string } = {}>(path: P) {\n    return path\n  }\n}\nexport function next() {}\n",
            &[
                ("Hono", 1, 13),
                ("routes", 6, 6),
                ("get", 7, 9),
                ("route", 10, 12),
                ("next", 14, 14),
            ],
        );
        expect(
            "export class Context<\n  // oxlint-disable-next-line\n  E extends Env = any,\n  P extends string = any,\n  I extends Input = {},\n> {\n  #raw: HonoRequest<P, I['out']> | undefined\n  json() {\n    return 1\n  }\n}\n",
            &[("Context", 1, 11), ("raw", 7, 7), ("json", 8, 10)],
        );
        expect(
            "export class HonoRequest<P extends string = '/', I extends Input['out'] = {}> {\n  param(key: string) {\n    return key\n  }\n}\n",
            &[("HonoRequest", 1, 5), ("param", 2, 4)],
        );
    }

    #[test]
    fn nested_objects_arrows_and_base_types_stay_in_the_header() {
        expect(
            "class Box<\n  T extends { a: { b: number }; c(): void } = { a: { b: 1 }; c(): void },\n  F = (x: T) => { y: T }\n> extends Base<{ inner: T }, {}> implements Holds<{ t: T }> {\n  open<K extends keyof T = () => void>(key: K): Promise<{ k: K }> {\n    return key < 1 ? { k: key } : other\n  }\n}\n",
            &[("Box", 1, 8), ("open", 5, 7)],
        );
        expect(
            "export interface Shape<T extends { x: string } = { x: '' }> {\n  area<U = {}>(u: U): number\n}\n",
            &[("Shape", 1, 3), ("area", 2, 2)],
        );
        expect(
            "export type Pick2<\n  T extends { id: string } = {\n    id: string\n  }\n> = {\n  picked: T\n}\ntype Next = {}\n",
            &[("Pick2", 1, 7), ("picked", 6, 6), ("Next", 8, 8)],
        );
        expect(
            "export async function load<T extends { id: string } = {}>(\n  at: T\n): Promise<{ ok: T }> {\n  return { ok: at }\n}\nexport const pick = <T extends { a: 1 } = {}>(t: T) => {\n  return t\n}\nconst map: Map<string, { n: number }> = new Map()\n",
            &[("load", 1, 5), ("pick", 6, 8), ("map", 9, 9)],
        );
    }

    #[test]
    fn a_long_list_keeps_its_declaration_and_a_closed_one_ends_it() {
        let params: String = (0..40)
            .map(|n| format!("  T{n} extends {{ a: 1 }} = {{ a: 1 }},\n"))
            .collect();
        let text = format!("export const check = <\n{params}>(t: T0) => {{\n  return t\n}}\n");
        expect(&text, &[("check", 1, 44)]);
        expect(
            "type Inner<T> = Deep<{\n  [K in keyof T]: T[K]\n}>\n\nexport type Outer<\n  T = {},\n> = Inner<T>\nconst after = 1\n",
            &[("Inner", 1, 3), ("Outer", 5, 7), ("after", 8, 8)],
        );
    }

    #[test]
    fn a_comparison_or_markup_opens_no_type_list() {
        expect(
            "const small = a<b\nfunction one() {\n  return 1\n}\nconst flag = a < b\nfunction two() {\n  return x > (y)\n}\nexport const App = () => {\n  return <div className={css} id=\"a\">{one}</div>\n}\nfunction three() {}\n",
            &[
                ("small", 1, 1),
                ("one", 2, 4),
                ("flag", 5, 5),
                ("two", 6, 8),
                ("App", 9, 11),
                ("three", 12, 12),
            ],
        );
    }

    #[test]
    fn regex_literals_and_postfix_operators_end_statements_before_classes() {
        expect(
            "const splitPathRe = /\\/(:\\w+(?:{(?:(?:{[\\d,]+})|[^}])+})?)|\\/[^\\/\\?]+|\\/$|(\\?)/g\nconst splitByStarRe = /\\*(?=\\/|$)/\nexport class LinearRouter<T> implements Router<T> {\n  name: string = 'LinearRouter'\n  #routes: [string, string, T][] = []\n  add(method: string, path: string, handler: T) {\n    return handler\n  }\n  match(method: string, path: string): Result<T> {\n    return [[], []]\n  }\n}\n",
            &[
                ("splitPathRe", 1, 1),
                ("splitByStarRe", 2, 2),
                ("LinearRouter", 3, 12),
                ("name", 4, 4),
                ("routes", 5, 5),
                ("add", 6, 8),
                ("match", 9, 11),
            ],
        );
        expect(
            "const re = /^foo$/ // comment after regex\nexport function afterRegex() {\n  return re\n}\nconst chained = /^bar$/\n  .test('bar')\nconst divided = a /\n  b\nconst count = n++\nexport class AfterPostfix {}\nconst required = map.get(k)!\nexport class AfterNonNull {}\n",
            &[
                ("re", 1, 1),
                ("afterRegex", 2, 4),
                ("chained", 5, 6),
                ("divided", 7, 8),
                ("count", 9, 9),
                ("AfterPostfix", 10, 10),
                ("required", 11, 11),
                ("AfterNonNull", 12, 12),
            ],
        );
    }
}
