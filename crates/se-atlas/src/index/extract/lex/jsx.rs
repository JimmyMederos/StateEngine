//! Where a JavaScript or TypeScript file is markup. Between the tags of a JSX
//! element stands prose: an apostrophe, a `//` or a `/` there opens no string,
//! comment or expression, and read as one it hides the braces behind it, so
//! the function around it seems to run to the end of the file.
use super::regex_may_start;
use std::collections::BTreeSet;

enum Level {
    /// Between `<` and `>`, inside so many type lists.
    Tag(u32),
    /// Between an opening tag and the one that closes it.
    Text,
    /// In a `{..}` of code, inside so many further braces.
    Code(u32),
}

/// The markup open at one place of a file.
pub(super) struct Markup<'t> {
    /// Names some tag closes. `<T>(x: T) => x` opens no element, and nothing
    /// closes it.
    closed: BTreeSet<&'t [u8]>,
    levels: Vec<Level>,
}

impl<'t> Markup<'t> {
    /// `None` for a file in which no element is closed.
    pub(super) fn of(bytes: &'t [u8]) -> Option<Self> {
        let closers = bytes.windows(2).enumerate();
        let closed: BTreeSet<&[u8]> = closers
            .filter(|(_, pair)| pair == b"</")
            .filter_map(|(at, _)| tag_name(bytes, at + 2))
            .collect();
        (!closed.is_empty()).then(|| Self {
            closed,
            levels: Vec::new(),
        })
    }

    /// The offset after the markup at `i`, or `None` where code goes on.
    /// `previous` is the last byte of code before it.
    pub(super) fn step(&mut self, bytes: &[u8], i: usize, previous: u8) -> Option<usize> {
        let byte = *bytes.get(i)?;
        match self.levels.last_mut() {
            Some(Level::Tag(lists)) => match byte {
                b'{' => self.levels.push(Level::Code(0)),
                b'<' => *lists += 1,
                b'>' if *lists > 0 => *lists -= 1,
                b'>' => {
                    self.levels.pop();
                    if i.checked_sub(1).and_then(|at| bytes.get(at)) != Some(&b'/') {
                        self.levels.push(Level::Text);
                    }
                }
                b'/' if !matches!(bytes.get(i + 1), Some(b'/' | b'*')) => {}
                _ => return None,
            },
            Some(Level::Text) => match byte {
                b'{' => self.levels.push(Level::Code(0)),
                b'<' if bytes.get(i + 1) == Some(&b'/') => {
                    self.levels.pop();
                    let rest = bytes.get(i..).unwrap_or_default();
                    let end = rest.iter().position(|byte| *byte == b'>');
                    return Some(end.map_or(bytes.len(), |end| i + end + 1));
                }
                b'<' => {
                    let name = tag_name(bytes, i + 1)?;
                    self.levels.push(Level::Tag(0));
                    return Some(i + 1 + name.len());
                }
                // Prose may hold neither: this was no element after all.
                b'}' | b'>' => {
                    self.levels.clear();
                    return None;
                }
                _ => {}
            },
            Some(Level::Code(open)) if byte == b'{' => {
                *open += 1;
                return None;
            }
            Some(Level::Code(open)) if byte == b'}' => {
                match open.checked_sub(1) {
                    Some(left) => *open = left,
                    None => drop(self.levels.pop()),
                }
                return None;
            }
            Some(Level::Code(_)) | None => {
                if byte != b'<' || !regex_may_start(bytes, i, previous) {
                    return None;
                }
                let name = tag_name(bytes, i + 1).filter(|name| self.closed.contains(name))?;
                self.levels.push(Level::Tag(0));
                return Some(i + 1 + name.len());
            }
        }
        Some(i + 1)
    }
}

/// Whether the `>` that ends `code` closes a whole element, so the statement
/// may end with it. In `() =>`, `<div>` and `a >` more is to come.
pub(in crate::index::extract) fn ends_element(code: &str) -> bool {
    let bytes = code.as_bytes();
    let (mut open, mut closed) = (0usize, false);
    for (at, byte) in bytes.iter().enumerate() {
        match byte {
            b'<' => {
                closed = bytes.get(at + 1) == Some(&b'/');
                let tag = !closed && tag_name(bytes, at + 1).is_some();
                open += usize::from(tag);
            }
            b'>' if closed || at > 0 && bytes[at - 1] == b'/' => {
                open = open.saturating_sub(1);
                if at + 1 == bytes.len() {
                    return open == 0;
                }
                closed = false;
            }
            _ => {}
        }
    }
    false
}

/// The name of the tag whose name would start at `at`, empty for `<>`.
fn tag_name(bytes: &[u8], at: usize) -> Option<&[u8]> {
    let rest = bytes.get(at..)?;
    let part =
        |byte: &u8| byte.is_ascii_alphanumeric() || !byte.is_ascii() || b"_$.-:".contains(byte);
    let end = rest.iter().position(|byte| !part(byte))?;
    let name = rest.get(..end)?;
    let named = name
        .first()
        .is_some_and(|byte| !b".-:".contains(byte) && !byte.is_ascii_digit());
    (named || name.is_empty() && rest.first() == Some(&b'>')).then_some(name)
}

#[cfg(test)]
mod tests {
    use crate::index::extract::{Grammar, lex::mask_for, outline::outline};

    /// Every function in `text`, with its first and last line.
    fn functions(text: &str) -> Vec<(String, u32, u32)> {
        let masked = mask_for(Grammar::TypeScript, text);
        assert_eq!(masked.len(), text.len());
        let (symbols, _) = outline(Grammar::TypeScript, text, &masked);
        let listed = symbols.into_iter();
        listed
            .map(|one| (one.name, one.line, one.end_line))
            .collect()
    }

    #[test]
    fn prose_between_tags_opens_no_string_comment_or_expression() {
        for inside in [
            "{on && <a href={u}>https://example.dev</a>}",
            "{n}/{n > 0 ? <b>{n}</b> : \"none\"}",
            "Don't {on && (\n<b>go</b>\n)}",
            "Type ` to quote {n}",
            "Every src/* {n}",
            "{list.map((x) => <li key={x}>{x}</li>)}",
            "<Row a={1} />{list.map((x) => <Row b={x} />)}",
            "<Pick<Name> of={n} />{n}/{n ? 1 : 2}",
            "<>it's {on ? <i>it's</i> : null}</>",
            "<input value=\"it's\" onInput={() => { save('}') }} />",
        ] {
            let text = format!(
                "export function One() {{\n  return <p>{inside}</p>\n}}\nfunction next() {{}}\n"
            );
            let end = 3 + u32::try_from(inside.matches('\n').count()).unwrap_or_default();
            let expected = [
                ("One".to_owned(), 1, end),
                ("next".to_owned(), end + 1, end + 1),
            ];
            assert_eq!(functions(&text), expected, "{inside}");
        }
    }

    #[test]
    fn code_that_only_looks_like_a_tag_stays_code() {
        for line in [
            "const same = <T>(x: T) => { return '}' }",
            "const less = a < b && c > d ? '{' : /[}]/",
            "const cast = <Name>value; // it's }",
            "const list: Array<Name> = [] /* } */",
        ] {
            // The file does close an element, so tags are looked for.
            let text = format!(
                "function first() {{\n  {line}\n}}\nfunction next() {{\n  return <p>it's</p>\n}}\n"
            );
            let names: Vec<_> = functions(&text)
                .into_iter()
                .filter(|(name, ..)| name == "first" || name == "next")
                .collect();
            let expected = [("first".to_owned(), 1, 3), ("next".to_owned(), 4, 6)];
            assert_eq!(names, expected, "{line}");
        }
    }

    #[test]
    fn a_generic_named_like_a_tag_gives_the_code_back() {
        let text = "const same = <T>(x: T) => {\n  return '}'\n}\nfunction next() {\n  return <T>hi</T>\n}\n";
        let last = functions(text).pop();
        assert_eq!(last, Some(("next".to_owned(), 4, 6)));
    }
}
