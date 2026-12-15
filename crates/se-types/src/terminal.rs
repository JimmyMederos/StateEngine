//! Display untrusted text without letting it issue terminal commands.
use serde::Serialize;
use std::{borrow::Cow, io};

/// Keep intentional lines and indentation in prose. Escape other controls.
pub fn text(value: &str) -> Cow<'_, str> {
    escape(value, true)
}

/// Keep untrusted labels, paths and diagnostics on one line.
pub fn line(value: &str) -> Cow<'_, str> {
    escape(value, false)
}

/// Sanitize one untrusted line and truncate on a UTF-8 boundary past `max_bytes`.
pub fn preview_line(value: &str, max_bytes: usize, suffix: &str) -> String {
    let clean = line(value);
    if clean.len() <= max_bytes {
        return clean.into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &clean[..end])
}

/// Quote an identity or path unambiguously, including literal backslashes.
pub fn quoted(value: &str) -> String {
    line(&format!("{value:?}")).into_owned()
}

/// Escape characters JSON permits literally but a terminal can interpret.
/// The input is serialized JSON or a string fragment from its serializer.
pub fn json(value: &str) -> Cow<'_, str> {
    replace(value, json_control, |out, ch| {
        out.extend(json_escape(ch).map(char::from));
    })
}

/// Serialize JSON with terminal controls escaped and no record delimiter.
pub fn write_json(mut out: impl io::Write, value: &impl Serialize) -> io::Result<()> {
    struct TerminalJson;
    impl serde_json::ser::Formatter for TerminalJson {
        fn write_string_fragment<W: ?Sized + io::Write>(
            &mut self,
            out: &mut W,
            fragment: &str,
        ) -> io::Result<()> {
            for part in fragment.split_inclusive(json_control) {
                if let Some(ch) = part.chars().next_back().filter(|&ch| json_control(ch))
                    && let Some(prefix) = part.strip_suffix(ch)
                {
                    out.write_all(prefix.as_bytes())?;
                    out.write_all(&json_escape(ch))?;
                } else {
                    out.write_all(part.as_bytes())?;
                }
            }
            Ok(())
        }
    }
    value
        .serialize(&mut serde_json::Serializer::with_formatter(
            &mut out,
            TerminalJson,
        ))
        .map_err(io::Error::other)
}

/// Serialize one newline-terminated JSON record using terminal escapes.
pub fn write_json_line(mut out: impl io::Write, value: &impl Serialize) -> io::Result<()> {
    write_json(&mut out, value)?;
    writeln!(out)
}

fn json_control(ch: char) -> bool {
    matches!(ch, '\u{007f}'..='\u{009f}') || bidi(ch)
}

fn json_escape(ch: char) -> [u8; 6] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut escape = *b"\\u0000";
    for (digit, shift) in escape.iter_mut().skip(2).zip([12, 8, 4, 0]) {
        *digit = HEX[((u32::from(ch) >> shift) & 15) as usize];
    }
    escape
}

fn bidi(ch: char) -> bool {
    matches!(ch, '\u{061c}' | '\u{200e}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn escape(value: &str, multiline: bool) -> Cow<'_, str> {
    replace(
        value,
        |ch| (ch.is_control() || bidi(ch)) && !(multiline && matches!(ch, '\n' | '\t')),
        |out, ch| out.extend(ch.escape_debug()),
    )
}

fn replace(
    value: &str,
    controls: impl Fn(char) -> bool,
    append_escape: impl Fn(&mut String, char),
) -> Cow<'_, str> {
    let Some((prefix, rest)) = value
        .find(&controls)
        .and_then(|first| value.split_at_checked(first))
    else {
        return Cow::Borrowed(value);
    };
    let mut safe = String::with_capacity(value.len());
    safe.push_str(prefix);
    for ch in rest.chars() {
        if controls(ch) {
            append_escape(&mut safe, ch);
        } else {
            safe.push(ch);
        }
    }
    Cow::Owned(safe)
}
