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
    clip(line(value), max_bytes, suffix)
}

/// Sanitize untrusted prose, keeping its lines, and truncate it the same way.
pub fn preview_text(value: &str, max_bytes: usize, suffix: &str) -> String {
    clip(text(value), max_bytes, suffix)
}

fn clip(clean: Cow<'_, str>, max_bytes: usize, suffix: &str) -> String {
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
        for unit in json_escape(ch) {
            out.extend(unit.map(char::from));
        }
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
                    for unit in json_escape(ch) {
                        out.write_all(&unit)?;
                    }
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
    // JSON escapes are lossless: every invisible character is escaped here,
    // and a decoder still recovers the exact original string.
    matches!(ch, '\u{007f}'..='\u{009f}') || bidi(ch) || invisible(ch) || joiner(ch)
}

/// One `\\uXXXX` escape per UTF-16 unit: a character past U+FFFF (such as a
/// tag character) becomes its surrogate pair, as JSON requires.
fn json_escape(ch: char) -> impl Iterator<Item = [u8; 6]> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut units = [0u16; 2];
    let used = ch.encode_utf16(&mut units).len();
    units.into_iter().take(used).map(|unit| {
        let mut escape = *b"\\u0000";
        for (digit, shift) in escape.iter_mut().skip(2).zip([12, 8, 4, 0]) {
            *digit = HEX[usize::from((unit >> shift) & 15)];
        }
        escape
    })
}

fn bidi(ch: char) -> bool {
    matches!(ch, '\u{061c}' | '\u{200e}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Zero-width and invisible format characters with no place in displayed
/// prose: they hide text or make two different strings render identically.
/// Tag characters (U+E0000..U+E007F) can smuggle invisible ASCII.
fn invisible(ch: char) -> bool {
    matches!(ch, '\u{180e}' | '\u{200b}' | '\u{2060}'..='\u{2064}'
        | '\u{206a}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e007f}')
}

/// Invisible characters that ordinary prose needs (emoji sequences, Persian
/// and Indic shaping, hyphenation hints). Prose keeps them; a one-line label,
/// path or identity escapes them, since there they only enable look-alikes.
fn joiner(ch: char) -> bool {
    matches!(ch, '\u{00ad}' | '\u{200c}'..='\u{200d}')
}

fn escape(value: &str, multiline: bool) -> Cow<'_, str> {
    replace(
        value,
        |ch| {
            if multiline && matches!(ch, '\n' | '\t') {
                return false;
            }
            ch.is_control() || bidi(ch) || invisible(ch) || (!multiline && joiner(ch))
        },
        |out, ch| {
            // `escape_debug` keeps printable-classified format characters
            // literal; every selected character gets a visible escape.
            let debug = ch.escape_debug();
            if debug.len() == 1 {
                out.extend(ch.escape_unicode());
            } else {
                out.extend(debug);
            }
        },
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

#[cfg(test)]
mod tests {
    use super::{json, line, text, write_json};

    #[test]
    fn invisible_characters_are_escaped_and_prose_joiners_survive() {
        // Zero-width space and a tag character: escaped in every mode.
        assert_eq!(text("a\u{200b}b\u{e0041}"), "a\\u{200b}b\\u{e0041}");
        assert_eq!(line("a\u{feff}b"), "a\\u{feff}b");
        // An emoji ZWJ sequence stays intact in prose, escaped in a label.
        let family = "\u{1f468}\u{200d}\u{1f469}";
        assert_eq!(text(family), family);
        assert_eq!(line(family), "\u{1f468}\\u{200d}\u{1f469}");
        assert_eq!(line("pay\u{00ad}pal"), "pay\\u{ad}pal");
    }

    #[test]
    fn json_escapes_are_lossless_including_surrogate_pairs()
    -> Result<(), Box<dyn std::error::Error>> {
        let original = "tag\u{e0041} zwj\u{200d} bidi\u{202e} c1\u{0085}";
        let mut encoded = Vec::new();
        write_json(&mut encoded, &original)?;
        let encoded = String::from_utf8(encoded)?;
        assert!(encoded.is_ascii(), "{encoded}");
        assert!(encoded.contains("\\udb40\\udc41"), "{encoded}");
        let decoded: String = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, original);
        let fragment = json(&serde_json::to_string(original)?).into_owned();
        assert_eq!(serde_json::from_str::<String>(&fragment)?, original);
        Ok(())
    }
}
