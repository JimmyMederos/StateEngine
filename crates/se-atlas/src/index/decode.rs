//! Turning file bytes into text once, the same way for the index, the search
//! that confirms its hits, and the lines an answer shows.
//!
//! UTF-8 is used as it is. UTF-16 is recognised by its mark or, without one,
//! by every other byte being zero under plain text. Text in an older 8-bit
//! encoding is read as Windows-1252, of which Latin-1 is a part: its ASCII is
//! always right and Western letters are too. Every decoding keeps line breaks
//! one for one, so line numbers match what an editor shows.
use std::borrow::Cow;

/// Leading bytes that decide what a file is.
pub const SNIFF_BYTES: usize = 8 * 1024;
const UTF8_MARK: &[u8] = b"\xef\xbb\xbf";
/// A text file may carry a few stray zero bytes; one in this many or more
/// means data.
const ZEROS_IN_TEXT: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Binary,
    /// UTF-8 or an 8-bit encoding; the whole text tells which.
    Bytes,
    Utf16 {
        little: bool,
        mark: usize,
    },
}

/// Whether the file these leading bytes start holds data rather than text.
pub fn is_binary(head: &[u8]) -> bool {
    shape(head) == Shape::Binary
}

/// The text of a file without its byte-order mark, or `None` for data.
/// Bytes cut off at a read limit may end inside a character, which is then
/// left out rather than replaced.
pub fn text(bytes: &[u8]) -> Option<Cow<'_, str>> {
    match shape(bytes) {
        Shape::Binary => None,
        Shape::Utf16 { little, mark } => {
            Some(utf16(bytes.get(mark..).unwrap_or_default(), little).into())
        }
        Shape::Bytes => Some(eight_bit(bytes.strip_prefix(UTF8_MARK).unwrap_or(bytes))),
    }
}

fn shape(bytes: &[u8]) -> Shape {
    let head = bytes.get(..SNIFF_BYTES).unwrap_or(bytes);
    if head.starts_with(b"\xff\xfe\0\0") {
        // UTF-32, which nothing here reads.
        return Shape::Binary;
    }
    for (mark, little) in [(b"\xff\xfe", true), (b"\xfe\xff", false)] {
        if head.starts_with(mark) {
            return Shape::Utf16 { little, mark: 2 };
        }
    }
    let zeros = head.iter().filter(|b| **b == 0).count();
    if zeros == 0 {
        return if mostly_controls(head) {
            Shape::Binary
        } else {
            Shape::Bytes
        };
    }
    if let Some(little) = unmarked_utf16(head) {
        return Shape::Utf16 { little, mark: 0 };
    }
    let valid = std::str::from_utf8(head).map_or_else(|e| e.error_len().is_none(), |_| true);
    if valid && zeros * ZEROS_IN_TEXT < head.len() {
        Shape::Bytes
    } else {
        Shape::Binary
    }
}

/// Text that is not UTF-8 and full of control codes is data without zeros,
/// such as a short compressed file.
fn mostly_controls(head: &[u8]) -> bool {
    let broken = std::str::from_utf8(head).is_err_and(|error| error.error_len().is_some());
    let control = |b: &&u8| b.is_ascii_control() && !matches!(**b, b'\t'..=b'\r' | 0x1b);
    broken && head.iter().filter(control).count() * 20 > head.len()
}

/// The byte order of UTF-16 without a mark, when the text is plainly Latin
/// script: one byte of most pairs zero, the other readable.
fn unmarked_utf16(head: &[u8]) -> Option<bool> {
    let pairs = head.len() / 2;
    if pairs < 2 {
        return None;
    }
    let readable = |b: u8| matches!(b, b' '..=b'~' | b'\t'..=b'\r');
    let most = |count: usize| count * 5 >= pairs * 4;
    let count = |zero: usize| {
        let pairs = head.as_chunks::<2>().0.iter();
        pairs
            .filter(|pair| pair[zero] == 0 && readable(pair[1 - zero]))
            .count()
    };
    [(1, true), (0, false)]
        .into_iter()
        .find_map(|(zero, little)| most(count(zero)).then_some(little))
}

fn utf16(bytes: &[u8], little: bool) -> String {
    let units = bytes.as_chunks::<2>().0.iter().map(|pair| {
        if little {
            u16::from_le_bytes(*pair)
        } else {
            u16::from_be_bytes(*pair)
        }
    });
    char::decode_utf16(units)
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// UTF-8 as it is; otherwise whichever reading keeps more letters whole.
/// Damaged UTF-8 still holds mostly whole letters, and 8-bit text holds none.
fn eight_bit(bytes: &[u8]) -> Cow<'_, str> {
    let bytes = match std::str::from_utf8(bytes) {
        Ok(text) => return text.into(),
        Err(error) if error.error_len().is_none() => {
            // Whole up to a character the read limit cut.
            bytes.get(..error.valid_up_to()).unwrap_or(bytes)
        }
        Err(_) => bytes,
    };
    let (mut letters, mut broken) = (0usize, 0usize);
    for chunk in bytes.utf8_chunks() {
        letters += chunk.valid().bytes().filter(|b| *b >= 0xc0).count();
        broken += usize::from(!chunk.invalid().is_empty());
    }
    if broken == 0 || letters > broken {
        String::from_utf8_lossy(bytes)
    } else {
        let text: String = bytes.iter().map(|b| windows_1252(*b)).collect();
        text.into()
    }
}

fn windows_1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    let high = usize::from(byte).checked_sub(0x80);
    high.and_then(|at| HIGH.get(at).copied())
        .unwrap_or(char::from(byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str, little: bool) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| {
                if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                }
            })
            .collect()
    }

    #[test]
    fn every_text_encoding_reads_with_its_lines_in_place() {
        let source = "fn café() {}\r\nlet naïve = \"😀\";\n";
        for little in [true, false] {
            let bare = utf16(source, little);
            let mark = utf16("\u{feff}", little);
            assert_eq!(text(&bare).as_deref(), Some(source));
            assert_eq!(text(&[mark, bare].concat()).as_deref(), Some(source));
        }
        let marked = ["\u{feff}", source].concat();
        assert_eq!(text(marked.as_bytes()).as_deref(), Some(source));
        assert_eq!(
            text(b"// caf\xe9 \x93quoted\x94\nna\xefve\n").as_deref(),
            Some("// café “quoted”\nnaïve\n")
        );
        assert_eq!(text(b"").as_deref(), Some(""));
    }

    #[test]
    fn data_is_told_from_text_with_a_stray_or_cut_byte() {
        for data in [
            b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".as_slice(),
            &[1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0],
            &[0; 64],
            &[0x8f, 0x01, 0x02, 0xff, 0x03, 0x04],
        ] {
            assert_eq!(text(data), None, "{data:?}");
        }
        let stray = ["x".repeat(4000).as_str(), "\0", "tail"].concat();
        assert_eq!(text(stray.as_bytes()).as_deref(), Some(stray.as_str()));
        // A read limit may cut a character; damaged UTF-8 stays UTF-8.
        assert_eq!(text(&"añ".as_bytes()[..2]).as_deref(), Some("a"));
        let damaged = ["é".repeat(9).as_bytes(), b"\xff", "é".as_bytes()].concat();
        assert!(text(&damaged).is_some_and(|t| t.contains('\u{fffd}') && t.contains('é')));
    }
}
