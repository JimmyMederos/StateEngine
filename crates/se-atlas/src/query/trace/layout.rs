//! How a file is laid out: its import statements, whose names are no uses,
//! and its `{ .. }` blocks, which end what is declared in them.
use super::text::{close_of, word_end};
use crate::index::extract::Grammar;

/// The bytes a `{ .. }` spans, and the block around it.
pub(super) struct Block {
    pub open: usize,
    pub close: usize,
    pub around: Option<usize>,
}

/// The import and re-export statements of a file, in order. Each starts a
/// line and runs to the end of its last bracketed name.
pub(super) fn import_spans(
    grammar: Grammar,
    masked: &str,
    starts: &[usize],
) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &start in starts {
        if out.last().is_some_and(|(_, end)| start < *end) {
            continue;
        }
        let line = masked
            .get(start..)
            .and_then(|rest| rest.split('\n').next())
            .unwrap_or("");
        let code = line.trim_start();
        if !imports_names(grammar, code) {
            continue;
        }
        let at = start + (line.len() - code.len());
        out.push((at, statement_end(grammar, masked, at)));
    }
    out
}

fn imports_names(grammar: Grammar, line: &str) -> bool {
    let word = &line[..word_end(line, 0)];
    let after = line[word.len()..].trim_start();
    match grammar {
        Grammar::Rust => {
            let rest = if word == "pub" {
                let end = (after.starts_with('('))
                    .then(|| close_of(after, 0))
                    .flatten()
                    .map_or(0, |close| close + 1);
                after[end..].trim_start()
            } else {
                line
            };
            rest.starts_with("use ") || rest.starts_with("extern crate ")
        }
        Grammar::TypeScript | Grammar::JavaScript => match word {
            "import" => !after.starts_with(['(', '.']),
            "export" => after.starts_with(['{', '*']) || after.starts_with("type {"),
            _ => false,
        },
        Grammar::Python => matches!(word, "import" | "from"),
        Grammar::CSharp => word == "using" && !after.starts_with('('),
        Grammar::Go | Grammar::Java | Grammar::Kotlin => word == "import",
        _ => false,
    }
}

fn statement_end(grammar: Grammar, masked: &str, start: usize) -> usize {
    let bytes = masked.as_bytes();
    let mut at = start;
    while at < bytes.len() {
        match bytes[at] {
            b';' => return at + 1,
            b'\n' if grammar != Grammar::Rust && !continues(grammar, masked, at) => return at,
            b'{' | b'(' => match close_of(masked, at) {
                Some(close) => at = close,
                None => return bytes.len(),
            },
            _ => {}
        }
        at += 1;
    }
    bytes.len()
}

/// A Python line ending in a backslash, or a JavaScript one ending in a word
/// that still wants its module, goes on.
fn continues(grammar: Grammar, masked: &str, newline: usize) -> bool {
    let before = masked[..newline].trim_end_matches('\r');
    match grammar {
        Grammar::Python => before.ends_with('\\'),
        Grammar::TypeScript | Grammar::JavaScript => {
            let tail = before.trim_end();
            tail.ends_with([',', '}']) && !after_newline_starts_statement(masked, newline)
                || tail
                    .strip_suffix("from")
                    .is_some_and(|rest| !rest.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
        }
        _ => false,
    }
}

fn after_newline_starts_statement(masked: &str, newline: usize) -> bool {
    let next = masked[newline..].trim_start();
    !next.starts_with("from")
}

/// Every `{ .. }` of `masked` in the order they open; one never closed runs
/// to the end.
pub(super) fn blocks(masked: &str) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    let mut inner = None;
    for (at, byte) in masked.bytes().enumerate() {
        match byte {
            b'{' => {
                out.push(Block {
                    open: at,
                    close: masked.len(),
                    around: inner,
                });
                inner = Some(out.len() - 1);
            }
            b'}' => {
                if let Some(block) = inner.and_then(|index| out.get_mut(index)) {
                    block.close = at;
                    inner = block.around;
                }
            }
            _ => {}
        }
    }
    out
}
