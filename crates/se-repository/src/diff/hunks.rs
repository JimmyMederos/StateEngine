//! Which lines a diff changed in each modified text file, and the base text
//! those lines are counted in. Optional detail: a file that is new, deleted,
//! binary, too large or unreadable simply has none, and its caller treats the
//! whole file as changed.
use std::collections::BTreeMap;

/// Modified files read line by line, in listed order.
pub(crate) const MAX_FILES: usize = 32;
/// The largest side of a file read line by line.
pub(crate) const MAX_BYTES: usize = 512 * 1024;
/// Hunks of one file; a file changed in more places is changed as a whole.
const MAX_HUNKS: usize = 512;

/// The changed lines of one modified text file, as inclusive one-based runs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileHunks {
    /// Lines the working tree added or rewrote, in the working tree's count.
    pub added: Vec<(u32, u32)>,
    /// Lines the base revision had there, in the base's count.
    pub removed: Vec<(u32, u32)>,
    /// The base revision's text.
    pub base: Vec<u8>,
}

/// Hunks by path, for the listed paths that have them.
pub type Hunks = BTreeMap<String, FileHunks>;

/// Line runs gathered hunk by hunk.
#[derive(Default)]
pub(crate) struct Runs {
    added: Vec<(u32, u32)>,
    removed: Vec<(u32, u32)>,
    hunks: usize,
}

impl Runs {
    /// Add one hunk's `(first line, line count)` sides. False once the file
    /// has more hunks than are kept.
    pub(crate) fn add(&mut self, old: (u32, u32), new: (u32, u32)) -> bool {
        self.hunks += 1;
        for ((start, count), runs) in [(old, &mut self.removed), (new, &mut self.added)] {
            if count > 0 {
                runs.push((start, start.saturating_add(count - 1)));
            }
        }
        self.hunks <= MAX_HUNKS
    }

    /// The file's hunks over `base`, or `None` when no line changed.
    pub(crate) fn over(self, base: Vec<u8>) -> Option<FileHunks> {
        (self.hunks > 0).then_some(FileHunks {
            added: self.added,
            removed: self.removed,
            base,
        })
    }
}

/// The hunks of a one-file `git diff -U0`, or `None` when it is not a plain
/// text change of bounded size: a binary or mode-only change has none. Content
/// lines start with `+`, `-` or `\`, so a line starting `@@ ` is always a hunk
/// header.
pub(crate) fn parse_unified(diff: &[u8]) -> Option<Runs> {
    let mut runs = Runs::default();
    for line in diff.split(|byte| *byte == b'\n') {
        let Some(rest) = line.strip_prefix(b"@@ -") else {
            continue;
        };
        let end = rest.windows(3).position(|bytes| bytes == b" @@")?;
        let (old, new) = std::str::from_utf8(&rest[..end]).ok()?.split_once(" +")?;
        if !runs.add(side(old)?, side(new)?) {
            return None;
        }
    }
    (runs.hunks > 0).then_some(runs)
}

/// `start` or `start,count`.
fn side(text: &str) -> Option<(u32, u32)> {
    match text.split_once(',') {
        Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
        None => Some((text.parse().ok()?, 1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_headers_become_inclusive_runs_and_content_never_reads_as_one() {
        let diff = b"--- a/x\n+++ b/x\n@@ -3 +3,2 @@ fn a() {\n-old\n+new\n+@@ -9 +9 @@\n@@ -8,2 +9,0 @@\n-x\n-y\n";
        let found = parse_unified(diff).and_then(|runs| runs.over(b"base".to_vec()));
        assert_eq!(
            found,
            Some(FileHunks {
                added: vec![(3, 4)],
                removed: vec![(3, 3), (8, 9)],
                base: b"base".to_vec(),
            })
        );
        // No hunk means no base text to read.
        for none in [
            "",
            "old mode 100644\nnew mode 100755\n",
            "Binary files a/x and b/x differ\n",
        ] {
            assert!(parse_unified(none.as_bytes()).is_none(), "{none}");
        }
        assert!(parse_unified(b"@@ -x +1 @@\n").is_none());
        let many = "@@ -1 +1 @@\n".repeat(MAX_HUNKS + 1);
        assert!(parse_unified(many.as_bytes()).is_none());
    }
}
