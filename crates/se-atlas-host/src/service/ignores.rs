//! Discovery's ignore rules, applied to paths the watcher reports, so a file
//! that `.gitignore` or `.atlasignore` excludes never enters the index
//! between reconciles. Rule files are read through custody, matched the way
//! discovery matches them (each ancestor directory first, deeper rules
//! last), and cached per directory until any rule file changes.
use crate::service::filter;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use se_atlas::index::custody::{GuardedRead, IndexSourceRoot};
use std::{collections::HashMap, path::Path};

const RULE_FILES: [&str; 2] = [".gitignore", ".atlasignore"];
/// Rule file bytes discovery accepts.
const MAX_RULE_BYTES: usize = 64 * 1024;
/// Directories whose rules are kept before the cache starts over.
const MAX_CACHED: usize = 1024;

/// Whether `path` names an ignore rule file, whose change re-reads them all.
pub(crate) fn is_rule_file(path: &str) -> bool {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    RULE_FILES.contains(&leaf)
}

enum DirRules {
    Rules(Vec<Gitignore>),
    /// An ignore file in this directory exceeded `MAX_RULE_BYTES`; fail closed
    /// for every path inside its subtree.
    Oversized,
}

#[derive(Default)]
pub(crate) struct Ignores {
    global: Option<Gitignore>,
    rules: HashMap<String, DirRules>,
}

impl Ignores {
    pub fn clear(&mut self) {
        self.rules.clear();
    }

    /// Whether discovery would skip the file `path`, or a directory above it.
    pub fn ignored(&mut self, source: &IndexSourceRoot, path: &str) -> bool {
        self.skipped(source, path, false)
    }

    /// Whether discovery would skip the directory `path` or one above it.
    pub fn ignored_directory(&mut self, source: &IndexSourceRoot, path: &str) -> bool {
        self.skipped(source, path, true)
    }

    fn skipped(&mut self, source: &IndexSourceRoot, path: &str, leaf_directory: bool) -> bool {
        let physical = source.physical_root();
        if self.global.is_none() {
            let patterns = filter::global_patterns();
            self.global = build(physical, patterns.iter().map(String::as_str));
        }
        let parts: Vec<&str> = path.split('/').collect();
        let mut chain = vec![String::new()];
        for at in 0..parts.len() {
            let entry = parts[..=at].join("/");
            let directory = leaf_directory || at + 1 < parts.len();
            for dir in &chain {
                self.load(source, dir);
            }
            if self.matches(physical, &chain, &entry, directory) {
                return true;
            }
            if directory {
                chain.push(entry);
            }
        }
        false
    }

    fn matches(&self, physical: &Path, chain: &[String], entry: &str, directory: bool) -> bool {
        if chain
            .iter()
            .any(|dir| matches!(self.rules.get(dir), Some(DirRules::Oversized)))
        {
            return true;
        }
        let absolute = physical.join(entry);
        let mut ignored = self
            .global
            .as_ref()
            .is_some_and(|global| global.matched(&absolute, directory).is_ignore());
        for dir in chain {
            let Some(DirRules::Rules(list)) = self.rules.get(dir) else {
                continue;
            };
            for rules in list {
                let matched = rules.matched(&absolute, directory);
                if matched.is_ignore() {
                    ignored = true;
                } else if matched.is_whitelist() {
                    ignored = false;
                }
            }
        }
        ignored
    }

    /// Read one directory's rule files. An oversized rule file marks the
    /// directory fail-closed so nothing in its subtree is indexed; an
    /// unreadable or absent rule file applies no rules, matching discovery.
    fn load(&mut self, source: &IndexSourceRoot, directory: &str) {
        if self.rules.contains_key(directory) {
            return;
        }
        if self.rules.len() >= MAX_CACHED {
            self.rules.clear();
        }
        let base = source.physical_root().join(directory);
        let mut rules = Vec::new();
        for name in RULE_FILES {
            let relative = if directory.is_empty() {
                name.to_owned()
            } else {
                format!("{directory}/{name}")
            };
            let Ok(GuardedRead::Source(file)) = source.read_guarded_file(&relative) else {
                continue;
            };
            if file.prefix_only || file.bytes.len() > MAX_RULE_BYTES {
                self.rules.insert(directory.to_owned(), DirRules::Oversized);
                return;
            }
            let text = String::from_utf8_lossy(&file.bytes);
            rules.extend(build(&base, text.lines()));
        }
        self.rules
            .insert(directory.to_owned(), DirRules::Rules(rules));
    }
}

fn build<'l>(base: &Path, lines: impl Iterator<Item = &'l str>) -> Option<Gitignore> {
    let mut builder = GitignoreBuilder::new(base);
    for line in lines {
        // Git skips a line it cannot read; so does discovery.
        let _ = builder.add_line(None, line);
    }
    builder.build().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn oversized_ignore_file_fails_closed_for_governed_subtree()
    -> Result<(), Box<dyn std::error::Error>> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "se-atlas-ignores-oversized-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub/private"))?;
        std::fs::create_dir_all(dir.join("other"))?;
        std::fs::write(
            dir.join("sub/.gitignore"),
            format!("private/local.ts\n{}\n", "#".repeat(70_000)),
        )?;
        std::fs::write(
            dir.join("sub/private/local.ts"),
            "export const secret = 1;\n",
        )?;
        std::fs::write(dir.join("sub/plain.ts"), "export const sibling = 2;\n")?;
        std::fs::write(dir.join("other/public.ts"), "export const visible = 3;\n")?;

        let source = IndexSourceRoot::open(&dir)?;
        let mut ignores = Ignores::default();
        assert!(ignores.ignored(&source, "sub/private/local.ts"));
        assert!(ignores.ignored(&source, "sub/plain.ts"));
        assert!(ignores.ignored_directory(&source, "sub/private"));
        assert!(!ignores.ignored_directory(&source, "sub"));
        assert!(!ignores.ignored(&source, "other/public.ts"));

        // Clearing cache after repairing the rule restores normal rule evaluation.
        std::fs::write(dir.join("sub/.gitignore"), "private/local.ts\n")?;
        ignores.clear();
        assert!(ignores.ignored(&source, "sub/private/local.ts"));
        assert!(!ignores.ignored(&source, "sub/plain.ts"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
