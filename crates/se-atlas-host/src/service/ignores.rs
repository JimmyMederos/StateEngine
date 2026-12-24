//! Discovery's rules, applied to paths the watcher reports, so a file left
//! out of the index never enters it between reconciles. What each folder
//! says is read once and kept until a rule file changes, or what the index is
//! held to.
use se_atlas::index::{
    custody::IndexSourceRoot,
    rules::{self, Level, Neighbours, Verdict},
};
use std::{collections::HashMap, sync::Arc};

/// Files whose coming, going or change can move the verdict on others.
const RULE_FILES: [&str; 4] = [
    ".gitignore",
    ".atlasignore",
    rules::CACHE_TAG,
    rules::PYTHON_ENVIRONMENT,
];
/// Directories whose rules are kept before the cache starts over.
const MAX_CACHED: usize = 4096;

/// Whether `path` names a rule or marker file, whose change re-reads them all.
pub(crate) fn is_rule_file(path: &str) -> bool {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    RULE_FILES.contains(&leaf)
}

/// What each folder said, `None` for one left out with everything below it.
#[derive(Default)]
pub(crate) struct Ignores {
    levels: HashMap<String, Option<Arc<Level>>>,
    /// What [`IndexSourceRoot::said`] was when they were read.
    said: u64,
}

impl Ignores {
    pub fn clear(&mut self) {
        self.levels.clear();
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
        if self.levels.len() >= MAX_CACHED || self.said != source.said() {
            self.levels.clear();
            self.said = source.said();
        }
        let mut chain: Vec<Arc<Level>> = Vec::new();
        match self.level(source, &chain, "", Verdict::Keep) {
            Some(root) => chain.push(root),
            None => return false,
        }
        let ends = path.match_indices('/').map(|(at, _)| (at, true));
        for (end, directory) in ends.chain([(path.len(), leaf_directory)]) {
            let Some(entry) = path.get(..end) else {
                return false;
            };
            let above: Vec<&Level> = chain.iter().map(Arc::as_ref).collect();
            let verdict = rules::judge(source, &above, entry, directory);
            if matches!(verdict, Verdict::Skip(_)) {
                return true;
            }
            if directory {
                match self.level(source, &chain, entry, verdict) {
                    Some(level) => chain.push(level),
                    None => return true,
                }
            }
        }
        false
    }

    /// What `folder` says, read through custody the first time.
    fn level(
        &mut self,
        source: &IndexSourceRoot,
        chain: &[Arc<Level>],
        folder: &str,
        verdict: Verdict,
    ) -> Option<Arc<Level>> {
        if let Some(known) = self.levels.get(folder) {
            return known.clone();
        }
        let above: Vec<&Level> = chain.iter().map(Arc::as_ref).collect();
        let parent = folder.rsplit_once('/').map_or("", |(parent, _)| parent);
        let near = Neighbours {
            inside: &|name| source.holds(folder, name),
            beside: &|name| source.holds(parent, name),
            repository: &|| source.judged_by(folder),
        };
        // A changed root fails the read that follows; nothing is kept of it.
        let (level, _) = Level::open(source, &above, folder, verdict, &near).ok()?;
        let level = level.ok().map(Arc::new);
        self.levels.insert(folder.to_owned(), level.clone());
        level
    }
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
            format!("private/local.ts\n{}\n", "#".repeat(rules::MAX_RULE_BYTES)),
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
