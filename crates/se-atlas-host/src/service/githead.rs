//! The commit a worktree is checked out at, read from Git's own files
//! through retained no-follow handles, so `changes --since <commit>` can
//! answer from the generation that observed it. Missing or unusual Git
//! metadata is no commit, never an error: history is optional enrichment.
use se_atlas::index::git::{GitDir, read_text};
#[cfg(target_os = "linux")]
use se_proc::NativeSourceRoot;
use std::path::Path;

/// Bytes read from any one Git metadata file.
const MAX_FILE: u64 = 64 * 1024;
const MAX_PACKED_REFS: u64 = 4 << 20;

/// Linked worktree gitdir and optional commondir for head/branch watches.
#[cfg(target_os = "linux")]
pub(crate) fn linked_roots(source: &Path) -> Option<(NativeSourceRoot, Option<NativeSourceRoot>)> {
    let git = GitDir::of(source)?;
    let common = git.common();
    git.is_linked(source).then_some((git.root, common))
}

/// Whether Git holds its index lock: a checkout or commit is under way, so
/// the head may be about to move again.
pub(crate) fn busy(source: &Path) -> bool {
    GitDir::of(source)
        .is_some_and(|git| matches!(git.root.open_relative("index.lock"), Ok(Some(_))))
}

/// The raw object id `HEAD` names, 20 or 32 bytes.
pub(crate) fn head(source: &Path) -> Option<Vec<u8>> {
    let git = GitDir::of(source)?;
    let head = git.read("HEAD")?;
    let head = head.trim();
    let Some(reference) = head.strip_prefix("ref:").map(str::trim) else {
        return oid(head);
    };
    if !reference.starts_with("refs/") || reference.split('/').any(|part| part == "..") {
        return None;
    }
    let common = git.common();
    let stores = std::iter::once(&git.root).chain(common.as_ref());
    for store in stores {
        if let Some(text) = read_text(store, reference, MAX_FILE) {
            return oid(text.trim());
        }
        if let Some(packed) = read_text(store, "packed-refs", MAX_PACKED_REFS) {
            let found = packed.lines().find_map(|line| {
                let (id, name) = line.split_once(' ')?;
                (name.trim() == reference).then(|| oid(id)).flatten()
            });
            if found.is_some() {
                return found;
            }
        }
    }
    None
}

/// 40 or 64 hex digits as raw bytes.
fn oid(text: &str) -> Option<Vec<u8>> {
    if !matches!(text.len(), 40 | 64) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::oid;

    #[test]
    fn object_ids_are_whole_hex_digests_only() {
        assert_eq!(
            oid("0123456789abcdef0123456789abcdef01234567").map(|id| id.len()),
            Some(20)
        );
        assert!(oid("0123456").is_none());
        assert!(oid("zz23456789abcdef0123456789abcdef01234567").is_none());
    }
}
