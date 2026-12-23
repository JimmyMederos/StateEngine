//! The watcher's fast path: decide from its name alone what a reported path
//! means. Private files and our own state never reach the debounce queue or
//! the dirty set; Git's head files and its index lock only signal a checkout,
//! which the writer reads once Git lets go of the lock. Which of the rest
//! belong in the index is for [`crate::service::ignores`] to say, because a
//! folder called `build` or `vendor` may hold source.
use se_atlas::index::policy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reported {
    /// Ignored, private, or not ours to index.
    Drop,
    /// Git moved `HEAD` or a branch, or took or released its index lock:
    /// record the commit the tree is at once the lock is gone.
    Head,
    /// Git replaced its index, so what it tracks may have changed.
    Tracked,
    /// A source path the writer should read again.
    Source,
}

/// Classify one root-relative path, `/`-separated.
pub fn classify(path: &str) -> Reported {
    let path = path.trim_start_matches("./").trim_matches('/');
    if path.is_empty() {
        return Reported::Drop;
    }
    if let Some(rest) = path.strip_prefix(".git/") {
        let head = matches!(rest, "HEAD" | "packed-refs" | "index.lock");
        return if rest == "index" {
            Reported::Tracked
        } else if head || rest.starts_with("refs/heads/") {
            Reported::Head
        } else {
            Reported::Drop
        };
    }
    // The policy also refuses any file below a private directory, among them
    // `.git` and `.stateengine`.
    if policy::file_denied(path) {
        return Reported::Drop;
    }
    Reported::Source
}

/// Classify one root-relative directory. Only the built-in directory
/// boundary applies: a folder such as `src/secrets/` holds source, so its
/// coming and going is never dropped because a data file there would be.
pub fn classify_directory(path: &str) -> Reported {
    let path = path.trim_start_matches("./").trim_matches('/');
    if path.is_empty() || path == ".git" {
        return Reported::Drop;
    }
    if let Some(rest) = path.strip_prefix(".git/") {
        return if rest == "refs/heads" || rest.starts_with("refs/heads/") {
            Reported::Head
        } else {
            Reported::Drop
        };
    }
    if policy::directory_denied(path) {
        return Reported::Drop;
    }
    Reported::Source
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_state_paths_never_reach_the_queue() {
        for path in [
            ".git/objects/ab/cdef",
            "vendor/lib/.git/index",
            ".stateengine/atlas/atlas.db",
            "deploy/.env",
            "keys/id_ed25519",
            "",
        ] {
            assert_eq!(classify(path), Reported::Drop, "{path}");
        }
    }

    #[test]
    fn sources_and_git_heads_are_kept_apart() {
        assert_eq!(classify("src/live_added.rs"), Reported::Source);
        // Only the rules can tell build output from source kept in `build/`.
        assert_eq!(classify("build/gen/table.rs"), Reported::Source);
        assert_eq!(classify_directory("vendor"), Reported::Source);
        assert_eq!(classify(".git/HEAD"), Reported::Head);
        assert_eq!(classify(".git/refs/heads/main"), Reported::Head);
        assert_eq!(classify(".git/index.lock"), Reported::Head);
        assert_eq!(classify(".git/index"), Reported::Tracked);
    }
}
