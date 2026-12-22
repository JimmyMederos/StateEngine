//! Named workspace permission for Git without a second command service.
use super::error;
#[cfg(test)]
use crate::test_directory as cleanup_directory;
use se_types::{Result, terminal};
use std::{
    io::{ErrorKind, Read as _},
    path::{Path, PathBuf},
};

/// Leftover worktrees a refusal names; the rest are only counted.
const MAX_NAMED: usize = 5;
/// Worktree records counted at most.
const MAX_LISTED: usize = 256;
/// Most bytes read from one record's `gitdir` file.
const GITDIR_BYTES: u64 = 4096;
const MAX_PATH_BYTES: usize = 1024;
const INSTEAD: &str =
    "launch in a dedicated clone, or with a profile that does not set git_write, instead.";
const LAUNCH_INSTEAD: &str =
    "Launch in a dedicated clone, or with a profile that does not set git_write.";

pub(super) fn roots(workspace: PathBuf, git_write: bool) -> Result<Vec<PathBuf>> {
    if !git_write {
        return Ok(vec![workspace]);
    }
    let workspace =
        se_proc::canonicalize_path(&workspace).map_err(|cause| error("Git workspace", cause))?;
    let metadata = workspace.join(".git");
    let info = std::fs::symlink_metadata(&metadata)
        .map_err(|cause| error("Git workspace metadata", cause))?;
    if !info.is_dir()
        || info.file_type().is_symlink()
        || se_proc::canonicalize_path(&metadata)
            .map_err(|cause| error("Git workspace metadata", cause))?
            != metadata
    {
        return Err(refusal(
            "git_write needs a physical .git directory; linked or shared worktree metadata is not authorized".into(),
            LAUNCH_INSTEAD.into(),
        ));
    }
    if present(&metadata.join("commondir"))? {
        return Err(refusal(
            "git_write is not authorized on shared Git metadata".into(),
            LAUNCH_INSTEAD.into(),
        ));
    }
    let registry = metadata.join("worktrees");
    if present(&registry)? {
        return Err(linked_refusal(&workspace, &registry));
    }
    Ok(vec![workspace, metadata])
}

fn present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(cause) if cause.kind() == ErrorKind::NotFound => Ok(false),
        Err(cause) => Err(error("Git workspace metadata", cause)),
    }
}

fn refusal(reason: String, next_step: String) -> se_types::SeError {
    se_types::SeError::new(se_types::Detail::RepoInvalid(
        se_types::details::RepoInvalid {
            subject: "git_write permission".into(),
            reason,
            next_step,
        },
    ))
}

/// One record in Git's worktree list, as far as it could be read.
enum Linked {
    /// Its worktree folder, unless that is known to be gone.
    At(PathBuf),
    /// Its worktree folder is gone and only the record is left.
    Gone(PathBuf),
    /// The record's own name; it does not say where its worktree is.
    Unknown(String),
}

/// Git's worktree list: its first records by name, and how many it holds.
struct Records {
    named: Vec<Linked>,
    total: usize,
    /// Whether `total` is all of them.
    complete: bool,
}

/// Name the worktrees that share this repository's metadata and how to remove
/// each. Reading them only improves the refusal and never lifts it.
fn linked_refusal(workspace: &Path, registry: &Path) -> se_types::SeError {
    const WHY: &str =
        "git_write is not authorized while linked worktrees share this repository's .git";
    let list = |what: &str| {
        let folder = shown(workspace);
        format!("{what} with `git worktree list` in {folder}")
    };
    let records = match linked_records(registry) {
        Ok(found) => found,
        Err(cause) => {
            return refusal(
                format!("{WHY}, and its worktree list cannot be read: {cause}"),
                format!("{}. {LAUNCH_INSTEAD}", list("Find them")),
            );
        }
    };
    let (mut names, mut steps, mut stale, mut unclear) = (Vec::new(), Vec::new(), false, false);
    for record in &records.named {
        match record {
            Linked::At(path) => {
                names.push(shown(path));
                match remove_command(path) {
                    Some(command) => steps.push(command),
                    None => unclear = true,
                }
            }
            Linked::Gone(path) => {
                names.push(format!("{} (folder gone)", shown(path)));
                stale = true;
            }
            Linked::Unknown(name) => {
                names.push(format!("{} (location unreadable)", clip(name)));
                unclear = true;
            }
        }
    }
    let more = records.total.saturating_sub(records.named.len());
    let mut reason = if names.is_empty() {
        format!("{WHY}; its worktree list is still there but empty")
    } else {
        format!("{WHY}: {}", names.join(", "))
    };
    if more > 0 {
        let least = if records.complete { "" } else { "at least " };
        reason.push_str(&format!(" and {least}{more} more"));
    }
    let mut next = Vec::new();
    if !steps.is_empty() {
        next.push(format!(
            "Remove each worktree you no longer need: {} (its branch stays).",
            steps.join("; ")
        ));
    }
    if unclear || more > 0 {
        next.push(format!("{}.", list("Find the others")));
    }
    if stale || records.total == 0 {
        next.push(format!(
            "Run `git worktree prune` in {} to drop records without a folder.",
            shown(workspace)
        ));
    }
    next.push(format!("Then launch again, or {INSTEAD}"));
    refusal(reason, next.join(" "))
}

/// Count the records under Git's `worktrees` folder and read the ones a
/// refusal names. No link is followed.
fn linked_records(registry: &Path) -> std::result::Result<Records, String> {
    let root = se_proc::NativeSourceRoot::open(registry).map_err(|cause| cause.to_string())?;
    let mut entries = std::fs::read_dir(registry).map_err(|cause| cause.to_string())?;
    let mut names = Vec::new();
    for entry in entries.by_ref().take(MAX_LISTED) {
        names.push(entry.map_err(|cause| cause.to_string())?.file_name());
    }
    let complete = entries.next().is_none();
    names.sort();
    let named = names
        .iter()
        .take(MAX_NAMED)
        .map(|name| {
            let name = name.to_string_lossy().into_owned();
            match linked_folder(&root, registry, &name) {
                // Only a folder known to be absent is reported gone.
                Some(folder) => match present(&folder) {
                    Ok(false) => Linked::Gone(folder),
                    Ok(true) | Err(_) => Linked::At(folder),
                },
                None => Linked::Unknown(name),
            }
        })
        .collect();
    Ok(Records {
        named,
        total: names.len(),
        complete,
    })
}

/// The worktree folder one record names: its `gitdir` without the final
/// `.git`. A relative one is relative to the record.
fn linked_folder(root: &se_proc::NativeSourceRoot, registry: &Path, name: &str) -> Option<PathBuf> {
    let mut file = root.open_relative(&format!("{name}/gitdir")).ok()??;
    let mut text = String::new();
    (&mut file)
        .take(GITDIR_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > GITDIR_BYTES {
        return None;
    }
    let link = registry
        .join(name)
        .join(text.trim_end_matches(['\r', '\n']));
    if link.file_name()? != ".git" {
        return None;
    }
    let mut folder = PathBuf::new();
    for part in link.parent()?.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir if !folder.pop() => return None,
            std::path::Component::ParentDir => {}
            other => folder.push(other),
        }
    }
    Some(folder)
}

fn clip(text: &str) -> String {
    terminal::preview_line(text, MAX_PATH_BYTES, "...")
}

fn shown(path: &Path) -> String {
    clip(&path.display().to_string())
}

/// The removal command, unless the path had to be escaped or shortened to be
/// shown: a pasted copy would then name another folder.
fn remove_command(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if shown(path) != text {
        return None;
    }
    let word = se_core::ops::AgentCommand::quoted_word(text)?;
    Some(format!("`se worktree remove {word}`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    /// The refusal's reason and next step for a repository whose worktree list
    /// holds `records`: each a name and its `gitdir` text, if it has one.
    fn refused(records: &[(&str, Option<String>)]) -> Result<(String, String)> {
        let failed = |cause: std::io::Error| error("test workspace", cause);
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let workspace = std::env::temp_dir().join(format!(
            "se-git-linked-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&workspace).map_err(failed)?;
        let owner = cleanup_directory::PrivateDirectory::for_case(workspace.clone());
        let found = (|| {
            let registry = workspace.join(".git").join("worktrees");
            std::fs::create_dir_all(&registry).map_err(failed)?;
            for (name, gitdir) in records {
                std::fs::create_dir(registry.join(name)).map_err(failed)?;
                if let Some(text) = gitdir {
                    std::fs::write(registry.join(name).join("gitdir"), text).map_err(failed)?;
                }
            }
            match roots(workspace.clone(), true) {
                Ok(_) => Err(error("test workspace", "git_write was authorized")),
                Err(refused) => match refused.body.detail() {
                    se_types::Detail::RepoInvalid(found) => {
                        Ok((found.reason.clone(), found.next_step.clone()))
                    }
                    other => Err(error("test workspace", other)),
                },
            }
        })();
        owner.finish(found)
    }

    /// A folder that exists on every platform, as a worktree's `gitdir`.
    fn existing() -> (String, String) {
        let folder = std::env::temp_dir();
        let link = folder.join(".git").display().to_string();
        let folder = folder.components().collect::<PathBuf>();
        (folder.display().to_string(), format!("{link}\n"))
    }

    #[test]
    fn a_leftover_worktree_is_named_with_its_removal_command() -> Check {
        let (folder, gitdir) = existing();
        let (reason, next) = refused(&[("tmp-helper", Some(gitdir))])?;
        assert!(reason.contains(&folder), "{reason}");
        let word = se_core::ops::AgentCommand::quoted_word(&folder).ok_or("a plain path")?;
        assert!(
            next.contains(&format!("se worktree remove {word}")),
            "{next}"
        );
        assert!(!next.contains("Restore access"), "{next}");
        Ok(())
    }

    #[test]
    fn several_worktrees_are_named_up_to_a_bound_and_then_counted() -> Check {
        let names: Vec<String> = (0..7).map(|at| format!("w{at}")).collect();
        let gone = |name: &String| {
            let folder = std::env::temp_dir().join(format!("se-no-such-worktree-{name}"));
            Some(folder.join(".git").display().to_string())
        };
        let records: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), gone(name)))
            .collect();
        let (reason, next) = refused(&records)?;
        assert!(
            reason.contains("se-no-such-worktree-w0 (folder gone)"),
            "{reason}"
        );
        assert!(reason.contains("se-no-such-worktree-w4"), "{reason}");
        assert!(!reason.contains("se-no-such-worktree-w5"), "{reason}");
        assert!(reason.ends_with("and 2 more"), "{reason}");
        assert!(next.contains("git worktree prune"), "{next}");
        assert!(next.contains("git worktree list"), "{next}");
        assert!(!next.contains("se worktree remove"), "{next}");
        Ok(())
    }

    #[test]
    fn a_hostile_path_is_escaped_and_never_offered_as_a_command() -> Check {
        let hostile = std::env::temp_dir().join("a\u{1b}[31m\u{202e}b");
        let gitdir = hostile.join(".git").display().to_string();
        let (reason, next) = refused(&[("hostile", Some(gitdir))])?;
        for text in [&reason, &next] {
            assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
        }
        assert!(reason.contains("[31m"), "{reason}");
        assert!(remove_command(&hostile).is_none());
        Ok(())
    }

    #[test]
    fn an_unreadable_record_is_named_and_points_to_git() -> Check {
        let long = Some("/x".repeat(GITDIR_BYTES as usize));
        let (reason, next) = refused(&[("missing", None), ("oversized", long)])?;
        assert!(reason.contains("missing (location unreadable)"), "{reason}");
        assert!(
            reason.contains("oversized (location unreadable)"),
            "{reason}"
        );
        assert!(next.contains("git worktree list"), "{next}");
        let (reason, next) = refused(&[])?;
        assert!(reason.contains("still there but empty"), "{reason}");
        assert!(next.contains("git worktree prune"), "{next}");
        Ok(())
    }

    #[test]
    fn permission_refuses_gitfile_shared_linked_and_missing_metadata()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let workspace =
            std::env::temp_dir().join(format!("se-git-profile-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&workspace)?;
        let _root_owner = cleanup_directory::PrivateDirectory::for_case(workspace.clone());
        let result = (|| -> std::result::Result<(), Box<dyn std::error::Error>> {
            assert_eq!(roots(workspace.clone(), false)?, vec![workspace.clone()]);
            assert!(roots(workspace.clone(), true).is_err());
            let metadata = workspace.join(".git");
            std::fs::write(&metadata, "gitdir: /another-agent/common/worktrees/seat\n")?;
            assert!(roots(workspace.clone(), true).is_err());
            std::fs::remove_file(&metadata)?;
            std::fs::create_dir(&metadata)?;
            let canonical = se_proc::canonicalize_path(&workspace)?;
            assert_eq!(
                roots(workspace.clone(), true)?,
                vec![canonical.clone(), canonical.join(".git")]
            );
            for marker in ["commondir", "worktrees"] {
                let path = metadata.join(marker);
                std::fs::write(&path, "shared")?;
                assert!(roots(workspace.clone(), true).is_err());
                std::fs::remove_file(path)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                std::fs::remove_dir(&metadata)?;
                symlink(&workspace, &metadata)?;
                assert!(roots(workspace.clone(), true).is_err());
                std::fs::remove_file(&metadata)?;
            }
            Ok(())
        })();
        _root_owner.finish(result)
    }
}
