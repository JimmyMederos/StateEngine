//! What of a project the code index holds, file by file, set against a count
//! that does not come from the index itself.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Why files are not in the index in full, or are listed apart.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CoverageGap {
    /// Belongs here, but the index does not list it.
    NotIndexed,
    /// In the index, but no longer belongs here. Not counted under `files`.
    LeftOver,
    /// Only part of its text can be searched.
    Cut,
    /// Has unbroken runs of text too long to be searched whole.
    LongWords,
    /// Kept from being opened by the private-file rules.
    Private,
    /// Has a name Atlas cannot carry on every platform.
    Unnameable,
    /// A folder that could not be listed.
    Unreadable,
    /// A folder nested too deeply to enter.
    TooDeep,
    /// Below an ignore file too large to read.
    RulesTooLarge,
    /// Left out by the user's `.atlasignore`.
    AtlasIgnored,
    /// Searchable in full, without a list of its symbols.
    NoOutline,
    /// Not text: found by its path.
    Binary,
    /// A link: found by its path and never followed.
    Link,
    /// Tracked by Git but not in the folder now.
    Missing,
    /// A submodule that is not checked out.
    Submodule,
    /// Another worktree of the same repository, which has its own index.
    Worktree,
    /// Private and ignored by Git.
    PrivateIgnored,
    /// Untracked dependency or build output.
    BuildOutput,
    GitIgnored,
    /// A socket, pipe or device.
    Special,
}

impl CoverageGap {
    /// Whether such a file or folder keeps a project from being indexed in
    /// full. The others hold nothing more to index, or do not belong.
    pub fn is_gap(self) -> bool {
        self < Self::AtlasIgnored
    }

    /// Whether a rule keeps such files out of the index. No other answer
    /// names them, so a paired machine learns only how many there are.
    pub fn is_kept_out(self) -> bool {
        matches!(
            self,
            Self::LeftOver
                | Self::Private
                | Self::PrivateIgnored
                | Self::AtlasIgnored
                | Self::GitIgnored
                | Self::BuildOutput
                | Self::Worktree
        )
    }
}

/// A project's index against an independent count of its files.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RepoCoverage {
    /// Files that belong: all Git tracks here and all it would not ignore,
    /// or every file outside build output when there is no repository.
    pub files: u64,
    /// Those the index holds in full: every word of a text file, the path of
    /// a binary file or link.
    pub indexed: u64,
    /// Every file is indexed in full and no other is, and nothing kept that
    /// from being checked. Never set on a guess.
    pub full: bool,
    /// The files were also counted from Git's own list.
    pub checked_with_git: bool,
    /// What kept the count from being certain.
    pub notes: Vec<String>,
    /// Gaps first.
    pub groups: Vec<CoverageGroup>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CoverageGroup {
    pub why: CoverageGap,
    /// Files counted under `files` that this group holds.
    pub files: u64,
    /// Files, and folders left out whole (ending in `/`), in path order.
    pub names: Vec<CoverageName>,
    /// Names left out of `names`.
    pub more: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CoverageName {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Bytes from the start whose words are indexed, when not all are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indexed_bytes: Option<u64>,
}

impl RepoCoverage {
    /// Count the names of every group `hide` picks instead of listing them.
    pub fn withhold_names(&mut self, hide: impl Fn(CoverageGap) -> bool) {
        for group in self.groups.iter_mut().filter(|group| hide(group.why)) {
            group.more = group.more.saturating_add(group.names.len() as u64);
            group.names.clear();
        }
    }

    /// Keep at most `gaps` names of each gap and `others` of the rest,
    /// counting those dropped.
    pub fn keep_names(&mut self, gaps: usize, others: usize) {
        for group in &mut self.groups {
            let keep = if group.why.is_gap() { gaps } else { others };
            let dropped = group.names.len().saturating_sub(keep);
            group.names.truncate(keep);
            group.more = group.more.saturating_add(dropped as u64);
        }
    }
}
