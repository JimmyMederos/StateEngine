//! The edit-ready head of an inspect answer, what an impact-of-diff answer
//! read as changed, and the files Git history changed with an impact target.
use super::{HitBody, RelativePath, SymbolKind};
use crate::AgentId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One inspect section, to page it alone with its own cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InspectSection {
    Outline,
    Refs,
    Impact,
    Changes,
}

impl InspectSection {
    pub const ALL: [Self; 4] = [Self::Outline, Self::Refs, Self::Impact, Self::Changes];
    pub fn name(self) -> &'static str {
        match self {
            Self::Outline => "outline",
            Self::Refs => "refs",
            Self::Impact => "impact",
            Self::Changes => "changes",
        }
    }
}

/// What a symbol target resolved to: its one definition, or the
/// definitions to choose between.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum InspectFocus {
    Definition(Box<InspectDefinition>),
    Candidates {
        items: Vec<InspectCandidate>,
        /// The name has more definitions than the index lists.
        capped: bool,
        /// Fields and enum values of the name, which are no definitions to
        /// choose from and stay out of `items`.
        #[serde(default, skip_serializing_if = "is_zero")]
        members: u32,
    },
}

/// One definition: where it is, its declared signature, and its source when
/// asked for, read live through the index's source custody.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct InspectDefinition {
    pub candidate: InspectCandidate,
    /// The first lines of the definition; `complete` is false when cut short.
    /// A field or enum value shows the lines of its type around it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<HitBody>,
    /// What else bears the name: fields and enum values, and for one of those
    /// the declarations too. The first few of `also_total`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<InspectCandidate>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub also_total: u32,
}

fn is_zero(count: &u32) -> bool {
    *count == 0
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct InspectCandidate {
    pub name: String,
    pub kind: Option<SymbolKind>,
    pub path: RelativePath,
    /// First and last line, one-based.
    pub lines: (u32, u32),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// The type, impl or module that holds it, to tell same-named ones apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Lines found to use this definition, when a list of same-named ones
    /// could be told apart by them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<UseCount>,
    /// Where a type is reopened to add to it, its `impl` blocks or
    /// extensions: as many as fit, in its own file first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<TypeBlock>,
    /// Blocks of this type past those listed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more_blocks: u32,
    /// This entry is such a block itself, listed alone for this reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apart: Option<BlockApart>,
}

/// One `impl` block or extension of a type.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TypeBlock {
    pub path: RelativePath,
    /// First and last line, one-based.
    pub lines: (u32, u32),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

/// Why a block is not listed under a type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockApart {
    /// None of the types listed is its own.
    DeclaredElsewhere,
    /// It could belong to more than one type, or to one not listed.
    Unclear,
}

/// How many lines use something.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UseCount {
    pub lines: u32,
    /// Not every file was read, so there may be more.
    pub at_least: bool,
}

/// The paths a diff changed, as impact read them.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DiffScope {
    /// The revision the working tree was compared with.
    pub base: String,
    /// Changed paths whose impact the answer combines, as many as fit.
    pub paths: Vec<RelativePath>,
    /// More changed paths, or symbols in them, exist than are listed; past the
    /// read cap a path's impact is missing and the answer is incomplete.
    pub more: bool,
    /// The symbols the changed lines touch: only their reach is listed. A
    /// changed path with no entry here or in `removed` was read as a whole
    /// file, because a line outside every symbol changed or it has no lines
    /// to compare.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<InspectCandidate>,
    /// Symbols the base revision had in a changed file that are now gone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<RemovedSymbol>,
    /// What the diff renamed, moved, removed or declared differently, and
    /// every line that still uses it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<ChangedName>,
    /// More names changed than `names` could check.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub more_names: bool,
    /// Changed files that are tests or hold a changed test: run them too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_tests: Vec<RelativePath>,
    /// Other agents' latest witnessed edits of the changed files and of the
    /// callers and tests listed, newest first, as many as fit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edits: Vec<RecentEditor>,
}

/// A symbol deleted or renamed since the diff's base revision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RemovedSymbol {
    pub path: RelativePath,
    pub name: String,
    /// Another indexed file still holds the name; `names` says where.
    pub named_elsewhere: bool,
}

/// One declaration a diff changed for its users, and what still uses it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ChangedName {
    /// The file that declared it at the diff's base revision.
    pub path: RelativePath,
    pub name: String,
    pub kind: Option<SymbolKind>,
    /// The type that holds it, for an enum value, field or method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub change: NameChange,
    /// The lines that still use it, code first; as many as fit.
    pub uses: Vec<NameUse>,
    /// Every line found in code, listed or not, and in how many files.
    pub code: UseTotal,
    /// The same for comments, strings, docs and configuration.
    pub text: UseTotal,
    /// Lines holding the same word that name something else declared
    /// elsewhere, or that could: counted, never listed.
    #[serde(default)]
    pub others: UseTotal,
    /// Lines that only import a name declared differently: counted, never
    /// listed, like its `text`. A lost name's imports are among its uses.
    #[serde(default)]
    pub imports: UseTotal,
    /// Not every file was read to count the lines left out, so there may be
    /// more of them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub counts_cut: bool,
    /// Every indexed file that may hold the name was read whole.
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UseTotal {
    pub lines: u32,
    pub files: u32,
}

/// What a diff did to one declaration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NameChange {
    Removed,
    /// The likely new name: the declaration that replaced it reads the same.
    Renamed {
        to: String,
        path: RelativePath,
        line: u32,
    },
    /// The same name is now declared in another changed file.
    Moved {
        path: RelativePath,
        line: u32,
    },
    /// Same name and place, but another signature or value.
    Redeclared {
        line: u32,
        was: String,
        now: String,
    },
}

/// One line that uses a changed name.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NameUse {
    pub path: RelativePath,
    pub line: u32,
    pub text: String,
    /// The function or type the line sits in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing: Option<String>,
    pub place: UsePlace,
    /// Further lines of this file that say the name, counted but not listed:
    /// a data file lists a couple.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub more_in_file: u32,
}

/// Where on its line a name stands.
#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum UsePlace {
    Code,
    Comment,
    String,
    Docs,
    Config,
}

/// One agent's latest edit of a file, as StateEngine witnessed it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecentEditor {
    pub path: RelativePath,
    pub agent: AgentId,
    pub name: String,
    pub observed_unix_ms: i64,
}

/// Files recent commits changed together with an impact target. A habit read
/// from Git history: never a dependency, and never a covering test.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CoChanged {
    /// The strongest few that the answer does not already list, as many as fit.
    pub files: Vec<CoChange>,
    /// Commits the counts come from, merges and bulk changes left out; zero
    /// when there is no Git history to read.
    pub history_commits: u32,
    /// All recent history has been read; false while the background read runs
    /// or when part of it could not be read.
    pub history_complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CoChange {
    pub path: RelativePath,
    /// Commits that changed it together with a target.
    pub commits: u32,
}
