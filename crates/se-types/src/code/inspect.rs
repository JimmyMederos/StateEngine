//! The edit-ready head of an inspect answer and the changed-path scope of an
//! impact-of-diff answer.
use super::{HitBody, RelativePath, SymbolKind};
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
    },
}

/// One definition: where it is, its declared signature, and its source when
/// asked for, read live through the index's source custody.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct InspectDefinition {
    pub candidate: InspectCandidate,
    /// The first lines of the definition; `complete` is false when cut short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<HitBody>,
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
}

/// The paths a diff changed, as impact read them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DiffScope {
    /// The revision the working tree was compared with.
    pub base: String,
    /// Changed paths whose impact the answer combines, as many as fit.
    pub paths: Vec<RelativePath>,
    /// More changed paths exist than are listed; past the read cap their
    /// impact is missing and the answer is incomplete.
    pub more: bool,
}
