//! Who calls a function, what it calls, and how one function reaches another:
//! the functions met and the calls between them, each with its evidence.
use super::{AtlasTarget, QueryBudget, RelativePath, SymbolKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// With both ends, the ways from one to the other; with one, everything
/// around it within `depth` calls. Zero depth means the default.
#[derive(Clone, Debug)]
pub struct TraceQuery {
    pub from: Option<AtlasTarget>,
    pub to: Option<AtlasTarget>,
    pub depth: u8,
    pub budget: QueryBudget,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Trace {
    /// Where the calls start; absent when asked who calls `to`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<TraceEnd>,
    /// Where they end; absent when asked what `from` calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<TraceEnd>,
    /// Every function met; the other fields count into this list from zero.
    pub places: Vec<TracePlace>,
    pub calls: Vec<TraceCall>,
    /// Set when both ends were given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ways: Option<TraceWays>,
    /// Calls followed from the one end given.
    pub depth: u8,
    /// Calls left out to fit the answer's limits.
    pub omitted_calls: u64,
    /// Places in the code that use a searched name on a value whose type is
    /// not written nearby, where too many types have such a method to say.
    pub unclear_uses: u64,
    /// Different names called that nothing in the index declares.
    pub outside_names: u64,
    pub files_read: u64,
    /// Files that hold a searched name but whose calls the index cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unparsed: Option<TraceUnparsed>,
    /// Set when asked who calls one function: whether every file that may was
    /// read. The coverage says how many lines are not tied to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_read: Option<bool>,
    /// Nothing was cut, unread, unclear or left unfollowed.
    pub complete: bool,
}

/// Files the index keeps no declarations of: minified, or past what is
/// parsed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TraceUnparsed {
    pub files: u64,
    pub first: RelativePath,
}

/// One end of the question.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TraceEnd {
    /// What it resolved to: a function, a type or a file.
    pub name: String,
    /// The functions it stands for.
    pub places: Vec<u32>,
    /// Further ones left out to fit the answer's limits.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted: u32,
    /// Separate declarations that share the name.
    pub declarations: u32,
}

fn is_zero(count: &u32) -> bool {
    *count == 0
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TracePlace {
    pub path: RelativePath,
    /// `Type::name` for a method; the file's name for code outside any
    /// function.
    pub name: String,
    /// Absent for code outside any function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<SymbolKind>,
    /// First and last line, one-based.
    pub lines: (u32, u32),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<TraceRole>,
    /// Calls between it and the function asked about.
    pub level: u32,
    /// Its own callers or calls were not looked for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unfollowed: bool,
}

/// Why a function can run with no caller in the repository.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceRole {
    /// The program starts here.
    Main,
    Test,
    /// An attribute or decorator registers it; as written.
    Registered(String),
    /// It implements a trait or interface declared outside the repository.
    Implements(String),
    Exported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TraceCall {
    pub from: u32,
    pub to: u32,
    /// The first line that calls it, in the caller's file.
    pub line: u32,
    pub text: String,
    pub link: TraceLink,
    /// Scope, import or the receiver's written type settles it, or no other
    /// type here has such a method. Otherwise it is one possibility: several
    /// declarations fit, or a trait or base class stands between.
    pub certain: bool,
    /// Declarations the name could mean there.
    pub choices: u32,
    /// Further places in the same caller that call it.
    pub more: u32,
}

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TraceLink {
    Calls,
    /// Renders it as a component.
    Renders,
    /// Hands it to something that may call it.
    Passes,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceWays {
    /// Each way as calls in order, shortest first.
    Found(Vec<Vec<u32>>),
    None(TraceGap),
}

/// How far the search for a way looked before it ended.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TraceGap {
    pub from: TraceLooked,
    pub to: TraceLooked,
    /// A way in the other direction, when there is one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reversed: Vec<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TraceLooked {
    pub depth: u32,
    pub places: u32,
    /// Every call from or to this end was followed until none was left.
    pub whole: bool,
}
