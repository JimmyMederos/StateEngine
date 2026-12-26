//! A compact first-turn orientation: what is unfinished, where things live in
//! the indexed tree, and which assignments the agent already holds.
use crate::EventId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A deterministic map of the indexed tree, read from the index alone.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RepoMap {
    /// Files in the index, tests included.
    pub files: u64,
    /// The index matched the working tree when the map was read; false while
    /// it is building, catching up, or has stale files.
    pub current: bool,
    /// `[area, files]`, largest first, without tests or generated files.
    pub areas: Vec<(String, u64)>,
    /// The files most other files import.
    pub hubs: Vec<RepoHub>,
    /// False when areas or hubs were left out by count or byte budget.
    pub complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RepoHub {
    pub path: String,
    /// Distinct indexed files importing this one.
    pub importers: u64,
    /// Its first top-level declarations, in file order.
    pub declarations: Vec<String>,
}

/// An open assignment the agent holds, as the store tracks it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AssignmentLink {
    pub id: EventId,
    /// `open`, `working` or `blocked`.
    pub state: String,
    /// The request's first line; absent when it was erased or unreadable,
    /// which `assignment list` reports in full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

/// Where an agent that comes back takes up its work: what the working tree
/// holds that no commit has, and what else was edited beside it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OpenWork {
    /// How many files differ from the last commit; `None` when Git named
    /// only some of them.
    pub changed: Option<u64>,
    /// Those files, latest edit first.
    pub uncommitted: Vec<EditedFile>,
    /// Lines that still say a name those edits renamed, moved or removed.
    pub leftovers: Vec<LeftoverLine>,
    /// Further files edited in the last day, latest first.
    pub also_edited: Vec<EditedFile>,
    /// Files and lines there are beyond those listed; `None` when some were
    /// not looked at.
    pub more: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EditedFile {
    pub path: String,
    /// The agent whose edit it was, when StateEngine saw who made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// How long ago the index saw its latest edit; absent when it saw none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes_ago: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LeftoverLine {
    pub name: String,
    /// What the name became, when it was renamed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    pub path: String,
    pub line: u32,
}

impl OpenWork {
    /// Leave one entry out, the least needed first. False when none is left.
    pub fn shorten(&mut self) -> bool {
        let cut = self.also_edited.pop().is_some()
            || self.uncommitted.len() > 3 && self.uncommitted.pop().is_some()
            || self.leftovers.pop().is_some()
            || self.uncommitted.pop().is_some();
        if cut {
            self.more = self.more.map(|more| more + 1);
        }
        cut
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Orientation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map: Option<RepoMap>,
    /// Why `map` is absent: the index is not ready, or the map missed its
    /// time or byte budget. Never set together with `map`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub map_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work: Option<OpenWork>,
    /// Why `work` is absent, so that nobody takes it for finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_note: Option<String>,
    pub assignments: Vec<AssignmentLink>,
    /// More open assignments exist than are listed, or the list was cut short.
    pub more_assignments: bool,
}
