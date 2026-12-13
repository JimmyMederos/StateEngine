//! The Chief of Staff: one agent in the data home's rootless coordination
//! home that acts on Owner-attached projects, one project admission at a time.
use se_types::{AgentId, ProjectId};

/// The Chief of Staff acting from its coordination home. It is never a
/// principal of the project it acts on; the store checks the attachment in
/// the same transaction as every write and read.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ChiefRef {
    pub home: ProjectId,
    pub agent: AgentId,
}

/// Result of checking whether a project mail selector targets the attached
/// Chief of Staff. Non-owner snapshots never probe the Chief's private display
/// name or ID in the coordination home.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttachedChiefMatch {
    /// The selector did not match an attached Chief of Staff.
    NoMatch { attached: bool },
    /// The selector aimed at the attached Chief of Staff. `owner_target` is
    /// populated only for an Owner snapshot so the refusal can name the exact
    /// coordination-home mail command.
    Matched {
        owner_target: Option<(ProjectId, String)>,
    },
}

/// Whether the Owner currently grants the Chief of Staff one project.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentState {
    Attached,
    Revoked,
}

/// The designated Chief of Staff agent and its saved name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChiefAgent {
    pub agent: AgentId,
    pub name: String,
    /// The provider in its saved profile; absent when it has no profile.
    pub provider: Option<crate::contract::Provider>,
}

/// The data home's coordination home, as the Owner reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoordinationHome {
    pub project: ProjectId,
    pub name: String,
    pub chief: Option<ChiefAgent>,
    pub revision: crate::contract::Revision,
    /// The event that created the home, and when the store recorded it.
    pub created: se_types::EventId,
    pub created_at_us: i64,
    /// The request key of the write that created the home, so a retry of
    /// that same request can be recognised and replayed.
    pub created_key: Option<se_types::IdempotencyKey>,
}

/// One project's attachment row; revoked rows keep their revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attachment {
    pub project: ProjectId,
    pub state: AttachmentState,
    pub revision: crate::contract::Revision,
}

/// Every coordination fact the Owner may read. `home` is absent until the
/// Owner runs `se chief init`; attachments are ordered by project ID.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Coordination {
    pub home: Option<CoordinationHome>,
    pub attachments: Vec<Attachment>,
}

/// The designated Chief of Staff and the projects attached to it right now,
/// readable by the Owner and by that Chief of Staff from its home.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChiefTargets {
    pub chief: ChiefRef,
    pub name: String,
    /// Attached, active projects ordered by project ID.
    pub attached: Vec<ProjectId>,
}

/// The project captain as a Chief of Staff rollup reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollupCaptain {
    pub agent: AgentId,
    pub name: String,
    /// Its active session, when it has one.
    pub session: Option<se_types::SessionId>,
}

/// One open, working or blocked assignment, without its request text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollupAssignment {
    pub id: se_types::EventId,
    pub state: crate::contract::assignment::AssignmentState,
    pub assignee: AgentId,
    pub assignee_name: String,
}

/// Coordination facts for one attached project: never private mail,
/// transcripts or capture sources.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectRollup {
    pub captain: Option<RollupCaptain>,
    pub open: u64,
    pub working: u64,
    pub blocked: u64,
    /// The oldest blocked, then working, then open assignments, bounded;
    /// the counts above stay exact.
    pub assignments: Vec<RollupAssignment>,
    /// Unread mail addressed to the Chief of Staff in this project.
    pub unread_for_chief: u64,
}
