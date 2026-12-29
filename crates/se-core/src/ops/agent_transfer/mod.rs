//! Carrying one saved agent between data homes: `agent.export` writes what
//! its Owner may take away, `agent.import` recreates it elsewhere, and
//! `agent.move` closes the original so the two copies never both run.
pub mod bundle;
mod export;
mod gather;
mod import;
mod recreate;
mod relocate;
pub(crate) use export::moved;
pub use export::read as export;
pub use import::{AgentImportThen, committed as import_committed, plan as plan_import};
pub use relocate::{
    AgentMoveThen, already_moved, committed as move_committed, plan as plan_move, require_movable,
};
pub(crate) use relocate::{closed_refusal, refuse_moved, refuse_moved_write};

use super::inputs::{Validate, bounded, name};
use schemars::JsonSchema;
use se_types::{AgentId, Cursor, IdempotencyKey, Named, ProjectId, Result, SeError, WriteReceipt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// Read one saved agent's settings, note and conversations as a bundle.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentExport {
    /// The saved agent's exact ID or registered name.
    pub agent: String,
    /// The new file the owner's own command writes; never sent to a host.
    #[serde(skip)]
    #[schemars(skip)]
    pub output: Option<PathBuf>,
}
impl Validate for AgentExport {
    fn validate(&self) -> Result<()> {
        bounded("agent selector", &self.agent, 128, false)
    }
}

/// Close a saved agent here after its bundle was written, recording where it
/// went. Its history stays readable; it never launches or changes here again.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentMove {
    /// The saved agent's exact ID or registered name.
    pub agent: String,
    /// The owner's own label for the home it goes to, shown wherever this
    /// agent is inspected.
    pub to: String,
    /// The `through` of the export this move is based on. The move refuses
    /// when the agent changed after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<Cursor>,
    pub idempotency_key: IdempotencyKey,
    /// The new file the owner's own command writes; never sent to a host.
    #[serde(skip)]
    #[schemars(skip)]
    pub output: Option<PathBuf>,
}
impl Validate for AgentMove {
    fn validate(&self) -> Result<()> {
        bounded("agent selector", &self.agent, 128, false)?;
        if !se_store::valid_move_target(&self.to) {
            return Err(SeError::invalid(
                "--move-to",
                "one line of 1 to 256 bytes naming the home this agent goes to",
            ));
        }
        Ok(())
    }
}

/// Recreate an exported agent in this project, with a new ID.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentImport {
    /// The bundle `agent.export` returned. The CLI reads it from its file.
    #[serde(default)]
    pub bundle: Value,
    /// Register the agent under this name instead of the bundle's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Save this named permission profile instead of the bundle's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub idempotency_key: IdempotencyKey,
    /// The file the owner named, `-` for standard input; never sent to a host.
    #[serde(skip)]
    #[schemars(skip)]
    pub source: Option<PathBuf>,
}
impl AgentImport {
    /// The named permission profile this import would save, which decides
    /// whether the Owner must confirm it at a terminal. It is read the one way
    /// the import itself reads it, so the two cannot disagree.
    pub fn saved_profile(&self) -> Result<String> {
        match &self.profile {
            Some(profile) => Ok(profile.clone()),
            None => Ok(bundle::parse(&self.bundle)?.0.agent.profile),
        }
    }
}
impl Validate for AgentImport {
    fn validate(&self) -> Result<()> {
        if let Some(value) = &self.name {
            name("--name", value)?;
        }
        if let Some(value) = &self.profile {
            bounded("--profile", value, 64, false)?;
        }
        if self.source.is_some() {
            // The command that names a file has yet to read the bundle from it.
            return Ok(());
        }
        bundle::parse(&self.bundle).map(|_| ())
    }
}

/// Turns the source home holds that a bundle does not, by why.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OmittedTurns {
    /// Older than the newest history that fits one bundle.
    #[serde(default)]
    pub older: u64,
    /// Too large on their own.
    #[serde(default)]
    pub oversized: u64,
    /// Erased with `se forget`, so there is no text to carry.
    #[serde(default)]
    pub erased: u64,
    /// Unreadable in the source home.
    #[serde(default)]
    pub unreadable: u64,
}
impl OmittedTurns {
    pub fn total(&self) -> u64 {
        self.older
            .saturating_add(self.oversized)
            .saturating_add(self.erased)
            .saturating_add(self.unreadable)
    }
}

/// Where and when an agent was moved to another home.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentMovedView {
    /// The owner's own label for that home.
    pub to: String,
    pub moved_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentExportOutput {
    pub agent: Named<AgentId>,
    pub bundle_schema: String,
    /// Size and digest of the bundle file, final newline included.
    pub bytes: u64,
    pub sha256: String,
    /// The newest change to this agent that this copy holds.
    pub through: Cursor,
    pub sessions: u64,
    pub turns: u64,
    pub omitted: OmittedTurns,
    /// Texts that held something shaped like a credential, which was removed.
    pub redacted: u64,
    pub working_note: bool,
    /// Set when this agent was already moved to another home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved: Option<AgentMovedView>,
    pub warnings: Vec<String>,
    /// The file this command wrote, in place of `bundle`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentMoveOutput {
    pub commit: WriteReceipt,
    pub agent: Named<AgentId>,
    pub to: String,
    pub moved_at: String,
    /// The bundle written for this move; absent when the request had already
    /// committed and no file was written again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<Box<AgentExportOutput>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportOutcome {
    Imported,
    /// This request had already committed; the agent is the one it created.
    Existing,
}

/// Something the bundle holds that this home did not keep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnsupportedField {
    /// Where it is in the bundle, with list positions left out.
    pub path: String,
    pub reason: String,
    pub count: u64,
}

/// Where an imported agent came from, as its bundle says.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ImportSource {
    pub project_id: String,
    pub project: String,
    pub agent_id: String,
    pub exported_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct AgentImportOutput {
    pub commit: WriteReceipt,
    pub outcome: ImportOutcome,
    pub project: Named<ProjectId>,
    pub agent: super::AgentReceiptValue,
    pub external: bool,
    pub can_create: bool,
    pub source: ImportSource,
    pub sessions: u64,
    pub turns: u64,
    /// Turns the source home held that its bundle already left out.
    pub omitted: OmittedTurns,
    pub working_note: bool,
    /// Everything in the bundle that was not kept. Empty means all of it was.
    pub unsupported: Vec<UnsupportedField>,
    /// What this home still needs, or handles differently, for this agent.
    pub warnings: Vec<String>,
    pub process_started: super::NoProcessStarted,
}

/// Only the Owner carries agents between homes, and only repository
/// projects' agents: the Chief of Staff belongs to its own home.
fn admit<R: se_store::Snapshot>(op: &str, cx: &mut crate::commit::Cx<'_, R>) -> Result<()> {
    crate::dispatch::admitted(cx)?;
    if !matches!(cx.admission.actor, se_store::Actor::Human(_)) {
        return Err(SeError::new(se_types::Detail::OwnerRequired(
            se_types::details::OwnerRequired { op: op.into() },
        )));
    }
    let coordination = cx
        .read
        .coordination_home_owner()
        .map_err(|error| crate::store_error::store_error(&error))?;
    if coordination.is_some() {
        return Err(SeError::invalid(
            "project",
            "a repository project, not the Chief of Staff's coordination home. Select a repository project with --project",
        ));
    }
    Ok(())
}

/// Refuses `op` in a store older versions of StateEngine still open: they
/// could not read what it writes.
fn require_schema<R: se_store::Snapshot>(op: &str, read: &R) -> Result<()> {
    if read.info().schema_version >= se_store::AGENT_TRANSFER_SCHEMA {
        return Ok(());
    }
    Err(conflict(
        op,
        "this home's store is from an earlier version of StateEngine".into(),
        "Run `se up` once to upgrade it, then retry.".into(),
    ))
}

/// A refusal that names what is in the way; nothing was written.
fn conflict(op: &str, reason: String, next_step: String) -> SeError {
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: op.into(),
            reason,
            next_step,
            stop_conflict: None,
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// An agent's registered name as one argument of a command to paste. Names
/// hold no character that needs more than quotes.
pub fn argument(name: &str) -> String {
    if name.contains(' ') {
        format!("\"{name}\"")
    } else {
        name.into()
    }
}

/// `count` of a thing, spelled for a person.
fn counted(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}
