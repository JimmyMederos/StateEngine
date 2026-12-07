//! Native observations cross into core policy here, without a caller-selected OS identity.
use se_core::admission::{AgentTreeCheck, OwnerObservations, authorize_file_owner};
use se_proc::{NativeOwner, ProcessRecord};
use se_store::{OwnerGuardInventory, ReadBudget, ReadStore, StateFiles};
use se_types::{Detail, Result, SeError, details};
use std::{num::NonZeroU32, time::Duration};

/// The protected pre-admission reader either yields every unresolved home-wide
/// record or refuses. Native decoding and the owner probe happen after it has
/// closed the read transaction; no Owner visibility is assumed to establish Owner.
pub fn inventory<R: ReadStore>(store: &R, files: &dyn StateFiles) -> Result<OwnerGuardInventory> {
    store
        .owner_guard(files, budget()?)
        .map_err(|error| se_core::store_error::store_error(&error))
}
pub(super) fn budget() -> Result<ReadBudget> {
    Ok(ReadBudget {
        page: se_types::PageRequest {
            after: None,
            limit: NonZeroU32::new(1000)
                .ok_or_else(|| SeError::invalid("owner inventory", "positive item budget"))?,
            max_bytes: NonZeroU32::new(2 * 1024 * 1024)
                .ok_or_else(|| SeError::invalid("owner inventory", "positive byte budget"))?,
        },
        deadline: Duration::from_secs(5),
    })
}

pub struct FileOwner {
    native: se_proc::OwnerObservation,
    observed: OwnerObservations,
    session_present: bool,
}
/// Decode the complete protected inventory before observing the caller. Every
/// unresolved decode/index failure refuses. A dead owner's unpublished C1
/// reservation remains in the store for startup reconciliation, without an
/// identified root to contribute to caller ancestry.
pub fn from_inventory(inventory: &OwnerGuardInventory) -> Result<FileOwner> {
    Ok(from_inventory_with_mode(inventory, se_host::OwnerInventoryMode::Strict)?.0)
}
pub fn from_inventory_with_mode(
    inventory: &OwnerGuardInventory,
    mode: se_host::OwnerInventoryMode,
) -> Result<(FileOwner, bool)> {
    let decoded = se_host::decode_owner_inventory_with_mode(inventory, mode)?;
    Ok((observe(&decoded.records)?, decoded.has_live_pending_custody))
}
impl FileOwner {
    /// Exact result of the complete-inventory native self-check, consumed by
    /// the host's sole presence attestation constructor. No CLI flag supplies it.
    pub fn native_observation(&self) -> &se_proc::OwnerObservation {
        &self.native
    }
    pub fn os_owner(&self) -> &str {
        &self.observed.os_owner
    }
    pub fn authorize(
        &self,
        operation: &str,
        expected_owner: &str,
        session_present: bool,
        human_only: bool,
    ) -> Result<()> {
        authorize_file_owner(
            operation,
            expected_owner,
            session_present || self.session_present,
            human_only,
            &self.observed,
        )
    }
}
/// Observe the caller for a home whose store is absent or unreadable. Provider
/// custody kept beside the store outlives it, so its roots still join the
/// ancestry check, and unreadable custody refuses as it does with a store.
pub fn without_store(home: &std::path::Path) -> Result<FileOwner> {
    let decoded = se_host::decode_auxiliary_custody(home, se_host::OwnerInventoryMode::Strict)?;
    observe(&decoded.records)
}
/// `records` must be the complete successful home-wide custody read, including
/// unresolved native records. A route with no readable store uses
/// [`without_store`]; [] alone serves only callers that read no state home's
/// custody, and endpoint absence never supplies it.
pub fn observe(records: &[ProcessRecord]) -> Result<FileOwner> {
    let observed = se_proc::observe_owner_self(records).map_err(|error| {
        se_core::scope::unreadable("native owner self-check", &error.to_string())
    })?;
    let owner = match observed.owner() {
        NativeOwner::Unix {
            real_uid,
            effective_uid,
        } => {
            if real_uid != effective_uid {
                return Err(SeError::new(Detail::OsUserMismatch(
                    details::OsUserMismatch {
                        expected: real_uid.to_string(),
                        actual: effective_uid.to_string(),
                    },
                )));
            }
            effective_uid.to_string()
        }
        NativeOwner::Windows { sid } => sid.clone(),
    };
    let agent_tree = agent_tree_check(observed.agent_trees());
    Ok(FileOwner {
        observed: OwnerObservations {
            os_owner: owner,
            agent_tree,
            stdin_console: observed.stdin_console(),
            stdout_console: observed.stdout_console(),
            provider_marker: observed.provider_marker_present(),
        },
        session_present: observed.session_present(),
        native: observed,
    })
}
/// The shared precedence (`AgentTreeRelation`): a witnessed match wins, and
/// a vanished persistent job alone is named so the refusal says how to recover.
fn agent_tree_check(trees: &[se_proc::AgentTreeMatch]) -> AgentTreeCheck {
    match se_proc::AgentTreeRelation::of(trees) {
        se_proc::AgentTreeRelation::Outside => AgentTreeCheck::Outside,
        se_proc::AgentTreeRelation::Witnessed(found) => AgentTreeCheck::Inside {
            record: format!("record {} ({:?})", found.record_index, found.basis),
        },
        se_proc::AgentTreeRelation::UnobservablePersistentJob(found) => {
            AgentTreeCheck::UnobservablePersistentJob {
                record: format!("record {}", found.record_index),
            }
        }
    }
}
