//! Public receipt values shared by CLI, IPC and linked consumers. No effects or authority.
use crate::{EventId, IdempotencyKey, Provider};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub const ACP_NO_SANDBOX_NOTICE: &str = "StateEngine answers protocol permission requests using the saved preset, but adds no OS execution sandbox; any OS sandboxing belongs to the selected harness.";
/// Exact reason recorded when an ACP session lost its live stdio connection on host crash or reboot.
pub const ACP_LIVE_SOURCE_UNAVAILABLE: &str =
    "original live protocol source unavailable; retain its incomplete capture";
const ACP_LIVE_SOURCE_UNAVAILABLE_CAUSE: &str = "Cannot read ACP capture: original live protocol source unavailable; retain its incomplete capture";
const ACP_LIVE_SOURCE_UNAVAILABLE_CAUSE_LEGACY: &str = "Cannot read ACP capture: \"original live protocol source unavailable; retain its incomplete capture\"";

/// True only when an ACP session recorded `CaptureFailed` strictly because the
/// host lost the live protocol connection after a witnessed exit (crash or reboot),
/// never for an interrupted live prompt, release, or protocol failure.
pub fn is_acp_live_source_unavailable(code: crate::Code, cause: &str) -> bool {
    code == crate::Code::SourceUnreadable
        && matches!(
            cause,
            ACP_LIVE_SOURCE_UNAVAILABLE_CAUSE | ACP_LIVE_SOURCE_UNAVAILABLE_CAUSE_LEGACY
        )
}

/// True only for the terminal settlement marker emitted at the end of a
/// completed ACP turn (`Binding::items`), never for mid-turn `active_items` or
/// `interrupted_items` flushes.
pub fn is_acp_completed_turn_vendor(vendor_ref: &str) -> bool {
    vendor_ref
        .strip_prefix("se.notice.v1/acp/")
        .and_then(|rest| rest.strip_suffix("/completed"))
        .is_some_and(|hash| hash.len() == 64 && crate::is_lower_hex(hash))
}
mod agent;
pub use agent::*;

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Named<I> {
    pub id: I,
    pub name: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum Writer {
    Direct,
    Host { host_generation: String },
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CommitState {
    Committed,
    Replayed,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ActorRef {
    pub kind: String,
    pub id: String,
    pub name: String,
}
/// Immutable original commit fields. A replay retains these values and changes
/// only state; transient measurements remain in core's outer diagnostics.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct WriteReceipt {
    pub state: CommitState,
    pub event_id: EventId,
    pub recorded_at: String,
    pub idempotency_key: IdempotencyKey,
    pub writer: Writer,
}
/// A disclosed mistake/drift guard result, never authority supplied by wire data.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptAuthority {
    pub guard: Option<ReceiptGuard>,
    pub limit: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, JsonSchema)]
pub enum ReceiptGuard {
    #[serde(rename = "owner-terminal-outside-agent-tree")]
    OwnerTerminalOutsideAgentTree,
}
