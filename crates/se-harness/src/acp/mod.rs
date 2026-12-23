//! ACP v1 client transport. The coordinator retains native process ownership;
//! protocol replies cannot prove process exit or durable input acceptance.
pub(crate) mod client;
mod config_options;
mod connection;
mod offer;
pub(crate) mod permission;
pub(crate) use permission::sanitize_summary;
mod correlate;
pub(crate) use permission::per_launch_server_name;
pub(crate) mod session;
pub(crate) mod turn;
mod wire;
pub(crate) use wire::is_auth_failure;

pub(crate) use connection::until;
pub use connection::{Connection, Diagnostics, Incoming, Message};
pub use offer::OfferFailure;
pub use permission::{
    PermissionOption, PermissionPolicy, PermissionRefusal, PermissionView, ServerMatchMode,
    WorkspaceAccess, WorkspaceCheck, describe_refused_tool, describe_tool_call,
};
pub use session::{Observation, OpenAuth, OpenRequest, Session};
pub use turn::{
    AUTONOMOUS_REQUEST_BASE, ActiveProgress, CapturedMessage, CompletedTurn, ProvisionalText,
    TurnItem, TurnNote, TurnNoteKind,
};
pub use wire::PromptErrorState;

pub use crate::network_env::{NETWORK_ENVIRONMENT, network_environment};

/// Count the exact frame used by a successful prompt offer, including its newline.
pub fn prompt_frame_bytes(id: u64, conversation: &str, text: &str) -> se_types::Result<u64> {
    connection::request_frame(
        id,
        "session/prompt",
        serde_json::json!({"sessionId":conversation,"prompt":[{"type":"text","text":text}]}),
    )
    .map(|bytes| bytes.len() as u64)
}

fn failure(subject: &str, reason: impl std::fmt::Display) -> se_types::SeError {
    se_core::scope::unreadable(subject, &reason.to_string())
}

pub(super) fn valid_id(id: &str) -> se_types::Result<&str> {
    if id.is_empty() || id.len() > 512 {
        Err(failure(
            "ACP session",
            "bounded conversation identity required",
        ))
    } else {
        Ok(id)
    }
}
