//! Native Pi RPC (`pi --mode rpc`) stdio transport, session state machine, and
//! ephemeral per-launch permission/MCP guard extension.
mod connection;
mod events;
mod extension;
mod permission;
mod session;
mod state;
mod turn;
mod wire;

pub use connection::{Connection, Incoming, Message};
pub use extension::{
    PI_GUARD_FILENAME, append_invocation_args, append_request_args, guard_command,
    guard_extension_plan, guard_tag, mcp_server_name, normalize_thinking_level,
    prepare_sessions_dir, sessions_directory, validate_session_id,
};
pub use session::{OpenRequest, Session, open_for_harness, retain_for_harness};
pub use state::SessionConfig;
pub use wire::prompt_frame_bytes;

pub(crate) const PI_AUTH_REMEDY: &str = "Sign in to Pi by running `pi` and `/login` in your own terminal, or set ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY, XAI_API_KEY, or another provider key forwarded in [harnesses.pi].environment and restart the host, then retry launch.";

pub(crate) fn failure(subject: &str, reason: impl std::fmt::Display) -> se_types::SeError {
    se_core::scope::unreadable(subject, &reason.to_string())
}

pub(crate) fn auth_failure(subject: &str, reason: impl std::fmt::Display) -> se_types::SeError {
    let mut err = failure(subject, reason);
    err.body = err.body.with_remedy(se_types::Remedy {
        text: PI_AUTH_REMEDY.into(),
        command: Some(se_types::Cmd::Manual),
    });
    err
}

pub(super) async fn wait_until<T>(
    deadline: tokio::time::Instant,
    future: impl std::future::Future<Output = T>,
    subject: &str,
    timeout_msg: &str,
) -> se_types::Result<T> {
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| failure(subject, timeout_msg))
}
