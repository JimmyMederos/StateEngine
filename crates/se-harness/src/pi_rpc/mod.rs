//! Native Pi RPC (`pi --mode rpc`) stdio transport, session state machine, and
//! ephemeral per-launch permission/MCP guard extension.
mod approval;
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
pub use session::{OpenRequest, Session};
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

pub async fn retain_for_harness(
    io: std::sync::Arc<dyn crate::ProviderIoPlatform>,
    home: &std::path::Path,
    resolved: &se_config::config_policy::ResolvedProfile,
    request: &crate::HarnessRequest,
    transport: crate::ProviderTransport,
    provider_exit: crate::harness::ProviderExitProof,
    generation: se_types::Generation,
) -> std::sync::Arc<Session> {
    let (connection, incoming) = Connection::open(io, transport, generation).await;
    Session::retain(
        connection,
        incoming,
        SessionConfig {
            policy: crate::acp::PermissionPolicy::from_saved(resolved, request.permissions),
            access: crate::acp::WorkspaceAccess::from_saved_sandbox(resolved.sandbox),
            guard_tag: guard_tag(&request.launch_credential),
            guard_command: guard_command(&request.launch_credential),
            mcp_server_name: mcp_server_name(&request.launch_credential),
            sessions_dir: sessions_directory(home),
            provider_exit,
        },
    )
    .await
}

pub async fn open_for_harness(
    session: &Session,
    cwd: &str,
    request: &crate::HarnessRequest,
    previous: Option<(&str, Vec<crate::acp::CapturedMessage>)>,
    cx: crate::CallContext,
) -> se_types::Result<(String, &'static str)> {
    let effort = request
        .profile
        .provider_settings
        .reasoning_effort
        .as_deref()
        .or(request.profile.effort.as_deref());
    let conv = session
        .open(
            OpenRequest {
                cwd,
                previous,
                thinking_level: effort,
            },
            cx,
        )
        .await?;
    Ok((conv, "Pi RPC (get_state witnessed)"))
}
