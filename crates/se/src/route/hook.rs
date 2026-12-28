//! Native hook writes always use a host. A cold call gets one finite bootstrap
//! clock, joins a concurrent starter and never writes through a direct store.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use super::execute;
use super::files::Files;
use crate::bootstrap::Bootstrap;
use se_types::{Result, SeError};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use {
    se_host::client::{ClientOptions, lease::Deadline},
    std::sync::Arc,
};

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn forward(
    cx: &Bootstrap,
    files: &Files,
    input: se_host::ClaudeHookInput,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<se_core::ops::AnyOutput> {
    if cx.session.is_none() {
        return Err(SeError::new(se_types::Detail::SessionRequired(
            se_types::details::SessionRequired {
                op: "hook.claude".into(),
            },
        )));
    }
    let options = execute::options();
    let bound = Deadline::from_options(&options)?;
    let host = super::autostart::endpoint_status(cx, files, &bound, diagnostic)?;
    let target = host.endpoint;
    let policy = crate::ipc::PreReplyPolicy::from_autostart(host.started);
    // As for ordinary automatic calls, startup precedes the hook request's
    // own fixed IPC budget. Exchange never renews that request clock.
    let bound = Deadline::from_options(&options).map_err(|e| policy.map_pre_reply(e))?;
    crate::ipc::restore_host_image(&cx.home, &target, &bound).map_err(|error| {
        policy.map_pre_reply(
            se_core::scope::unreadable("protected executable cache", &error.to_string())
                .with_cause(error),
        )
    })?;
    let credential = execute::credential(cx, files).map_err(|e| policy.map_pre_reply(e))?;
    let timeout = bound.remaining().map_err(|e| policy.map_pre_reply(e))?;
    crate::ipc::forward_hook_with_policy(
        &target,
        credential,
        input,
        &ClientOptions {
            expected_generation: Some(target.generation),
            timeout,
            cancelled: Arc::clone(&bound.native_bound().cancelled),
        },
        policy,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn forward(
    _cx: &Bootstrap,
    _files: &Files,
    _input: se_host::ClaudeHookInput,
    _diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<se_core::ops::AnyOutput> {
    Err(SeError::new(se_types::Detail::FeatureUnavailable(
        se_types::details::FeatureUnavailable {
            subject: "hook host bootstrap".into(),
            reason: "native detached runtime bootstrap is not available on this platform".into(),
            next_step: "Use a supported Linux or Windows installation for managed Claude capture"
                .into(),
        },
    )))
}
