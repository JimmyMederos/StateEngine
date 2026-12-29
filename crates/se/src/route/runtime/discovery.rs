//! Both launch modes recognize an existing host through the same native route
//! and authenticated endpoint; an endpoint file alone is never a live claim.
use super::*;

pub(super) fn route(cx: &Bootstrap) -> Result<se_host::EndpointRoute> {
    let expected = crate::route::autostart::endpoint_expected(&cx.home)?;
    se_host::route_endpoint(&cx.home, expected.as_ref())
}

/// A killed host can lose its socket just before it releases runtime.lock.
/// Give it a short grace period. Only an exclusive lease authorizes recovery.
pub(super) fn after_disconnect(cx: &Bootstrap, bound: &Deadline) -> Result<se_host::EndpointRoute> {
    use std::time::{Duration, Instant};
    let expected = crate::route::autostart::endpoint_expected(&cx.home)?;
    let until = Instant::now() + Duration::from_millis(250);
    let mut pause = se_types::Backoff::new(Duration::from_millis(2), Duration::from_millis(20));
    loop {
        let wait = bound.remaining()?.min(se_host::DEFAULT_ROUTE_WAIT);
        let route = se_host::route_endpoint_within(&cx.home, expected.as_ref(), wait)?;
        let grace = until.saturating_duration_since(Instant::now());
        if !matches!(route, se_host::EndpointRoute::Live(_)) || grace.is_zero() {
            return Ok(route);
        }
        std::thread::sleep(pause.failed().min(grace).min(bound.remaining()?));
    }
}

pub(super) fn authenticate(
    cx: &Bootstrap,
    files: &Files,
    endpoint: &se_host::EndpointRecord,
    options: &se_host::client::ClientOptions,
    bound: &Deadline,
) -> Result<ProcessView> {
    BlockingIpcClient::connect_authenticated(
        endpoint,
        execute::credential(cx, files)?,
        NonZeroU32::new(se_host::client::wire::DEFAULT_REPLY_BYTES)
            .ok_or_else(|| SeError::invalid("runtime reply budget", "positive"))?,
        options,
    )
    .map_err(|error| {
        // Keep the endpoint failure as a typed cause for the released-lease retry.
        if error.code() == se_types::Code::IpcUnavailable {
            SeError::new(se_types::Detail::StateConflict(
                se_types::details::StateConflict {
                    subject: cx.home.join("runtime.lock").display().to_string(),
                    reason: format!("the published runtime endpoint could not be authenticated: {error}"),
                    next_step: "Run se up again for this same data home; a released lease starts the replacement host and re-adopts the preserved provider. If it refuses again, run se down for this same home before retrying; the endpoint and saved conversations are preserved.".into(),
                    stop_conflict: None,
                },
            ))
            .with_cause(error)
        } else {
            error
        }
    })?;
    process::observe(endpoint, bound)
}

/// Credential and process-observation errors cannot authorize a retry.
pub(super) fn endpoint_unreachable(error: &SeError) -> bool {
    error
        .cause
        .as_ref()
        .and_then(|cause| cause.downcast_ref::<SeError>())
        .is_some_and(|cause| cause.code() == se_types::Code::IpcUnavailable)
}
pub(super) fn after_recovery(
    cx: &Bootstrap,
    recovery: Option<&EndpointRecovery>,
    error: SeError,
) -> SeError {
    let Some(retained) = recovery else {
        return error;
    };
    let retained_path = match retained.retained.to_local() {
        Ok(path) => path.display().to_string(),
        Err(path_error) => format!(
            "{:?} (path decoding failed: {path_error})",
            retained.retained
        ),
    };
    if credential::refusal(&error).is_some() {
        let mut error = error;
        if let Ok(mut remedy) = error.body.remedy(&se_types::RenderCx::default()) {
            if !remedy.text.ends_with(['.', '!', '?']) {
                remedy.text.push('.');
            }
            remedy.text.push_str(&format!(
                " The stale endpoint was retained as {retained_path}."
            ));
            error.body = error.body.with_remedy(remedy);
        }
        return error;
    }
    SeError::new(se_types::Detail::StateConflict(se_types::details::StateConflict {
        subject: cx.home.display().to_string(),
        reason: format!("Retained stale endpoint {} as {retained_path}, but the runtime startup response could not be completed: {error}", cx.home.join("endpoint.json").display()),
        next_step: "Keep the retained endpoint record and run se status for this same home before retrying se up; use se down first if another host is running.".into(),
        stop_conflict: None,
    })).with_cause(error)
}
