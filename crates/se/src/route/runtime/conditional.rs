//! `se down` for a host the caller described: one generation, or only an idle one.
use super::super::files::Files;
use super::*;
use se_host::client::{ClientOptions, lease::ClientCredential};
use se_types::{Detail, details};

fn conflict(reason: String, next_step: &str) -> SeError {
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: "conditional se down".into(),
        reason,
        next_step: next_step.into(),
        stop_conflict: None,
    }))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Refuse before anything is sent when this is not the described host, or it
/// cannot check whether it is idle. The stop itself names this exact host, so
/// one that replaces it meanwhile is not stopped either.
pub(super) fn admit(
    files: &Files,
    endpoint: &se_host::EndpointRecord,
    input: &RuntimeDown,
    options: &ClientOptions,
) -> Result<()> {
    let running = endpoint.generation.get();
    if let Some(expected) = input.expected_generation
        && expected != running
    {
        return Err(conflict(
            format!(
                "The running host has generation {running}, not {expected}. It was not stopped."
            ),
            "Run se status to inspect the running host, then retry with its generation or without --expected-generation.",
        ));
    }
    if input.if_idle && !checks_idle(files, endpoint, options)? {
        return Err(SeError::new(Detail::FeatureUnavailable(
            details::FeatureUnavailable {
                subject: "se down --if-idle".into(),
                reason: "the running host was started by an older StateEngine that cannot check whether it is idle; it was not stopped".into(),
                next_step: "Run se status to see what is live, then se down without --if-idle; the next se up starts a host that supports it.".into(),
            },
        )));
    }
    Ok(())
}

fn checks_idle(
    files: &Files,
    endpoint: &se_host::EndpointRecord,
    options: &ClientOptions,
) -> Result<bool> {
    let bound =
        Deadline::from_lifecycle_options(options)?.stage(se_host::client::lease::CALL_TIMEOUT)?;
    let greeting = ClientOptions {
        expected_generation: options.expected_generation,
        timeout: bound.remaining()?,
        cancelled: options.cancelled.clone(),
    };
    let connection = BlockingIpcClient::connect_authenticated_with_capabilities(
        endpoint,
        ClientCredential::Machine(super::super::credential::require(files)?),
        std::num::NonZeroU32::new(se_host::client::wire::DEFAULT_REPLY_BYTES)
            .ok_or_else(|| SeError::invalid("runtime reply budget", "positive"))?,
        &greeting,
        vec![se_host::CAPABILITY_IPC_CAPABILITIES.into()],
    )?;
    Ok(connection
        .negotiated()
        .capabilities
        .iter()
        .flatten()
        .any(|capability| capability == se_host::CAPABILITY_HOST_ALWAYS_ON))
}

/// No host runs, but a conditional stop may not start one to reconcile what
/// the last one left behind.
pub(super) fn unresolved(auxiliary: Option<&SeError>) -> SeError {
    conflict(
        format!(
            "No host is running, but unresolved process or session cleanup remains in this home{}. A conditional se down starts no recovery host.",
            auxiliary
                .map(|error| format!(": {error}"))
                .unwrap_or_default()
        ),
        "Run se down without conditions for this same home to reconcile it, or se up to start the host again.",
    )
}
