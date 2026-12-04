//! Providers that allocate a conversation after C1 publish its actual reference
//! through the committed source binding. A preparation is never a vendor ID.
use crate::{scope, store_error::store_error};
pub use se_store::{ACP_PENDING, CODEX_PENDING, SECODE_PENDING};
use se_store::{EventBody, ProjectionRecord, Snapshot};
use se_types::{ProviderSessionId, Read, Result};

pub fn read<R: Snapshot>(
    read: &mut R,
    record: &ProjectionRecord,
) -> Result<Read<ProviderSessionId>> {
    let first = record.original.as_deref().unwrap_or(&record.current);
    let EventBody::SessionPrepared {
        session,
        provider,
        native_ref,
        consent,
        surface,
        ..
    } = &first.body
    else {
        return Err(scope::unreadable(
            "provider conversation",
            "the original session preparation is unavailable",
        ));
    };
    let pending = match provider {
        se_store::Provider::Codex if native_ref.starts_with(CODEX_PENDING) => Some("Codex"),
        se_store::Provider::Acp if native_ref.starts_with(ACP_PENDING) => Some("ACP"),
        se_store::Provider::SeCode
            if *surface == Some(se_store::SessionSurface::Headless)
                && native_ref.starts_with(SECODE_PENDING) =>
        {
            Some("SE Code")
        }
        _ => None,
    };
    let Some(provider) = pending else {
        if native_ref.is_empty() {
            return Ok(Read::Absent {
                checked: "no provider reference was recorded in this historical session".into(),
            });
        }
        // A resumed Codex thread that its shared app-server could not resume
        // continues as a fork under a new thread ID, which the committed
        // source binding names; an ordinary resume binds the saved ID itself.
        if *provider == se_store::Provider::Codex
            && let Some(source) = capture_source(read, session)?
        {
            return bound(&source, session, consent, "actual Codex thread binding");
        }
        return Ok(Read::Present {
            value: ProviderSessionId::new(native_ref.clone())?,
        });
    };
    let subject = format!("actual {provider} thread binding");
    let source = match capture_source(read, session)? {
        None if matches!(
            record.current.body,
            EventBody::SessionPrepared { .. } | EventBody::SessionRevoked { .. }
        ) =>
        {
            return Ok(Read::Absent {
                checked: format!(
                    "this {provider} preparation never acquired an activated provider thread"
                ),
            });
        }
        None => scope::require_present(
            Read::Absent {
                checked: "no committed source binding".into(),
            },
            &subject,
            "Restore the original committed source binding; a C1 placeholder cannot resume a conversation.",
        )?,
        Some(source) => source,
    };
    bound(&source, session, consent, &subject)
}

/// The session's committed source binding, or `None` when it has none yet.
fn capture_source<R: Snapshot>(
    read: &mut R,
    session: &se_types::SessionId,
) -> Result<Option<ProjectionRecord>> {
    let id = super::process_commit::session_credential_id(session, "capture-source")?;
    match read.capture_source(id).map_err(|e| store_error(&e))? {
        Read::Absent { .. } => Ok(None),
        other => scope::require_present(
            other,
            "provider source binding",
            "Restore the original committed source binding; a C1 placeholder cannot resume a conversation.",
        )
        .map(Some),
    }
}

/// The actual provider reference a source binding names for `session`.
fn bound(
    source: &ProjectionRecord,
    session: &se_types::SessionId,
    consent: &se_store::Consent,
    subject: &str,
) -> Result<Read<ProviderSessionId>> {
    let id = super::process_commit::session_credential_id(session, "capture-source")?;
    match &source.original.as_deref().unwrap_or(&source.current).body {
        EventBody::CaptureSource {
            source: found,
            session: bound,
            native_ref: actual,
            consent: captured,
            ..
        } if *found == id
            && bound == session
            && captured == consent
            && !actual.starts_with(CODEX_PENDING)
            && !actual.starts_with(SECODE_PENDING)
            && !actual.starts_with(ACP_PENDING) =>
        {
            Ok(Read::Present {
                value: ProviderSessionId::new(actual.clone())?,
            })
        }
        _ => Err(scope::unreadable(
            subject,
            "the source identity, session, consent or actual provider reference differs",
        )),
    }
}

/// The parent Codex attested when `conversation`, held in the native file
/// `incarnation`, began as a fork. Only the session that created the fork
/// prepared to resume a different conversation and then bound this one: a
/// launch keeps a witnessed thread that differs from its plan only when Codex
/// attested the fork. Later ordinary resumes prepare the fork itself, so they
/// never shadow that session. Two different parents are refused, not chosen.
pub fn fork_parent<R: Snapshot>(
    read: &mut R,
    agent: &se_types::AgentId,
    conversation: &ProviderSessionId,
    incarnation: &[u8],
) -> Result<Option<ProviderSessionId>> {
    let bound = read
        .sources_bound_to(agent, incarnation)
        .map_err(|e| store_error(&e))?;
    let mut parent: Option<&str> = None;
    for source in &bound {
        let planned = source.planned.as_str();
        if &source.agent != agent
            || source.provider != se_store::Provider::Codex
            || source.bound != conversation.as_str()
            || planned.is_empty()
            || planned.starts_with(CODEX_PENDING)
            || planned == conversation.as_str()
        {
            continue;
        }
        match parent {
            Some(known) if known != planned => {
                return Err(scope::unreadable(
                    "Codex fork lineage",
                    "two sessions record different parents for this conversation's file",
                ));
            }
            _ => parent = Some(planned),
        }
    }
    parent
        .map(|value| ProviderSessionId::new(value.to_owned()))
        .transpose()
}
