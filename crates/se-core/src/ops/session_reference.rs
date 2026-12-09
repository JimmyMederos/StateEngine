//! Providers that allocate a conversation after C1 publish its actual reference
//! through the committed source binding. A preparation is never a vendor ID.
use crate::{scope, store_error::store_error};
pub use se_store::{ACP_PENDING, CODEX_PENDING, GRAPT_PENDING};
use se_store::{EventBody, ProjectionRecord, Provider, SessionSurface, Snapshot};
use se_types::{ProviderSessionId, Read, Result};
use sha2::{Digest, Sha256};

const MISSING_BINDING_REMEDY: &str =
    "Restore the original committed source binding; a C1 placeholder cannot resume a conversation.";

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
        Provider::Codex if native_ref.starts_with(CODEX_PENDING) => Some("Codex"),
        Provider::Acp if native_ref.starts_with(ACP_PENDING) => Some("ACP"),
        Provider::Grapt
            if *surface == Some(SessionSurface::Headless)
                && native_ref.starts_with(GRAPT_PENDING) =>
        {
            Some("Grapt")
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
        if *provider == Provider::Codex
            && let Some(source) = capture_source(read, session)?
        {
            return bound(&source, session, consent, "actual Codex thread binding");
        }
        return Ok(Read::Present {
            value: ProviderSessionId::new(native_ref.clone())?,
        });
    };
    let subject = format!("actual {provider} thread binding");
    let Some(source) = capture_source(read, session)? else {
        if matches!(
            record.current.body,
            EventBody::SessionPrepared { .. } | EventBody::SessionRevoked { .. }
        ) {
            return Ok(Read::Absent {
                checked: format!(
                    "this {provider} preparation never acquired an activated provider thread"
                ),
            });
        }
        let absent = Read::Absent {
            checked: "no committed source binding".into(),
        };
        return scope::require_present(absent, &subject, MISSING_BINDING_REMEDY);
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
        other => scope::require_present(other, "provider source binding", MISSING_BINDING_REMEDY)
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
            && ![CODEX_PENDING, GRAPT_PENDING, ACP_PENDING]
                .iter()
                .any(|prefix| actual.starts_with(prefix)) =>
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

/// The parent Codex attested when this pinned conversation began as a fork.
/// Only the creating session prepared a different conversation and then bound
/// this one. Activation accepts that difference only with Codex's attestation.
/// Ordinary resumes prepare the fork itself and cannot shadow its parent.
/// Conflicting parents are refused.
pub fn fork_parent<R: Snapshot>(
    read: &mut R,
    agent: &se_types::AgentId,
    conversation: &ProviderSessionId,
    incarnation: &[u8],
) -> Result<Option<ProviderSessionId>> {
    // Suppressed Codex launches record a vendor binding rather than a
    // native pin. Use it only for lineage after the caller pins the file.
    let id = conversation.as_str();
    let logical: [u8; 32] = Sha256::digest(id.as_bytes()).into();
    let mut bound = read
        .fork_source_candidates(agent, id, incarnation)
        .map_err(|e| store_error(&e))?;
    if logical != incarnation {
        let more = read.fork_source_candidates(agent, id, &logical);
        bound.extend(more.map_err(|e| store_error(&e))?);
    }
    let mut parent: Option<&str> = None;
    for source in &bound {
        let planned = source.planned.as_str();
        if &source.agent != agent
            || source.provider != Provider::Codex
            || source.bound != id
            || planned.is_empty()
            || planned.starts_with(CODEX_PENDING)
            || planned == id
        {
            continue;
        }
        if parent.is_some_and(|known| known != planned) {
            return Err(scope::unreadable(
                "Codex fork lineage",
                "two sessions record different parents for this conversation's file",
            ));
        }
        parent = Some(planned);
    }
    parent
        .map(|v| ProviderSessionId::new(v.to_owned()))
        .transpose()
}

/// A new Codex thread or fork needs a logical binding when capture is
/// suppressed. An unchanged resume already records its ID at preparation.
pub fn codex_suppressed_incarnation(
    planned: &Read<ProviderSessionId>,
    actual: &ProviderSessionId,
) -> Option<[u8; 32]> {
    (!matches!(planned, Read::Present { value } if value == actual))
        .then(|| Sha256::digest(actual.as_str().as_bytes()).into())
}
