//! An admitted lifecycle can finish or close after future-launch consent changes.
use super::*;

pub(super) fn validate(c: &Connection, batch: &AtomicBatch) -> StoreResult<bool> {
    let (Actor::Remote(principal), Scope::Project(project)) =
        (&batch.admission.actor, &batch.admission.scope)
    else {
        return Ok(false);
    };
    if batch.admission.session.is_some() || batch.request.is_none() {
        return Err(denied());
    }
    // Other closed remote operations retain their own validators.
    if batch.events.iter().any(|e| {
        !matches!(
            e.body,
            EventBody::SessionActivated { .. }
                | EventBody::SessionEnded { .. }
                | EventBody::SessionRevoked { .. }
                | EventBody::ProcessTransition { .. }
                | EventBody::CredentialActivated { .. }
                | EventBody::CredentialRevoked { .. }
                | EventBody::CaptureSource { .. }
        )
    }) {
        return Ok(false);
    }
    let principal = key(principal.as_str())?;
    let project_key = crate::identity::key(c, "project", project.as_str(), &[0], false)?;
    let owned_launch = |session| owned_launch(c, &principal, &project_key, session);
    for event in &batch.events {
        if event.header.door != Door::Host {
            return Err(denied());
        }
        let owned=match &event.body {
            EventBody::SessionActivated {session,process,incumbent,..}=> {
                if let (None, Some(process)) = (incumbent, process) {
                    let lifecycle = key(process.as_str())?;
                    owned_launch(session)?.is_some_and(|(_, saved)| saved == lifecycle)
                } else { false }
            },
            EventBody::SessionEnded {session,..}|EventBody::SessionRevoked {session,..}|EventBody::CredentialActivated {session,..}|EventBody::CaptureSource {session,..}=>owned_launch(session)?.is_some(),
            EventBody::ProcessTransition {process,identity,..}=> {
                if let (Some(session),Actor::Agent(agent))=(&identity.session,&identity.principal) {
                    let keys = (super::delegate::principal_key(c, project, agent)?.1, key(process.as_str())?);
                    identity.record == *process && owned_launch(session)?.is_some_and(|saved| saved == keys)
                } else { false }
            },
            EventBody::CredentialRevoked {credential,..}=> {
                c.query_row("SELECT EXISTS(SELECT 1 FROM credentials k JOIN remote_launch_attribution a ON a.project_id=k.project_id AND a.session_id=k.session_id JOIN remote_grants g ON g.grant_id=a.grant_id WHERE k.credential_id=? AND g.principal_id=? AND a.project_id=?)",
                    rusqlite::params![credential.as_bytes().as_slice(),principal,project_key],|r|r.get(0)).map_err(sql)?
            },
            _=>false,
        };
        if !owned {
            return Err(denied());
        }
    }
    Ok(!batch.events.is_empty())
}

/// Fenced commits select only the recorded process or session; native Owner
/// cleanup uses its separate admission to finish effects such as credential revocation.
pub(super) fn require_stop_events(
    batch: &AtomicBatch,
    record: &LaunchAttribution,
) -> StoreResult<()> {
    for event in &batch.events {
        let session = matches!(
            &event.body,
            EventBody::SessionEnded { session, .. } | EventBody::SessionRevoked { session, .. }
                if session == &record.session
        );
        let process = matches!(
            &event.body,
            EventBody::ProcessTransition { process, identity, .. }
                if process == &record.lifecycle
                    && identity.record == record.lifecycle
                    && identity.session.as_ref() == Some(&record.session)
                    && matches!(&identity.principal, Actor::Agent(agent) if agent == &record.target.agent)
        );
        if !session && !process {
            return Err(denied());
        }
    }
    Ok(())
}

type LaunchKeys = (Vec<u8>, Vec<u8>);

fn owned_launch(
    c: &Connection,
    principal: &[u8],
    project: &[u8],
    session: &se_types::SessionId,
) -> StoreResult<Option<LaunchKeys>> {
    c.query_row("SELECT a.agent_id,a.lifecycle_id FROM remote_launch_attribution a JOIN remote_grants g ON g.grant_id=a.grant_id WHERE g.principal_id=? AND a.project_id=? AND a.session_id=?",
        rusqlite::params![principal, project, key(session.as_str())?], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional().map_err(sql)
}
