//! Bounded recorded session metadata. Recorded activation is not an OS
//! liveness witness, and a provider reference is not proof of resumability.
use super::{ConversationView, ResumeCommand, SessionView, receipt};
use crate::{commit::Cx, scope, store_error::store_error};
use se_store::{EventBody, Snapshot, StoredText};
use se_types::{AgentId, Read, Result, SessionId};
mod recorded;
pub use recorded::process_from_record;

/// Reason reported when a saved agent's harness changed since its last session.
pub const HARNESS_CHANGED_REASON: &str = "The agent's harness changed since its last session; launch without --resume to start a fresh conversation.";

/// Reason reported when the latest conversation came from another data home,
/// where the provider's own copy of it stayed.
const IMPORTED_REASON: &str = "This conversation was imported without the provider's own copy; launch without --resume to start a fresh one with its history as context.";

/// The state of a conversation whose provider copy is known to be missing.
const NO_CONVERSATION: &str = "none";

/// What the store alone tells about an agent's latest conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LatestConversation {
    /// None was recorded, or its record could not be read.
    None,
    /// Recorded in another data home, where the provider's copy stayed: no
    /// provider file or process here can add to that.
    Imported,
    Recorded,
}
impl LatestConversation {
    pub(super) fn of(session: &SessionView, conversation: &ConversationView) -> Self {
        match (&session.session_id, &conversation.id) {
            (None, _) => Self::None,
            (Some(_), None) if conversation.state == NO_CONVERSATION => Self::Imported,
            (Some(_), None | Some(_)) => Self::Recorded,
        }
    }
}

/// Current and original saved profiles from a profile projection record.
pub(crate) fn profile_history(
    saved: &se_store::ProjectionRecord,
) -> Result<(se_store::Profile, se_store::Profile)> {
    let EventBody::ProfileSaved {
        profile: current, ..
    } = &saved.current.body
    else {
        return Err(scope::unreadable(
            "saved agent profile",
            "current immutable profile unavailable",
        ));
    };
    let original = match saved.original.as_deref() {
        Some(original) => match &original.body {
            EventBody::ProfileSaved { profile, .. } => profile.clone(),
            _ => {
                return Err(scope::unreadable(
                    "saved agent profile",
                    "original immutable profile unavailable",
                ));
            }
        },
        None => current.clone(),
    };
    Ok((current.clone(), original))
}

/// Whether a recorded session's harness differs from the agent's current saved
/// profile. New sessions record an explicit `SessionHarness::Recorded`; legacy
/// pre-reconfiguration ACP sessions omitted `"harness"` (`Unrecorded`) and are
/// compared against the agent's original `ProfileSaved`. For non-ACP providers,
/// matching `recorded_provider == current_profile.provider` is already exact.
pub(crate) fn session_harness_changed(
    recorded_provider: se_store::Provider,
    recorded_harness: &se_store::SessionHarness,
    current_profile: &se_store::Profile,
    original_profile: &se_store::Profile,
) -> bool {
    if recorded_provider != current_profile.provider {
        return true;
    }
    match recorded_harness {
        se_store::SessionHarness::Recorded(harness) => *harness != current_profile.harness,
        se_store::SessionHarness::Unrecorded => {
            if recorded_provider != se_store::Provider::Acp {
                return false;
            }
            original_profile.provider != recorded_provider
                || original_profile.harness != current_profile.harness
        }
    }
}

/// Whether this row's resume advice already marks a harness switch on a
/// recorded session.
pub fn advises_harness_changed(session: &SessionView, resume: &ResumeCommand) -> bool {
    session.session_id.is_some()
        && resume.mode == "new"
        && !super::agent_status::advises_external_bridge(session, resume)
}

type Views = (SessionView, ConversationView, ResumeCommand);
pub(super) fn read<R: Snapshot>(
    agent: &AgentId,
    profile: &se_store::Profile,
    original_profile: &se_store::Profile,
    cx: &mut Cx<'_, R>,
) -> Result<Views> {
    Ok(
        read_inner(agent, profile, original_profile, cx).unwrap_or_else(|error| {
            let mut session = unobserved_session();
            session.liveness = Read::Unreadable {
                source: "recorded agent session".into(),
                reason: error.to_string(),
                error: Some(Box::new(error.body.clone())),
            };
            session.process_state = session.liveness.clone();
            (
                session,
                ConversationView {
                    id: None,
                    state: "unverifiable".into(),
                },
                ResumeCommand {
                    recovery: None,
                    ready: false,
                    mode: "unavailable".into(),
                    reason: Some(error.to_string()),
                    command: None,
                    argv: None,
                },
            )
        }),
    )
}
pub fn unobserved_session() -> SessionView {
    SessionView {
        recovery: None,
        state: "unknown".into(),
        recorded_state: None,
        end_reason: None,
        process_state: Read::Absent {
            checked: "No session process selected yet".into(),
        },
        liveness: Read::Unknown {
            what: "A recorded session is not a fresh native liveness observation".into(),
        },
        transcript: Default::default(),
        session_id: None,
        launch_id: None,
        surface: None,
        process: None,
        since: None,
        observed_at: None,
        containment: None,
        containment_cause: None,
        permission_profile: None,
    }
}
fn read_inner<R: Snapshot>(
    agent: &AgentId,
    profile: &se_store::Profile,
    original_profile: &se_store::Profile,
    cx: &mut Cx<'_, R>,
) -> Result<Views> {
    let mut session = unobserved_session();
    let latest = cx
        .read
        .latest_session(agent.clone())
        .map_err(|error| store_error(&error))?;
    let latest = match latest {
        Read::Absent { .. } => return never_launched(agent, cx),
        other => scope::require_present(
            other,
            "latest saved agent session",
            "Restore access to this agent's recorded sessions before deciding whether it can resume.",
        )?,
    };
    let first = latest.original.as_deref().unwrap_or(&latest.current);
    let EventBody::SessionPrepared {
        session: id,
        agent: recorded_agent,
        provider: recorded_provider,
        harness: recorded_harness,
        surface,
        ..
    } = &first.body
    else {
        return Err(scope::unreadable(
            "latest saved agent session",
            "original preparation is missing",
        ));
    };
    if recorded_agent != agent {
        return Err(scope::unreadable(
            "latest saved agent session",
            "the recorded agent differs from the selected agent",
        ));
    }
    session.surface = Some(
        surface
            .map_or("unrecorded", se_store::SessionSurface::as_str)
            .into(),
    );
    let (current, reason) = current_head(&latest.current.body, &mut session)?;
    if current != id {
        return Err(scope::unreadable(
            "latest saved agent session",
            "preparation and current head name different sessions",
        ));
    }
    session.transcript = super::transcript::read(agent, Some(id.clone()), cx);
    session.session_id = Some(id.clone());
    session.since = Some(receipt::timestamp(receipt::event_time(&latest.current))?);
    recorded::apply(agent, id, &latest.current.body, &mut session, cx)?;
    let conversation = match super::session_reference::read(cx.read, &latest)? {
        Read::Present { value } => Some(value.as_str().to_owned()),
        Read::Absent { .. } => None,
        other => Some(
            scope::require_present(
                other,
                "saved provider conversation",
                "Restore the original binding before resuming.",
            )?
            .as_str()
            .to_owned(),
        ),
    };
    let harness_changed = session_harness_changed(
        *recorded_provider,
        recorded_harness,
        profile,
        original_profile,
    );
    let imported = conversation.is_none() && first.header.door == se_store::Door::Import;
    let (fresh, state) = match (harness_changed, imported) {
        (true, _) => (Some(HARNESS_CHANGED_REASON), "unverifiable"),
        (false, true) => (Some(IMPORTED_REASON), NO_CONVERSATION),
        (false, false) => (None, "unverifiable"),
    };
    let resume = resume_advice(agent, &cx.admission.scope, fresh, reason);
    Ok((
        session,
        ConversationView {
            id: conversation,
            state: state.into(),
        },
        resume,
    ))
}

fn never_launched<R: Snapshot>(agent: &AgentId, cx: &mut Cx<'_, R>) -> Result<Views> {
    let mut session = unobserved_session();
    session.state = "never-launched".into();
    session.liveness = Read::Absent {
        checked: "No recorded session exists for this agent".into(),
    };
    let command = super::AgentCommand::launch(
        agent,
        None,
        match &cx.admission.scope {
            se_store::Scope::Project(project) => Some(project),
            _ => None,
        },
        true,
    );
    Ok((
        session,
        ConversationView {
            id: None,
            state: "none".into(),
        },
        ResumeCommand {
            recovery: None,
            ready: false,
            mode: "new".into(),
            reason: Some("No provider conversation has been recorded for this agent.".into()),
            command: Some(command.command),
            argv: Some(command.argv),
        },
    ))
}
fn current_head<'a>(
    body: &'a EventBody<StoredText>,
    session: &mut SessionView,
) -> Result<(&'a SessionId, &'static str)> {
    match body {
        EventBody::SessionPrepared { session, .. } => Ok((
            session,
            "The latest session is only prepared; provider readiness and process liveness are unobserved.",
        )),
        EventBody::SessionActivated {
            session: current,
            containment,
            ..
        } => {
            match containment {
                se_store::ContainmentFact::Contained { kind, .. } => {
                    session.containment = Some(
                        match kind {
                            se_store::ContainmentKind::Cgroup => "cgroup",
                            se_store::ContainmentKind::Job => "job",
                            se_store::ContainmentKind::ProcessGroup => "process-group",
                        }
                        .into(),
                    )
                }
                se_store::ContainmentFact::Uncontained { cause, .. } => {
                    session.containment = Some("uncontained".into());
                    session.containment_cause = Some(super::containment_cause_code(cause).into());
                }
                se_store::ContainmentFact::ExternalSeat { .. } => {
                    session.containment = Some("external-seat".into());
                }
                se_store::ContainmentFact::NotLaunched
                | se_store::ContainmentFact::Unknown { .. } => (),
            }
            Ok((
                current,
                "The session was activated; current native process liveness and provider resumability have not been observed by this read.",
            ))
        }
        EventBody::SessionEnded { session, .. } => Ok((
            session,
            "The recorded session ended; process exit and provider resumability have not been observed by this read.",
        )),
        EventBody::SessionRevoked { session, .. } => Ok((
            session,
            "The latest session was revoked; revocation alone does not prove process exit or provider resumability.",
        )),
        _ => Err(scope::unreadable(
            "latest saved agent session",
            "current head has the wrong event kind",
        )),
    }
}

/// `fresh` is why the next launch cannot reopen the latest conversation.
fn resume_advice(
    agent: &AgentId,
    scope: &se_store::Scope,
    fresh: Option<&str>,
    reason: &str,
) -> ResumeCommand {
    if let Some(fresh) = fresh {
        let project = match scope {
            se_store::Scope::Project(project) => Some(project),
            se_store::Scope::Registry => None,
        };
        let command = super::AgentCommand::launch(agent, None, project, true);
        ResumeCommand {
            recovery: None,
            ready: false,
            mode: "new".into(),
            reason: Some(fresh.into()),
            command: Some(command.command),
            argv: Some(command.argv),
        }
    } else {
        ResumeCommand {
            recovery: None,
            ready: false,
            mode: "resume".into(),
            reason: Some(reason.into()),
            command: None,
            argv: None,
        }
    }
}

pub(super) fn resumed_conversation<R: Snapshot>(
    cx: &mut Cx<'_, R>,
    control: &se_store::ControlTarget,
    (profile, original_profile): (&se_store::Profile, &se_store::Profile),
    agent: &AgentId,
) -> Result<Read<se_types::ProviderSessionId>> {
    Ok(match &control.resume_session {
        Read::Absent { .. } => {
            return Err(se_types::SeError::invalid(
                "resume conversation",
                "a saved conversation; omit --resume to start a fresh one",
            ));
        }
        Read::Present { value }
            if value
                .original
                .as_deref()
                .unwrap_or(&value.current)
                .header
                .door
                == se_store::Door::Import
                && profile.provider != se_store::Provider::Codex =>
        {
            return Err(se_types::SeError::invalid(
                "resume conversation",
                "a resumable native conversation; imported history alone cannot reopen this provider, so omit --resume for a fresh conversation",
            ));
        }
        Read::Present { value } if super::agent_launch::retryable_attended_setup(value) => {
            return Err(se_types::SeError::invalid(
                "resume conversation",
                "an activated conversation; omit --resume to retry the expired window setup",
            ));
        }
        Read::Present { value } => {
            // Only an activated conversation is resumable. A revoked
            // preparation is not silently replaced with a new conversation.
            if !matches!(
                value.current.body,
                EventBody::SessionActivated { .. } | EventBody::SessionEnded { .. }
            ) {
                return Err(se_types::SeError::invalid(
                    "resume conversation",
                    "the last session never activated; omit --resume to start another conversation",
                ));
            }
            let original = value.original.as_deref().unwrap_or(&value.current);
            match &original.body {
                EventBody::SessionPrepared {
                    agent: owner,
                    provider,
                    harness,
                    ..
                } if owner == agent => {
                    if session_harness_changed(*provider, harness, profile, original_profile) {
                        return Err(se_types::SeError::invalid(
                            "resume conversation",
                            "the agent's harness changed since that saved session; omit --resume to start a fresh conversation on the current harness",
                        ));
                    }
                    let reference = super::session_reference::read(cx.read, value)?;
                    if original.header.door == se_store::Door::Import {
                        super::process_plan::imported_reference(reference)?
                    } else {
                        reference
                    }
                }
                _ => {
                    return Err(scope::unreadable(
                        "resume conversation",
                        "the original provider binding is unavailable or changed",
                    ));
                }
            }
        }
        Read::Unreadable { .. } | Read::Unknown { .. } => {
            return Err(scope::unreadable(
                "resume conversation",
                "the latest provider binding is unreadable; repair it or omit --resume for a fresh conversation",
            ));
        }
    })
}
pub(super) fn conversation_age(
    kernel: &crate::dispatch::Kernel,
    control: &se_store::ControlTarget,
    conversation: &Read<se_types::ProviderSessionId>,
) -> Result<Read<super::agent_launch::SavedConversationAge>> {
    Ok(match &conversation {
        Read::Present { .. } => match control.resume_session.clone().into_present() {
            Ok(value) => {
                let original = value.original.as_deref().unwrap_or(&value.current);
                let started = super::receipt::event_time(original);
                let now = kernel.facts()?.occurred_at_us;
                let age_seconds = now
                    .checked_sub(started)
                    .and_then(|elapsed| u64::try_from(elapsed).ok())
                    .map(|elapsed| Read::Present {
                        value: elapsed / 1_000_000,
                    })
                    .unwrap_or_else(|| Read::Unknown {
                        what: "The saved session timestamp is later than the launch clock".into(),
                    });
                match super::receipt::timestamp(started) {
                    Ok(session_started_at) => Read::Present {
                        value: super::agent_launch::SavedConversationAge {
                            session_started_at,
                            age_seconds,
                        },
                    },
                    Err(error) => Read::Unreadable {
                        source: "saved session timestamp".into(),
                        reason: error.to_string(),
                        error: Some(Box::new(error.body)),
                    },
                }
            }
            Err(other) => other,
        },
        Read::Absent { .. } => Read::Absent {
            checked: "This launch starts a new conversation".into(),
        },
        _ => Read::Unknown {
            what: "A launch retry retains its original conversation selection and age".into(),
        },
    })
}
