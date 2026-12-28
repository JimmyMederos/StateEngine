//! Finite control-target selection and policy resolution. No native resources or
//! private child history enter these owned plans.
use super::{
    agent_launch::{AgentLaunch, LaunchPlan},
    captain::launches_owner_seat,
    inputs::Validate,
};
use crate::{commit::Cx, dispatch::Kernel, scope, store_error::store_error};
use se_config::config_policy::{ConfigFile, Provider};
use se_store::{Actor, EventBody, Snapshot};
use se_types::{
    AgentId, Detail, Named, ProviderSessionId, Read, Result, ResumeSelection, SeError,
    details::{CapabilityInvalid, LaunchFailed},
};

pub(super) fn imported_reference(
    reference: Read<ProviderSessionId>,
) -> Result<Read<ProviderSessionId>> {
    if matches!(reference, Read::Absent { .. }) {
        return Err(SeError::invalid(
            "imported Codex conversation",
            "a retained native thread reference; omit --resume when it is missing or unsupported",
        ));
    }
    Ok(reference)
}

pub fn target<R: Snapshot>(
    selected: Option<&AgentId>,
    selector: Option<&str>,
    cx: &mut Cx<'_, R>,
) -> Result<AgentId> {
    if let Some(selector) = selector {
        if selected.is_some() {
            return Err(SeError::invalid(
                "agent selector",
                "one exact ID or CLI name",
            ));
        }
        return match scope::selected_actor(cx, selector)? {
            Actor::Agent(agent) => Ok(agent),
            Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
                Err(SeError::invalid("launch target", "a saved agent"))
            }
        };
    }
    match (selected, &cx.admission.actor) {
        (Some(agent), _) => Ok(agent.clone()),
        (None, Actor::Agent(agent)) => Ok(agent.clone()),
        (None, Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_)) => {
            Err(SeError::invalid("agent selector", "--agent AGENT"))
        }
    }
}
pub(crate) fn retired_agent_refusal(op: &str) -> SeError {
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: op.into(),
            reason: "this temporary agent is retired".into(),
            next_step: "This temporary agent is retired; export its history with se handoff export --from <agent> or start a new helper with se delegate --task <task> --handoff-from <agent>.".into(),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

fn refuse_expired(
    kernel: &Kernel,
    control: &se_store::ControlTarget,
    replayed: bool,
    delegation_ttl: Option<u32>,
) -> Result<Option<se_store::EphemeralSpec>> {
    let registration = control
        .principal
        .original
        .as_deref()
        .unwrap_or(&control.principal.current);
    let EventBody::PrincipalRegistered {
        ephemeral,
        created_by,
        ..
    } = &registration.body
    else {
        return Err(scope::unreadable(
            "launch target",
            "original agent registration is unavailable",
        ));
    };
    let ephemeral = ephemeral.clone();
    if replayed {
        return Ok(ephemeral);
    }
    if control.retired {
        return Err(retired_agent_refusal("agent.launch"));
    }
    if launch_expired(
        registration,
        ephemeral.as_ref(),
        created_by.as_ref(),
        delegation_ttl,
        kernel.facts()?.occurred_at_us,
    ) {
        return Err(
            SeError::new(Detail::StateConflict(se_types::details::StateConflict {
                subject: "agent.launch".into(),
                reason: "the agent's launch lifetime has expired".into(),
                next_step: "Start a new child for this work.".into(),
            }))
            .with_committed(se_types::ErrorCommitted::No),
        );
    }
    Ok(ephemeral)
}

pub(super) fn launch_expired(
    registration: &se_store::StoredEvent,
    ephemeral: Option<&se_store::EphemeralSpec>,
    created_by: Option<&Actor>,
    delegation_ttl: Option<u32>,
    now_us: i64,
) -> bool {
    let lifetime = match ephemeral {
        // Counts idle time only, so the host's sweep decides it, not this age.
        Some(spec) if spec.idle_ttl => None,
        Some(spec) => {
            Some(delegation_ttl.map_or(spec.ttl_seconds, |limit| spec.ttl_seconds.min(limit)))
        }
        None if matches!(created_by, Some(Actor::Agent(_))) => delegation_ttl,
        None => None,
    };
    if let Some(seconds) = lifetime {
        let ttl_us = i64::from(seconds).saturating_mul(1_000_000);
        let created = if delegation_ttl.is_some() {
            registration.recorded_at_us
        } else {
            super::receipt::event_time(registration)
        };
        return now_us.saturating_sub(created) >= ttl_us;
    }
    false
}

fn recheck_delegated_launch(
    actor: &Actor,
    ephemeral: Option<&se_store::EphemeralSpec>,
    profile: &se_store::Profile,
    configuration: &ConfigFile,
) -> Result<()> {
    // The pair checked is the one this launch reserves; the store fences the
    // saved profile's revision, so a later edit cannot slip past it.
    match actor {
        Actor::Agent(_) => super::agent::require_delegated_profile(configuration, profile, false),
        Actor::Remote(_) if ephemeral.is_some() => {
            super::agent::require_delegated_profile(configuration, profile, true)
        }
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => Ok(()),
    }
}

fn check_launch_parent_ceiling<R: Snapshot>(
    agent: &AgentId,
    profile: &se_store::Profile,
    provider: Provider,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<Option<se_store::Revision>> {
    let Actor::Agent(caller) = cx.admission.actor.clone() else {
        return Ok(None);
    };
    if &caller == agent {
        return Ok(None);
    }
    let (parent, parent_rev) = super::agent::caller_profile(&caller, cx)?;
    super::agent::require_within_parent_preset(
        configuration,
        &parent,
        provider,
        &profile.named_profile,
    )?;
    Ok(Some(parent_rev))
}

pub fn launch<R: Snapshot>(
    kernel: &Kernel,
    mut input: AgentLaunch,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<LaunchPlan> {
    input.validate()?;
    let LaunchTargetState {
        agent,
        mut control,
        moved_from_roots,
        seed,
        replayed,
        ephemeral,
    } = prepare_launch_target(kernel, &input, configuration, cx)?;
    let (name, role) = super::agent::principal_name_role(&control.principal)?;
    let saved = scope::require_present(
        control.profile.clone(),
        "saved launch profile",
        "Save a profile for this agent before launching it.",
    )?;
    let profile_revision = saved.revision;
    let (id, owner, project_name, root, workspace) = project_facts(kernel, cx)?;
    let cwd = working_folder(ephemeral.as_ref(), root);
    let owner_seat = launches_owner_seat(configuration, &control, &saved, &owner, cx)?;
    let (mut profile, original_profile, provider) = saved_profile(&mut input, &control, saved)?;
    if !replayed {
        input.check_expected_settings(&profile, provider, configuration)?;
    }
    let parent_profile = if !owner_seat {
        recheck_delegated_launch(
            &cx.admission.actor,
            ephemeral.as_ref(),
            &profile,
            configuration,
        )?;
        check_launch_parent_ceiling(&agent, &profile, provider, configuration, cx)?
    } else {
        None
    };
    let resolved = resolve_launch_profile(
        configuration,
        &cx.admission.actor,
        &profile,
        provider,
        input.detach,
    )?;
    let git_write = git_write_access(configuration, &profile.named_profile);
    if let Some(model) = &input.model {
        profile.model = Some(model.clone());
    }
    let identity = LaunchIdentity {
        project: id.clone(),
        agent: agent.clone(),
        name: name.clone(),
    };
    let (conversation, saved_conversation_age) = launch_conversation(
        kernel,
        cx,
        &input,
        &mut control,
        (&profile, &original_profile),
        &identity,
        replayed,
    )?;
    let bytes = seed
        .canonical_bytes()?
        .ok_or_else(|| SeError::invalid("launch allocation", "canonical UUIDv7 event identity"))?;
    Ok(LaunchPlan {
        remote: None,
        delegated: matches!(cx.admission.actor, Actor::Agent(_)).then(|| {
            super::agent::delegated_write(configuration, Some(profile_revision), parent_profile)
        }),
        delegation: launch_delegation(&cx.admission.actor, owner_seat),
        delegated_from: None,
        remote_basis: None,
        remote_anchor_profile: None,
        input,
        owner,
        project: Named {
            id,
            name: project_name,
        },
        agent: Named { id: agent, name },
        role,
        cwd,
        workspace,
        profile,
        resolved,
        git_write,
        conversation,
        saved_conversation_age,
        capture: configuration.capture.enabled,
        ephemeral_one_shot: ephemeral.as_ref().is_some_and(|spec| spec.one_shot),
        control,
        moved_from_roots,
        seed,
        replayed,
        session: se_types::SessionId::from_bytes(bytes)?,
        lifecycle: se_types::LifecycleId::from_bytes(bytes)?,
    })
}

struct LaunchTargetState {
    agent: AgentId,
    control: se_store::ControlTarget,
    moved_from_roots: Vec<se_types::NativePath>,
    seed: se_types::EventId,
    replayed: bool,
    ephemeral: Option<se_store::EphemeralSpec>,
}

fn prepare_launch_target<R: Snapshot>(
    kernel: &Kernel,
    input: &AgentLaunch,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<LaunchTargetState> {
    let agent = target(
        input.target_agent_id.as_ref(),
        input.owner_agent.as_deref(),
        cx,
    )?;
    let se_store::LaunchControlTarget {
        control,
        moved_from_roots,
    } = scope::require_present(
        cx.read
            .launch_control_target(agent.clone())
            .map_err(|e| store_error(&e))?,
        "launch target",
        "Choose a saved agent in this project that you own or are currently allowed to control.",
    )?;
    let (seed, replayed) = launch_seed(kernel, cx, input, &agent)?;
    if control.retired && !replayed {
        return Err(super::agent_transfer::closed_refusal(
            "agent.launch",
            &agent,
            cx.read,
        ));
    }
    let delegation_ttl = matches!(cx.admission.actor, Actor::Agent(_))
        .then(|| configuration.delegation.ttl_seconds());
    let ephemeral = refuse_expired(kernel, &control, replayed, delegation_ttl)?;
    Ok(LaunchTargetState {
        agent,
        control,
        moved_from_roots,
        seed,
        replayed,
        ephemeral,
    })
}

fn launch_conversation<R: Snapshot>(
    kernel: &Kernel,
    cx: &mut Cx<'_, R>,
    input: &AgentLaunch,
    control: &mut se_store::ControlTarget,
    profiles: (&se_store::Profile, &se_store::Profile),
    identity: &LaunchIdentity,
    replayed: bool,
) -> Result<(
    Read<ProviderSessionId>,
    Read<super::agent_launch::SavedConversationAge>,
)> {
    let conversation = select_conversation(cx, input, control, profiles, identity, replayed)?;
    let age = super::agent_session::conversation_age(kernel, control, &conversation)?;
    Ok((conversation, age))
}

/// A temporary agent with its own worktree never starts in the project root.
fn working_folder(
    ephemeral: Option<&se_store::EphemeralSpec>,
    root: se_types::NativePath,
) -> se_types::NativePath {
    ephemeral
        .and_then(|spec| spec.worktree.as_ref())
        .map_or(root, |worktree| worktree.path.clone())
}
/// Identity facts the launch plan carries into its refusal and repair messages.
struct LaunchIdentity {
    project: se_types::ProjectId,
    agent: AgentId,
    name: String,
}
fn resolve_launch_profile(
    configuration: &ConfigFile,
    actor: &Actor,
    profile: &se_store::Profile,
    provider: Provider,
    detach: bool,
) -> Result<se_config::config_policy::ResolvedProfile> {
    let resolved = configuration.resolve_profile(&profile.named_profile, provider, detach)?;
    match actor {
        // [delegation].max_preset caps agent-initiated and remote launches,
        // never the local Owner launching or resuming their own saved agent.
        Actor::Human(_) => {}
        Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            configuration.require_within_max_preset(resolved.preset, "agent.launch")?;
        }
    }
    if super::agent::permission_of(&resolved) != profile.permission {
        return Err(SeError::invalid(
            "saved launch permissions",
            "save the changed named profile explicitly before launching",
        ));
    }
    Ok(resolved)
}
fn saved_profile(
    input: &mut AgentLaunch,
    control: &se_store::ControlTarget,
    saved: se_store::ProjectionRecord,
) -> Result<(se_store::Profile, se_store::Profile, Provider)> {
    let (profile, original_profile) = super::agent_session::profile_history(&saved)?;
    let provider = Provider::from(profile.provider);
    if matches!(provider, Provider::Grapt | Provider::Acp) && input.override_live {
        input.detach = true;
    }
    if control.processes.is_empty() && control.sessions.is_empty() {
        input.require_launch_mode(profile.provider)?;
    }
    if input
        .owner_provider
        .is_some_and(|selected| selected != provider)
    {
        return Err(SeError::invalid(
            "provider",
            "the saved agent's provider; create another agent to use a different provider",
        ));
    }
    Ok((profile, original_profile, provider))
}
fn project_facts<R: Snapshot>(
    kernel: &Kernel,
    cx: &mut Cx<'_, R>,
) -> Result<(
    se_types::ProjectId,
    se_types::HumanId,
    String,
    se_types::NativePath,
    super::agent_launch::LaunchWorkspace,
)> {
    let id = scope::project(cx.admission)?;
    let project = scope::require_present(
        cx.read.project(id.clone()).map_err(|e| store_error(&e))?,
        "launch project",
        "Initialize and select this project before launch.",
    )?;
    let owner = match &project.original.as_deref().unwrap_or(&project.current).body {
        EventBody::ProjectRegistered { owner, .. } => owner.clone(),
        // The rootless coordination home runs its Chief of Staff in a
        // private directory of the data home.
        EventBody::CoordinationHomeCreated { owner, name, .. } => {
            let home = kernel.command_home().ok_or_else(|| {
                scope::unreadable(
                    "Chief of Staff working directory",
                    "this call has no data home",
                )
            })?;
            let cwd = se_types::NativePath::from_local(crate::chief::working_directory(home))?;
            return Ok((
                id,
                owner.clone(),
                name.clone(),
                cwd,
                super::agent_launch::LaunchWorkspace::CoordinationHome,
            ));
        }
        _ => {
            return Err(scope::unreadable(
                "launch project owner",
                "original owner registration is unavailable",
            ));
        }
    };
    let (project_name, roots) = match project.current.body {
        EventBody::ProjectRegistered { name, roots, .. }
        | EventBody::ProjectUpdated { name, roots, .. } => (name, roots),
        EventBody::ProjectMoved { name, to, .. } => (name, vec![to.clone()]),
        _ => return Err(SeError::invalid("launch project", "an active project")),
    };
    let cwd = roots
        .first()
        .ok_or_else(|| scope::missing_project_root("launch project"))?
        .path
        .clone();
    Ok((
        id,
        owner,
        project_name,
        cwd,
        super::agent_launch::LaunchWorkspace::Repository,
    ))
}
fn launch_seed<R: Snapshot>(
    kernel: &Kernel,
    cx: &mut Cx<'_, R>,
    input: &AgentLaunch,
    agent: &AgentId,
) -> Result<(se_types::EventId, bool)> {
    let replay = match cx
        .read
        .operation_receipt(cx.admission.actor.clone(), input.idempotency_key.clone())
        .map_err(|e| store_error(&e))?
    {
        Read::Absent { .. } => None,
        read => Some(scope::require_present(
            read,
            "launch request receipt",
            scope::COMMITTED_READ_RECOVERY,
        )?),
    };
    let replayed = replay.is_some();
    let seed = match replay {
        None => kernel.facts()?.event.clone(),
        Some(value) => {
            let event = super::receipt::committed_event(cx.read, &value)?;
            if !matches!(
                event.body,
                EventBody::SessionPrepared {
                    agent: ref target,
                    ..
                } if target == agent
            ) {
                return Err(SeError::invalid(
                    "launch request key",
                    "the original launch target and request arguments",
                ));
            }
            event.header.event
        }
    };
    Ok((seed, replayed))
}
fn private_resume_refusal(
    input: &AgentLaunch,
    identity: &LaunchIdentity,
    provider: se_store::Provider,
    reason: &str,
) -> SeError {
    let detach = input.detach
        || matches!(
            provider,
            se_store::Provider::Grapt | se_store::Provider::Acp
        );
    let mut command =
        super::AgentCommand::launch(&identity.agent, None, Some(&identity.project), false)
            .with_detach(detach);
    if let Some(ResumeSelection::Session(session)) = &input.resume {
        command = command.with_resume_session(session);
    }
    SeError::new(Detail::CapabilityInvalid(CapabilityInvalid {
        subject: format!("saved conversation for {}", identity.name),
        reason: reason.into(),
        next_step: format!(
            "Omit resume to launch a fresh conversation for this agent, or ask the project Owner to resume its saved conversation from their own terminal with the same StateEngine home: `{}`.",
            command.command
        ),
    }))
}
fn select_conversation<R: Snapshot>(
    cx: &mut Cx<'_, R>,
    input: &AgentLaunch,
    control: &mut se_store::ControlTarget,
    (profile, original_profile): (&se_store::Profile, &se_store::Profile),
    identity: &LaunchIdentity,
    replayed: bool,
) -> Result<Read<ProviderSessionId>> {
    if replayed {
        return Ok(Read::Unknown {
            what: "a launch retry reuses its original outcome; no new conversation was selected"
                .into(),
        });
    }
    if input.fresh() {
        return Ok(Read::Absent {
            checked:
                "launch starts a fresh provider conversation unless resume is explicitly requested"
                    .into(),
        });
    }
    // A create grant launches another agent fresh only. Reopening its saved
    // conversation needs the active captain and a saved agent; the store
    // rechecks that in the transaction that writes the preparation.
    if matches!(&cx.admission.actor, Actor::Agent(caller) if caller != &identity.agent) {
        match cx.read.admit_resume(identity.agent.clone()) {
            Ok(()) => (),
            Err(refused) if refused.code == se_store::StoreErrorCode::CreatorControlRefused => {
                return Err(private_resume_refusal(
                    input,
                    identity,
                    profile.provider,
                    &refused.cause,
                ));
            }
            Err(failure) => return Err(store_error(&failure)),
        }
    }
    if let Some(ResumeSelection::Session(session)) = &input.resume {
        let selected = cx
            .read
            .control_session(identity.agent.clone(), session.clone())
            .map_err(|error| store_error(&error))?;
        control.resume_session = Read::Present {
            value: scope::require_present(
                selected,
                "selected saved conversation",
                "Use a saved session ID belonging to this agent, or omit --resume for a fresh conversation.",
            )?,
        };
    }
    match super::agent_session::resumed_conversation(cx, control, (profile, original_profile), &identity.agent) {
        Ok(conversation) => Ok(conversation),
        // Authority was settled above: an agent other than the target reaches
        // here only after its resume was admitted. A refusal now is about the
        // saved history itself, so it keeps its own reason rather than being
        // reported as missing resume authority.
        Err(failure) if matches!(failure.body.detail(), Detail::CapabilityInvalid(_)) => {
            Err(failure)
        }
        Err(failure) if input.override_live => Ok(Read::Absent {
            checked: format!(
                "Forced relaunch preserves the previous history and starts a fresh conversation because the saved binding could not be resumed: {failure}"
            ),
        }),
        Err(failure) if !control.processes.is_empty() || !control.sessions.is_empty() => {
            Ok(Read::Unknown {
                what: format!(
                    "Saved conversation unavailable before live-launch confirmation: {failure}"
                ),
            })
        }
        Err(failure) => Err(SeError::new(Detail::LaunchFailed(LaunchFailed {
            subject: identity.name.clone(),
            reason: failure.to_string(),
            next_step: "Repair the saved binding before resuming, or omit --resume to preserve the old history and start a fresh conversation.".into(),
        }))),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_import_keeps_its_repair_reason_instead_of_fresh_thread_advice() -> Result<()> {
        let reference = Read::Unreadable {
            source: "retained native binding".into(),
            reason: "the committed source record cannot be read".into(),
            error: None,
        };
        let retained = imported_reference(reference.clone())?;
        assert_eq!(retained, reference);
        let error = scope::require_present(
            retained,
            "saved Codex thread",
            "Repair the retained native binding before resuming.",
        )
        .err()
        .ok_or_else(|| SeError::invalid("unreadable native history", "a refusal"))?;
        assert_eq!(error.code(), se_types::Code::SourceUnreadable);
        let rendered = format!("{error:?}");
        assert!(rendered.contains("the committed source record cannot be read"));
        assert!(!rendered.contains("--new"));
        assert!(
            imported_reference(Read::Absent {
                checked: "the historical session contains no native reference".into(),
            })
            .is_err()
        );
        Ok(())
    }
}

#[cfg(test)]
mod delegation_tests {
    use super::*;
    use se_config::config_policy::DelegationAllowEntry;
    use se_store::{EphemeralSpec, PermissionProfile, Profile};

    #[test]
    fn agent_create_and_launch_require_a_safe_allowed_profile() -> Result<()> {
        let actor = Actor::Agent(AgentId::from_parts(1, [0; 10])?);
        let mut config = ConfigFile::default();
        let profile = Profile {
            provider: se_store::Provider::Claude,
            named_profile: "default".into(),
            permission: PermissionProfile::ReadOnly,
            provider_settings: Default::default(),
            harness: None,
            model: None,
            effort: None,
            external: false,
        };
        assert!(crate::ops::agent::require_delegated_profile(&config, &profile, false).is_err());
        for lease in [
            None,
            Some(EphemeralSpec {
                one_shot: true,
                ttl_seconds: 60,
                idle_ttl: false,
                worktree: None,
            }),
        ] {
            assert!(recheck_delegated_launch(&actor, lease.as_ref(), &profile, &config).is_err());
        }
        config.delegation.allow.push(DelegationAllowEntry {
            provider: Provider::Claude,
            harness: None,
            profile: "default".into(),
        });
        crate::ops::agent::require_delegated_profile(&config, &profile, false)?;
        for lease in [
            None,
            Some(EphemeralSpec {
                one_shot: true,
                ttl_seconds: 60,
                idle_ttl: false,
                worktree: None,
            }),
        ] {
            recheck_delegated_launch(&actor, lease.as_ref(), &profile, &config)?;
            for rejected in [
                Profile {
                    external: true,
                    ..profile.clone()
                },
                Profile {
                    permission: PermissionProfile::NamedFullBypass,
                    ..profile.clone()
                },
            ] {
                assert!(
                    crate::ops::agent::require_delegated_profile(&config, &rejected, false)
                        .is_err()
                );
                assert!(
                    recheck_delegated_launch(&actor, lease.as_ref(), &rejected, &config).is_err()
                );
            }
        }
        Ok(())
    }
}

fn git_write_access(
    configuration: &ConfigFile,
    named_profile: &str,
) -> super::agent_launch::GitWriteAccess {
    if configuration
        .profiles
        .get(named_profile)
        .is_some_and(|named| named.git_write)
    {
        super::agent_launch::GitWriteAccess::Allow
    } else {
        super::agent_launch::GitWriteAccess::ReadOnly
    }
}

fn launch_delegation(actor: &Actor, owner_seat: bool) -> super::agent_launch::LaunchDelegation {
    match (actor, owner_seat) {
        (Actor::Agent(_), true) => super::agent_launch::LaunchDelegation::OwnerSeat,
        (Actor::Agent(_), false) => super::agent_launch::LaunchDelegation::Local,
        (Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_), _) => {
            super::agent_launch::LaunchDelegation::None
        }
    }
}
