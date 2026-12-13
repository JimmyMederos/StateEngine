//! Atomic durable identity/profile creation; starting a process is a separate
//! custody operation. Configuration here is an already resolved adapter fact.
use super::{
    administration::{AgentCreate, AgentRename},
    inputs::Validate,
};
use crate::{
    commit::Cx,
    dispatch::{Kernel, admitted},
    scope,
    store_error::store_error,
};
use se_config::config_policy::{ConfigFile, EffectiveSandbox, Provider};
use se_store::{
    Actor, AtomicBatch, EphemeralSpec, EventBody, Expected, PermissionProfile, PrincipalKind,
    Profile, Snapshot,
};
use se_types::{AgentId, Detail, IdempotencyKey, Read, Result, SeError, details};

pub struct AgentCreateThen {
    pub(crate) request: IdempotencyKey,
}
impl AgentCreateThen {
    pub fn request(&self) -> &IdempotencyKey {
        &self.request
    }
}
pub fn create<R: Snapshot>(
    kernel: &Kernel,
    input: AgentCreate,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<(AtomicBatch, AgentCreateThen)> {
    input.validate()?;
    configuration.validate()?;
    admitted(cx)?;
    let project = scope::require_present(
        cx.read
            .project(scope::project(cx.admission)?)
            .map_err(|error| store_error(&error))?,
        "agent creation project",
        "Select an initialized project in this data home before adding an agent.",
    )?;
    let original = project.original.as_deref().unwrap_or(&project.current);
    let EventBody::ProjectRegistered { owner, .. } = &original.body else {
        return Err(scope::unreadable(
            "agent creation project",
            "original owner registration is unavailable",
        ));
    };
    let (delegated, parent) = match &cx.admission.actor {
        Actor::Human(human) if human == owner => (None, None),
        Actor::Agent(caller) => {
            let caller = caller.clone();
            super::delegate::require_delegate_authority("agent.create", cx)?;
            let (parent, parent_rev) = caller_profile(&caller, cx)?;
            (
                Some(delegated_write(configuration, None, Some(parent_rev))),
                Some(parent),
            )
        }
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            return Err(SeError::new(Detail::OwnerRequired(
                details::OwnerRequired {
                    op: "agent.create".into(),
                },
            )));
        }
    };
    let normalized = serde_json::to_value(&input)
        .map_err(|error| scope::unreadable("agent creation intent", &error.to_string()))?;
    let profile = new_profile(configuration, &input)?;
    if let Some(parent) = &parent {
        require_delegated_profile(configuration, &profile, false)?;
        require_within_parent_preset(
            configuration,
            parent,
            profile.provider.into(),
            &profile.named_profile,
        )?;
    }
    let facts = kernel.facts()?;
    let agent = facts.agent.clone();
    let identity = kernel.event(
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent.clone()),
            kind: PrincipalKind::Agent,
            owner: owner.clone(),
            created_by: Some(cx.admission.actor.clone()),
            name: input.name,
            role: String::new(),
            ephemeral: delegated.map(|policy| EphemeralSpec {
                one_shot: false,
                ttl_seconds: policy.ttl_seconds,
            }),
            expected: Expected::Absent,
        },
        cx,
    )?;
    let mut profile = kernel.event(
        EventBody::ProfileSaved {
            agent,
            profile,
            expected: Expected::Absent,
        },
        cx,
    )?;
    profile.header.event = facts.profile_event.clone();
    let key = input.idempotency_key;
    let mut batch = kernel.batch("agent.create", key.clone(), normalized, identity, cx)?;
    batch.events.push(profile);
    batch.delegated = delegated;
    Ok((batch, AgentCreateThen { request: key }))
}

/// The saved launch profile for a new agent: its provider or harness, the
/// named permission profile resolved against this machine's configuration,
/// and the configured default model when none is named.
pub(crate) fn new_profile(configuration: &ConfigFile, input: &AgentCreate) -> Result<Profile> {
    let binding =
        crate::harness_selection::resolve(configuration, input.provider, input.harness.as_deref())?;
    let provider = binding.provider;
    input.provider_settings.validate(provider)?;
    let defaults = configuration.provider(provider);
    let named_profile = input.profile.as_deref().unwrap_or(&defaults.profile);
    let permission = match configuration
        .resolve_profile(named_profile, provider, false)?
        .sandbox
    {
        EffectiveSandbox::ReadOnly => PermissionProfile::ReadOnly,
        EffectiveSandbox::WorkspaceWrite => PermissionProfile::WorkspaceWrite,
        EffectiveSandbox::Bypass => PermissionProfile::NamedFullBypass,
    };
    Ok(Profile {
        provider_settings: *input.provider_settings.clone(),
        provider: provider.into(),
        model: input
            .model
            .clone()
            .or_else(|| (!defaults.model.is_empty()).then(|| defaults.model.clone())),
        permission,
        harness: binding.harness,
        named_profile: named_profile.to_owned(),
        effort: None,
        external: input.external,
    })
}

pub(super) fn require_delegated_profile(
    configuration: &ConfigFile,
    profile: &Profile,
    remote: bool,
) -> Result<()> {
    if profile.external || profile.permission == PermissionProfile::NamedFullBypass {
        return Err(SeError::invalid(
            "delegated profile",
            "a non-external profile without full bypass",
        ));
    }
    if !profile.provider_settings.is_empty() {
        return Err(SeError::invalid(
            "provider_settings",
            "delegated agents cannot use custom provider settings or base_url",
        ));
    }
    if remote {
        configuration
            .delegation
            .require_remote_allowed(profile.provider.into(), &profile.named_profile)
    } else {
        configuration
            .delegation
            .require_allowed(profile.provider.into(), &profile.named_profile)
    }
}

/// Load the calling agent's current saved profile and its revision.
pub(crate) fn caller_profile<R: Snapshot>(
    caller: &AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<(Profile, se_store::Revision)> {
    let saved = scope::require_present(
        cx.read
            .profile(caller.clone())
            .map_err(|error| store_error(&error))?,
        "calling agent profile",
        "Save a profile for the calling agent before delegating.",
    )?;
    let revision = saved.revision;
    let EventBody::ProfileSaved { profile, .. } = saved.current.body else {
        return Err(scope::unreadable(
            "calling agent profile",
            "profile projection has the wrong event kind",
        ));
    };
    Ok((profile, revision))
}

/// Fail closed: a delegated agent may never receive a wider preset than its parent.
pub fn require_within_parent_preset(
    configuration: &ConfigFile,
    parent: &Profile,
    child_provider: Provider,
    child_named_profile: &str,
) -> Result<()> {
    let parent_preset = if parent.permission == PermissionProfile::ReadOnly {
        se_config::config_policy::Preset::Locked
    } else {
        configuration
            .resolve_profile(&parent.named_profile, parent.provider.into(), true)?
            .preset
    };
    let child_preset = configuration
        .resolve_profile(child_named_profile, child_provider, true)?
        .preset;
    if child_preset > parent_preset {
        return Err(SeError::new(Detail::CapabilityInvalid(
            details::CapabilityInvalid {
                subject: "delegation".into(),
                reason: format!(
                    "delegated agent cannot use preset '{}' because parent agent is limited to preset '{}'",
                    child_preset.name(),
                    parent_preset.name()
                ),
                next_step: format!(
                    "Choose a profile at or below preset '{}', or widen the parent's preset as Owner.",
                    parent_preset.name()
                ),
            },
        )));
    }
    Ok(())
}

pub(crate) fn delegated_write(
    configuration: &ConfigFile,
    launch_profile: Option<se_store::Revision>,
    parent_profile: Option<se_store::Revision>,
) -> se_store::DelegatedWrite {
    se_store::DelegatedWrite {
        max_active_children: configuration.delegation.max_active_per_parent(),
        ttl_seconds: configuration.delegation.ttl_seconds(),
        max_depth: configuration.delegation.max_depth(),
        launch_profile,
        parent_profile,
        allow_captain_owner_profiles: configuration.delegation.allow_captain_owner_profiles,
    }
}

pub fn committed<R: Snapshot>(
    then: AgentCreateThen,
    receipt: se_store::CommitReceipt,
    cx: &mut Cx<'_, R>,
) -> Result<super::AgentReceipt> {
    super::receipt::receipt_key(&receipt, &then.request, "agent creation receipt")?;
    let event = super::receipt::committed_event(cx.read, &receipt)?;
    if event.header.scope != cx.admission.scope || event.header.actor != cx.admission.actor {
        return Err(scope::unreadable(
            "agent creation receipt",
            "committed scope/actor differs",
        ));
    }
    let commit = super::receipt::write_fields(&receipt, &event)?;
    let EventBody::PrincipalRegistered {
        principal: Actor::Agent(agent),
        name,
        ..
    } = event.body
    else {
        return Err(scope::unreadable(
            "agent creation receipt",
            "primary event is not an agent registration",
        ));
    };
    let mut profile = None;
    for id in &receipt.events {
        let member = scope::require_present(
            cx.read
                .event(id.clone())
                .map_err(|error| store_error(&error))?,
            "agent receipt member",
            scope::COMMITTED_READ_RECOVERY,
        )?;
        if let EventBody::ProfileSaved {
            agent: target,
            profile: saved,
            ..
        } = member.body
        {
            if target != agent
                || profile.is_some()
                || member.header.scope != cx.admission.scope
                || member.header.actor != cx.admission.actor
            {
                return Err(scope::unreadable(
                    "agent profile receipt",
                    "member does not match its original creation",
                ));
            }
            profile = Some(saved);
        }
    }
    let profile = profile.ok_or_else(|| {
        scope::unreadable(
            "agent creation receipt",
            "atomic original profile event is absent",
        )
    })?;
    let provider = Provider::from(profile.provider);
    Ok(super::AgentReceipt {
        commit,
        action: super::AgentAction::Create,
        outcome: if receipt.state == se_store::CommitState::Committed {
            super::AgentOutcome::Created
        } else {
            super::AgentOutcome::Existing
        },
        agent: super::AgentReceiptValue {
            harness: profile.harness,
            id: agent,
            name,
            provider,
            model: profile.model,
            profile: profile.named_profile,
        },
        previous_name: None,
        process_started: super::NoProcessStarted,
    })
}

pub struct AgentRenameThen {
    pub(crate) request: IdempotencyKey,
    pub(crate) agent: AgentId,
    pub(crate) previous_name: String,
}
fn replay_target<R: Snapshot>(key: &IdempotencyKey, cx: &mut Cx<'_, R>) -> Result<Option<AgentId>> {
    let receipt = cx
        .read
        .operation_receipt(cx.admission.actor.clone(), key.clone())
        .map_err(|error| store_error(&error))?;
    match receipt {
        Read::Present { value } => {
            let event = super::receipt::committed_event(cx.read, &value)?;
            match event.body {
                EventBody::PrincipalRenamed {
                    principal: Actor::Agent(agent),
                    ..
                } => Ok(Some(agent)),
                _ => Err(SeError::new(se_types::Detail::IdempotencyKeyReused(
                    se_types::details::IdempotencyKeyReused {
                        key: key.to_string(),
                        original_event: value.primary_event,
                    },
                ))),
            }
        }
        Read::Absent { .. } => Ok(None),
        other => {
            scope::require_present(
                other,
                "agent rename request identity",
                "Read the original agent rename request in this project and retry with the same --key; do not allocate a new key.",
            )?;
            Ok(None)
        }
    }
}
pub fn rename<R: Snapshot>(
    kernel: &Kernel,
    input: AgentRename,
    cx: &mut Cx<'_, R>,
) -> Result<(AtomicBatch, AgentRenameThen)> {
    input.validate()?;
    admitted(cx)?;
    if !matches!(cx.admission.actor, Actor::Human(_)) {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired {
                op: "agent.rename".into(),
            },
        )));
    }
    let agent = match replay_target(&input.idempotency_key, cx)? {
        Some(agent) => agent,
        None => match scope::selected_actor(cx, &input.agent)? {
            Actor::Agent(agent) => agent,
            Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
                return Err(SeError::invalid(
                    "agent selector",
                    "a saved agent, not the owner",
                ));
            }
        },
    };
    let principal = scope::require_present(
        cx.read
            .principal(Actor::Agent(agent.clone()))
            .map_err(|error| store_error(&error))?,
        "agent rename target",
        "Select an existing saved agent in this project, using its exact agent ID or registered name.",
    )?;
    let previous_name = match &principal.current.body {
        EventBody::PrincipalRegistered { name, .. } | EventBody::PrincipalRenamed { name, .. } => {
            name.clone()
        }
        _ => {
            return Err(scope::unreadable(
                "agent rename target",
                "current event is not principal registration or rename",
            ));
        }
    };
    let intent = serde_json::to_value(&input)
        .map_err(|error| scope::unreadable("agent rename intent", &error.to_string()))?;
    let body = EventBody::PrincipalRenamed {
        principal: Actor::Agent(agent.clone()),
        name: input.name,
        expected: Expected::Revision(principal.revision),
    };
    let event = kernel.event(body, cx)?;
    let batch = kernel.batch(
        "agent.rename",
        input.idempotency_key.clone(),
        intent,
        event,
        cx,
    )?;
    Ok((
        batch,
        AgentRenameThen {
            request: input.idempotency_key,
            agent,
            previous_name,
        },
    ))
}
pub fn rename_committed<R: Snapshot>(
    then: AgentRenameThen,
    receipt: se_store::CommitReceipt,
    cx: &mut Cx<'_, R>,
) -> Result<super::AgentReceipt> {
    super::receipt::receipt_key(&receipt, &then.request, "agent rename receipt")?;
    let event = super::receipt::committed_event(cx.read, &receipt)?;
    if event.header.scope != cx.admission.scope || event.header.actor != cx.admission.actor {
        return Err(scope::unreadable(
            "agent rename receipt",
            "committed scope/actor differs",
        ));
    }
    let commit = super::receipt::write_fields(&receipt, &event)?;
    let EventBody::PrincipalRenamed {
        principal: Actor::Agent(agent),
        name,
        ..
    } = event.body
    else {
        return Err(scope::unreadable(
            "agent rename receipt",
            "primary event is not an agent rename",
        ));
    };
    if agent != then.agent {
        return Err(scope::unreadable(
            "agent rename receipt",
            "committed principal differs from the planned target",
        ));
    }
    let saved = scope::require_present(
        cx.read
            .profile(agent.clone())
            .map_err(|error| store_error(&error))?,
        "agent rename profile",
        scope::COMMITTED_READ_RECOVERY,
    )?;
    let EventBody::ProfileSaved {
        profile,
        agent: target,
        ..
    } = saved.current.body
    else {
        return Err(scope::unreadable(
            "agent rename profile",
            "current event is not a saved profile",
        ));
    };
    if target != agent {
        return Err(scope::unreadable(
            "agent rename profile",
            "saved profile differs from the renamed agent",
        ));
    }
    let provider = Provider::from(profile.provider);
    let outcome = match receipt.state {
        se_store::CommitState::Committed if name != then.previous_name => {
            super::AgentOutcome::Renamed
        }
        _ => super::AgentOutcome::Unchanged,
    };
    Ok(super::AgentReceipt {
        commit,
        action: super::AgentAction::Rename,
        outcome,
        agent: super::AgentReceiptValue {
            harness: profile.harness,
            id: agent,
            name,
            provider,
            model: profile.model,
            profile: profile.named_profile,
        },
        previous_name: Some(then.previous_name),
        process_started: super::NoProcessStarted,
    })
}
