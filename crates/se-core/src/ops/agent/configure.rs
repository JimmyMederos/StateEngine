//! Atomic Owner-only reconfiguration of a saved agent's harness, model,
//! reasoning effort, permission profile, and/or role.
use crate::{
    admission::HumanTerminal,
    commit::Cx,
    dispatch::{Kernel, admitted},
    ops::{
        self, AgentAction, AgentOutcome, AgentReceipt, AgentReceiptValue, NoProcessStarted,
        administration::AgentConfigure, agent_config, agent_launch, inputs::Validate, tenure,
    },
    scope,
    store_error::store_error,
};
use se_config::config_policy::{ConfigFile, Provider};
use se_store::{
    Actor, AtomicBatch, CommitReceipt, CommitState, EventBody, Expected, InputText, Profile,
    Snapshot, StoredEvent,
};
use se_types::{AgentId, Detail, IdempotencyKey, Read, Result, SeError, details};

pub struct AgentConfigureThen {
    pub(crate) request: IdempotencyKey,
    pub(crate) agent: AgentId,
    pub(crate) changed: bool,
}

impl AgentConfigureThen {
    pub fn request(&self) -> &IdempotencyKey {
        &self.request
    }
}

fn replay_event<R: Snapshot>(
    key: &IdempotencyKey,
    cx: &mut Cx<'_, R>,
) -> Result<Option<(AgentId, StoredEvent)>> {
    let receipt = cx
        .read
        .operation_receipt(cx.admission.actor.clone(), key.clone())
        .map_err(|error| store_error(&error))?;
    match receipt {
        Read::Present { value } => {
            let event = ops::receipt::committed_event(cx.read, &value)?;
            let agent = match &event.body {
                EventBody::ProfileSaved { agent, .. } => agent.clone(),
                EventBody::PrincipalRoleUpdated {
                    principal: Actor::Agent(agent),
                    ..
                } => agent.clone(),
                _ => {
                    return Err(SeError::new(Detail::IdempotencyKeyReused(
                        details::IdempotencyKeyReused {
                            key: key.to_string(),
                            original_event: value.primary_event,
                        },
                    )));
                }
            };
            Ok(Some((agent, event)))
        }
        Read::Absent { .. } => Ok(None),
        other => {
            scope::require_present(
                other,
                "agent configure request identity",
                "Read the original agent configure request in this project and retry with the same --key; do not allocate a new key.",
            )?;
            Ok(None)
        }
    }
}

fn replay_batch<R: Snapshot>(
    kernel: &Kernel,
    input: &AgentConfigure,
    original: StoredEvent,
    cx: &mut Cx<'_, R>,
) -> Result<AtomicBatch> {
    let intent = serde_json::to_value(input)
        .map_err(|error| scope::unreadable("agent configure intent", &error.to_string()))?;
    let body: EventBody<InputText> = match original.body {
        EventBody::ProfileSaved {
            agent,
            profile,
            expected,
        } => EventBody::ProfileSaved {
            agent,
            profile,
            expected,
        },
        EventBody::PrincipalRoleUpdated {
            principal,
            name,
            role,
            expected,
        } => EventBody::PrincipalRoleUpdated {
            principal,
            name,
            role,
            expected,
        },
        _ => {
            return Err(scope::unreadable(
                "agent configure replay",
                "original event is neither a saved profile nor a role update",
            ));
        }
    };
    let event = kernel.event(body, cx)?;
    kernel.batch(
        "agent.configure",
        input.idempotency_key.clone(),
        intent,
        event,
        cx,
    )
}

pub fn configure<R: Snapshot>(
    kernel: &Kernel,
    input: AgentConfigure,
    configuration: &ConfigFile,
    terminal: &HumanTerminal,
    cx: &mut Cx<'_, R>,
) -> Result<(AtomicBatch, AgentConfigureThen)> {
    input.validate()?;
    configuration.validate()?;
    admitted(cx)?;
    if !matches!(cx.admission.actor, Actor::Human(_)) || cx.admission.session.is_some() {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired {
                op: "agent.configure".into(),
            },
        )));
    }
    if cx
        .read
        .coordination_home_owner()
        .map_err(|error| store_error(&error))?
        .is_some()
    {
        return Err(SeError::invalid(
            "project",
            "a repository project, not the Chief of Staff's coordination home. Select a repository project with --project; Chief of Staff settings are chosen at `se chief init` and cannot be changed here",
        ));
    }
    if let Some((agent, original)) = replay_event(&input.idempotency_key, cx)? {
        let batch = replay_batch(kernel, &input, original, cx)?;
        return Ok((
            batch,
            AgentConfigureThen {
                request: input.idempotency_key,
                agent,
                changed: false,
            },
        ));
    }
    let target = load_configure_target(&input.agent, cx)?;
    let current_provider = Provider::from(target.profile.provider);
    agent_launch::check_expected_profile_settings(
        "agent.configure",
        input.expected_harness.as_deref(),
        input.expected_model.as_deref(),
        input.expected_profile.as_deref(),
        &target.profile,
        current_provider,
        configuration,
    )?;
    let (new_provider, new_harness) = match input.harness.as_deref() {
        Some(requested) => {
            let binding = crate::harness_selection::resolve(configuration, None, Some(requested))?;
            (binding.provider, binding.harness)
        }
        None => (current_provider, target.profile.harness.clone()),
    };
    let harness_changed = new_provider != current_provider || new_harness != target.profile.harness;
    let next_profile = build_next_profile(
        configuration,
        &target.profile,
        new_provider,
        new_harness,
        harness_changed,
        &input,
        terminal,
    )?;
    build_configure_batch(kernel, input, target, next_profile, cx)
}

struct ConfigureTarget {
    agent: AgentId,
    name: String,
    role: Option<String>,
    profile: Profile,
    profile_rev: se_store::Revision,
    profile_cause: se_types::EventId,
    principal_rev: se_store::Revision,
    principal_cause: se_types::EventId,
}

fn load_configure_target<R: Snapshot>(
    selector: &str,
    cx: &mut Cx<'_, R>,
) -> Result<ConfigureTarget> {
    let agent = match scope::selected_actor(cx, selector)? {
        Actor::Agent(agent) => agent,
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            return Err(SeError::invalid(
                "agent selector",
                "a saved agent, not the owner",
            ));
        }
    };
    if cx
        .read
        .principal_retired(agent.clone())
        .map_err(|error| store_error(&error))?
    {
        return Err(ops::agent_transfer::closed_refusal(
            "agent.configure",
            &agent,
            cx.read,
        ));
    }
    let principal = scope::require_present(
        cx.read
            .principal(Actor::Agent(agent.clone()))
            .map_err(|error| store_error(&error))?,
        "agent configure target",
        "Select an existing saved agent in this project, using its exact agent ID or registered name.",
    )?;
    let saved_profile = scope::require_present(
        cx.read
            .profile(agent.clone())
            .map_err(|error| store_error(&error))?,
        "agent configure profile",
        "Select an existing saved agent with a saved profile in this project.",
    )?;
    let (name, role) = super::principal_name_role(&principal)?;
    let EventBody::ProfileSaved { profile, .. } = saved_profile.current.body else {
        return Err(scope::unreadable(
            "agent configure profile",
            "current event is not a saved profile",
        ));
    };
    Ok(ConfigureTarget {
        agent,
        name,
        role,
        profile,
        profile_rev: saved_profile.revision,
        profile_cause: saved_profile.current.header.event,
        principal_rev: principal.revision,
        principal_cause: principal.current.header.event,
    })
}

fn build_configure_batch<R: Snapshot>(
    kernel: &Kernel,
    input: AgentConfigure,
    target: ConfigureTarget,
    next_profile: Profile,
    cx: &mut Cx<'_, R>,
) -> Result<(AtomicBatch, AgentConfigureThen)> {
    let profile_requested = input.harness.is_some()
        || input.model.is_some()
        || input.reasoning_effort.is_some()
        || input.profile.is_some();
    let role_requested = input.role.is_some();
    let next_role = input.role.as_deref().map(|value| value.trim().to_owned());
    let changed = (profile_requested && next_profile != target.profile)
        || (role_requested && next_role.as_deref() != Some(target.role.as_deref().unwrap_or("")));
    let intent = serde_json::to_value(&input)
        .map_err(|error| scope::unreadable("agent configure intent", &error.to_string()))?;
    let facts = kernel.facts()?;
    let mut events = Vec::with_capacity(2);
    if profile_requested {
        let mut event = kernel.event(
            EventBody::ProfileSaved {
                agent: target.agent.clone(),
                profile: next_profile,
                expected: Expected::Revision(target.profile_rev),
            },
            cx,
        )?;
        event.header.cause = Some(target.profile_cause);
        events.push(event);
    }
    if role_requested {
        let mut event = kernel.event(
            EventBody::PrincipalRoleUpdated {
                principal: Actor::Agent(target.agent.clone()),
                name: target.name,
                role: next_role.unwrap_or_default(),
                expected: Expected::Revision(target.principal_rev),
            },
            cx,
        )?;
        event.header.cause = Some(target.principal_cause);
        if !events.is_empty() {
            event.header.event = facts.profile_event.clone();
        }
        events.push(event);
    }
    let mut iter = events.into_iter();
    let first = iter.next().ok_or_else(|| {
        SeError::invalid(
            "agent.configure",
            "at least one setting to update (harness, model, reasoning_effort, profile, or role)",
        )
    })?;
    let mut batch = kernel.batch(
        "agent.configure",
        input.idempotency_key.clone(),
        intent,
        first,
        cx,
    )?;
    batch.events.extend(iter);
    Ok((
        batch,
        AgentConfigureThen {
            request: input.idempotency_key,
            agent: target.agent,
            changed,
        },
    ))
}

fn build_next_profile(
    configuration: &ConfigFile,
    current: &Profile,
    new_provider: Provider,
    new_harness: Option<String>,
    harness_changed: bool,
    input: &AgentConfigure,
    terminal: &HumanTerminal,
) -> Result<Profile> {
    let mut next = if harness_changed {
        let defaults = configuration.provider(new_provider);
        let model = match input.model.as_deref() {
            None => (!defaults.model.is_empty()).then(|| defaults.model.clone()),
            Some("") => None,
            Some(model) => Some(model.to_owned()),
        };
        let reasoning_effort = match input.reasoning_effort.as_deref() {
            None | Some("") => None,
            Some(effort) => Some(effort.to_owned()),
        };
        Profile {
            provider_settings: se_types::ProviderSettings {
                reasoning_effort,
                ..Default::default()
            },
            provider: new_provider.into(),
            harness: new_harness.clone(),
            model,
            permission: current.permission,
            named_profile: current.named_profile.clone(),
            effort: None,
            external: current.external,
        }
    } else {
        let mut next = current.clone();
        if let Some(model) = input.model.as_deref() {
            next.model = (!model.is_empty()).then(|| model.to_owned());
        }
        if let Some(effort) = input.reasoning_effort.as_deref() {
            next.effort = None;
            next.provider_settings.reasoning_effort =
                (!effort.is_empty()).then(|| effort.to_owned());
        }
        next
    };

    if harness_changed || input.profile.is_some() {
        let target_profile = input.profile.as_deref().unwrap_or(&current.named_profile);
        let resolved = configuration.resolve_profile(target_profile, new_provider, true)?;
        if new_provider == Provider::Acp {
            let effective_harness = new_harness
                .as_deref()
                .or(configuration.acp.harness.as_deref());
            if effective_harness.is_some() {
                configuration.acp_settings(effective_harness, target_profile)?;
            }
        }
        if agent_config::profile_is_custom_bypass(target_profile, Some(configuration))
            && let HumanTerminal::Refused { reason } = terminal
        {
            return Err(SeError::new(Detail::HumanTerminalRequired(
                details::HumanTerminalRequired {
                    op: "agent.configure".into(),
                    reason: reason.clone(),
                },
            )));
        }
        next.named_profile = target_profile.to_owned();
        next.permission = super::permission_of(&resolved);
    }

    next.provider_settings.validate(new_provider)?;
    Ok(next)
}

pub fn configure_committed<R: Snapshot>(
    then: AgentConfigureThen,
    receipt: CommitReceipt,
    cx: &mut Cx<'_, R>,
) -> Result<AgentReceipt> {
    ops::receipt::receipt_key(&receipt, &then.request, "agent configure receipt")?;
    let primary = ops::receipt::committed_event(cx.read, &receipt)?;
    if primary.header.scope != cx.admission.scope || primary.header.actor != cx.admission.actor {
        return Err(scope::unreadable(
            "agent configure receipt",
            "committed scope/actor differs",
        ));
    }
    let commit = ops::receipt::write_fields(&receipt, &primary)?;
    let (committed_profile, committed_role) =
        read_committed_members(&receipt.events, &then.agent, cx)?;
    let profile = match committed_profile {
        Some(profile) => profile,
        None => load_saved_profile(&then.agent, cx)?,
    };
    let (name, role) = match committed_role {
        Some((_, name, role)) => (name, role),
        None => {
            let principal = scope::require_present(
                cx.read
                    .principal(Actor::Agent(then.agent.clone()))
                    .map_err(|error| store_error(&error))?,
                "agent configure identity",
                scope::COMMITTED_READ_RECOVERY,
            )?;
            super::principal_name_role(&principal)?
        }
    };
    let idle_ttl_seconds = tenure::read_idle_ttl(&then.agent, cx)?;
    let provider = Provider::from(profile.provider);
    let reasoning_effort = profile
        .provider_settings
        .reasoning_effort
        .or(profile.effort);
    let outcome = match receipt.state {
        CommitState::Committed if then.changed => AgentOutcome::Configured,
        _ => AgentOutcome::Unchanged,
    };
    Ok(AgentReceipt {
        commit,
        action: AgentAction::Configure,
        outcome,
        agent: AgentReceiptValue {
            harness: profile.harness,
            id: then.agent,
            name,
            provider,
            model: profile.model,
            reasoning_effort,
            profile: profile.named_profile,
            role,
            idle_ttl_seconds,
        },
        previous_name: None,
        process_started: NoProcessStarted,
    })
}

type CommittedMembers = (Option<Profile>, Option<(AgentId, String, Option<String>)>);

fn read_committed_members<R: Snapshot>(
    events: &[se_types::EventId],
    expected_agent: &AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<CommittedMembers> {
    let mut committed_profile: Option<Profile> = None;
    let mut committed_role: Option<(AgentId, String, Option<String>)> = None;
    for id in events {
        let member = scope::require_present(
            cx.read
                .event(id.clone())
                .map_err(|error| store_error(&error))?,
            "agent configure receipt member",
            scope::COMMITTED_READ_RECOVERY,
        )?;
        if member.header.scope != cx.admission.scope || member.header.actor != cx.admission.actor {
            return Err(scope::unreadable(
                "agent configure receipt",
                "member scope/actor differs",
            ));
        }
        match member.body {
            EventBody::ProfileSaved { agent, profile, .. } => {
                if &agent != expected_agent || committed_profile.is_some() {
                    return Err(scope::unreadable(
                        "agent configure receipt",
                        "committed profile differs from planned target",
                    ));
                }
                committed_profile = Some(profile);
            }
            EventBody::PrincipalRoleUpdated {
                principal: Actor::Agent(agent),
                name,
                role,
                ..
            } => {
                if &agent != expected_agent || committed_role.is_some() {
                    return Err(scope::unreadable(
                        "agent configure receipt",
                        "committed role differs from planned target",
                    ));
                }
                committed_role = Some((agent, name, (!role.is_empty()).then_some(role)));
            }
            _ => {
                return Err(scope::unreadable(
                    "agent configure receipt",
                    "unexpected event kind in agent configure batch",
                ));
            }
        }
    }
    if committed_profile.is_none() && committed_role.is_none() {
        return Err(scope::unreadable(
            "agent configure receipt",
            "batch contains neither profile nor role update",
        ));
    }
    Ok((committed_profile, committed_role))
}

fn load_saved_profile<R: Snapshot>(agent: &AgentId, cx: &mut Cx<'_, R>) -> Result<Profile> {
    let saved = scope::require_present(
        cx.read
            .profile(agent.clone())
            .map_err(|error| store_error(&error))?,
        "agent configure profile",
        scope::COMMITTED_READ_RECOVERY,
    )?;
    let EventBody::ProfileSaved {
        profile,
        agent: target,
        ..
    } = saved.current.body
    else {
        return Err(scope::unreadable(
            "agent configure profile",
            "current event is not a saved profile",
        ));
    };
    if &target != agent {
        return Err(scope::unreadable(
            "agent configure profile",
            "saved profile differs from configured agent",
        ));
    }
    Ok(profile)
}
