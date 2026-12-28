//! Renaming an agent: its identity, history and creator stay the same.
use crate::{
    commit::Cx,
    dispatch::{Kernel, admitted},
    ops::{
        self, AgentAction, AgentOutcome, AgentReceipt, AgentReceiptValue, NoProcessStarted,
        administration::AgentRename, inputs::Validate, tenure,
    },
    scope,
    store_error::store_error,
};
use se_config::config_policy::Provider;
use se_store::{Actor, AtomicBatch, EventBody, Expected, Snapshot};
use se_types::{AgentId, Detail, IdempotencyKey, Read, Result, SeError, details};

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
            let event = ops::receipt::committed_event(cx.read, &value)?;
            match event.body {
                EventBody::PrincipalRenamed {
                    principal: Actor::Agent(agent),
                    ..
                } => Ok(Some(agent)),
                _ => Err(SeError::new(Detail::IdempotencyKeyReused(
                    details::IdempotencyKeyReused {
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
            Actor::Agent(agent) => {
                ops::agent_transfer::refuse_moved("agent.rename", &agent, cx.read)?;
                agent
            }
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
    let (previous_name, current_role) = super::principal_name_role(&principal)?;
    let intent = serde_json::to_value(&input)
        .map_err(|error| scope::unreadable("agent rename intent", &error.to_string()))?;
    let body = EventBody::PrincipalRenamed {
        principal: Actor::Agent(agent.clone()),
        name: input.name,
        role: Some(current_role.unwrap_or_default()),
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
) -> Result<AgentReceipt> {
    ops::receipt::receipt_key(&receipt, &then.request, "agent rename receipt")?;
    let event = ops::receipt::committed_event(cx.read, &receipt)?;
    if event.header.scope != cx.admission.scope || event.header.actor != cx.admission.actor {
        return Err(scope::unreadable(
            "agent rename receipt",
            "committed scope/actor differs",
        ));
    }
    let commit = ops::receipt::write_fields(&receipt, &event)?;
    let EventBody::PrincipalRenamed {
        principal: Actor::Agent(agent),
        name,
        role,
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
    let idle_ttl_seconds = tenure::read_idle_ttl(&agent, cx)?;
    let provider = Provider::from(profile.provider);
    let outcome = match receipt.state {
        se_store::CommitState::Committed if name != then.previous_name => AgentOutcome::Renamed,
        _ => AgentOutcome::Unchanged,
    };
    Ok(AgentReceipt {
        commit,
        action: AgentAction::Rename,
        outcome,
        agent: AgentReceiptValue {
            harness: profile.harness,
            id: agent,
            name,
            provider,
            model: profile.model,
            reasoning_effort: profile
                .provider_settings
                .reasoning_effort
                .or(profile.effort),
            profile: profile.named_profile,
            role: role.and_then(|value| (!value.is_empty()).then_some(value)),
            idle_ttl_seconds,
        },
        previous_name: Some(then.previous_name),
        process_started: NoProcessStarted,
    })
}
