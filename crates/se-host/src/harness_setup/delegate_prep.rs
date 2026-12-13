//! Live catalog-harness preparation for owner `agent.create`/`delegate.start`
//! and authorized agent-initiated `delegate.start`.
use super::live::{ensure_harness_for_agent, ensure_harness_for_owner};
use crate::{
    client::lease::Deadline,
    runtime::{BlockingClass, ExecutionContext, HostedCall, HostedInput},
};
use se_config::config_policy::{ConfigFile, EffectiveSandbox};
use se_core::{harness_selection::catalog, store_error::store_error};
use se_store::{Actor, Admission, EventBody, GrantKey, Snapshot};
use se_types::{Provider, Read, Result};

pub(crate) async fn prepare_for_call(
    context: &ExecutionContext,
    admitted: &HostedCall,
    deadline: &Deadline,
) -> Result<Option<ConfigFile>> {
    let (provider, harness, requested_profile, allow_agent) = match &admitted.input {
        HostedInput::Operation(se_core::ops::AnyOp::AgentCreate(input)) => (
            input.provider,
            input.harness.as_deref().map(str::to_owned),
            None,
            false,
        ),
        HostedInput::Operation(se_core::ops::AnyOp::DelegateStart(input)) => (
            input.provider,
            input.harness.as_deref().map(str::to_owned),
            input.profile.clone(),
            true,
        ),
        _ => return Ok(None),
    };
    let Some(harness) = harness else {
        return Ok(None);
    };
    if Provider::from_id(&harness).is_some_and(|p| p.registration().selectable) {
        return Ok(None);
    }
    let Some(cfg) = admitted.kernel.configuration() else {
        return Ok(None);
    };
    if cfg.harnesses.contains_key(&harness) {
        return Ok(None);
    }
    if matches!(admitted.admission.actor, Actor::Human(_)) && admitted.admission.session.is_none() {
        return ensure_harness_for_owner(
            context,
            &admitted.admission,
            provider,
            &harness,
            deadline,
        )
        .await
        .map(Some);
    }
    let Actor::Agent(creator) = admitted.admission.actor.clone() else {
        return Ok(None);
    };
    if !allow_agent
        || !provider.is_none_or(|p| p == Provider::Acp)
        || !catalog::presets()?.contains_key(&harness)
    {
        return Ok(None);
    }
    let target_profile = requested_profile.unwrap_or_else(|| cfg.providers.acp.profile.clone());
    let allowed = cfg
        .delegation
        .is_allowed(se_config::config_policy::Provider::Acp, &target_profile);
    let non_bypass = cfg
        .resolve_profile(
            &target_profile,
            se_config::config_policy::Provider::Acp,
            true,
        )
        .is_ok_and(|resolved| resolved.sandbox != EffectiveSandbox::Bypass);
    if !allowed || !non_bypass {
        return Ok(None);
    }
    let max_depth = cfg.delegation.max_depth();
    let now_us = crate::runtime::start::now_unix_micros()?;
    if !agent_can_delegate(
        context,
        &admitted.admission,
        creator,
        max_depth,
        now_us,
        deadline,
    )
    .await?
    {
        return Ok(None);
    }
    ensure_harness_for_agent(
        context,
        &admitted.admission,
        provider,
        &harness,
        &target_profile,
        deadline,
    )
    .await
    .map(Some)
}

async fn agent_can_delegate(
    context: &ExecutionContext,
    admission: &Admission,
    creator: se_types::AgentId,
    max_depth: u32,
    now_us: i64,
    deadline: &Deadline,
) -> Result<bool> {
    let reader = context.reads.clone();
    let generation = context.generation;
    let admission = admission.clone();
    context
        .blocking
        .run(BlockingClass::Foreground, deadline, move || {
            let phase = crate::runtime::executor::checked_pooled_phase(&reader, generation)?;
            let mut snapshot = phase
                .into_snapshot(se_core::admission::read_scope(&admission))
                .map_err(|error| store_error(&error))?;
            let authorized = (|| -> Result<bool> {
                let ephemeral = match snapshot
                    .principal(Actor::Agent(creator.clone()))
                    .map_err(|e| store_error(&e))?
                {
                    Read::Present { value } => {
                        let original = value.original.as_deref().unwrap_or(&value.current);
                        matches!(
                            original.body,
                            EventBody::PrincipalRegistered {
                                ephemeral: Some(_),
                                ..
                            }
                        )
                    }
                    _ => return Ok(false),
                };
                if ephemeral {
                    return Ok(snapshot.delegation_lineage(max_depth, now_us).is_ok());
                }
                Ok(matches!(
                    snapshot
                        .grant(
                            Actor::Agent(creator.clone()),
                            GrantKey::AgentCanCreate(creator),
                        )
                        .map_err(|e| store_error(&e))?,
                    Read::Present { value }
                        if matches!(
                            value.current.body,
                            EventBody::GrantRecorded { active: true, .. }
                        )
                ))
            })();
            crate::runtime::executor::close_read(authorized, snapshot.close())
        })
        .await
}
