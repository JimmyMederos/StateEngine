//! Live catalog-harness preparation for owner `agent.create`/`delegate.start`
//! and authorized agent-initiated `delegate.start`.
use super::live::{AgentHarnessTarget, ensure_harness_for_agent, ensure_harness_for_owner};
use crate::{
    client::lease::Deadline,
    runtime::{BlockingClass, ExecutionContext, HostedCall, HostedInput},
};
use se_config::config_policy::{ConfigFile, EffectiveSandbox};
use se_core::{harness_selection::catalog, store_error::store_error};
use se_store::{Actor, Admission, EventBody, GrantKey, PermissionProfile, Snapshot};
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
            None,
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
    let now_us = crate::runtime::start::now_unix_micros()?;
    let Some((target_profile, allows_bypass)) = agent_can_delegate(
        context,
        &admitted.admission,
        AgentDelegationCheck {
            creator,
            cfg: cfg.clone(),
            harness: harness.clone(),
            requested_profile,
            now_us,
        },
        deadline,
    )
    .await?
    else {
        return Ok(None);
    };
    ensure_harness_for_agent(
        context,
        &admitted.admission,
        provider,
        &harness,
        AgentHarnessTarget {
            profile: &target_profile,
            allows_bypass,
        },
        deadline,
    )
    .await
    .map(Some)
}

struct AgentDelegationCheck {
    creator: se_types::AgentId,
    cfg: ConfigFile,
    harness: String,
    requested_profile: Option<String>,
    now_us: i64,
}

async fn agent_can_delegate(
    context: &ExecutionContext,
    admission: &Admission,
    check: AgentDelegationCheck,
    deadline: &Deadline,
) -> Result<Option<(String, bool)>> {
    let AgentDelegationCheck {
        creator,
        cfg,
        harness,
        requested_profile,
        now_us,
    } = check;
    let max_depth = cfg.delegation.max_depth();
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
            let authorized = (|| -> Result<Option<(String, bool)>> {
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
                    _ => return Ok(None),
                };
                let can_delegate = if ephemeral {
                    snapshot.delegation_lineage(max_depth, now_us).is_ok()
                } else {
                    matches!(
                        snapshot
                            .grant(
                                Actor::Agent(creator.clone()),
                                GrantKey::AgentCanCreate(creator.clone()),
                            )
                            .map_err(|e| store_error(&e))?,
                        Read::Present { value }
                            if matches!(
                                value.current.body,
                                EventBody::GrantRecorded { active: true, .. }
                            )
                    )
                };
                if !can_delegate {
                    return Ok(None);
                }
                let Read::Present { value: saved } =
                    snapshot.profile(creator).map_err(|e| store_error(&e))?
                else {
                    return Ok(None);
                };
                let EventBody::ProfileSaved {
                    profile: parent_profile,
                    ..
                } = saved.current.body
                else {
                    return Ok(None);
                };
                let Some(entry) = catalog::presets()?.get(&harness) else {
                    return Ok(None);
                };
                let mut preview = cfg.clone();
                preview
                    .harnesses
                    .insert(harness.clone(), entry.descriptor.clone());
                let Ok((target_profile, resolved)) = se_core::ops::agent::resolve_child_profile(
                    &preview,
                    Some(&parent_profile),
                    se_config::config_policy::Provider::Acp,
                    Some(&harness),
                    requested_profile.as_deref(),
                    "delegate.start",
                ) else {
                    return Ok(None);
                };
                let allows_bypass = parent_profile.permission == PermissionProfile::NamedFullBypass;
                let allowed = preview.is_delegation_allowed(
                    se_config::config_policy::Provider::Acp,
                    &target_profile,
                    false,
                );
                if !allowed || (!allows_bypass && resolved.sandbox == EffectiveSandbox::Bypass) {
                    return Ok(None);
                }
                Ok(Some((target_profile, allows_bypass)))
            })();
            crate::runtime::executor::close_read(authorized, snapshot.close())
        })
        .await
}
