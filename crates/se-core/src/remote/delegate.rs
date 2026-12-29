//! Remote delegation is admitted twice, by each machine's own policy. The
//! source checks its caller before any network call; the destination checks
//! the anchor's consent, its own allowlist, and the anchor's profile ceiling.
use super::*;
use crate::{
    commit::Cx,
    dispatch::Kernel,
    ops::delegate::{
        DelegateStart, DelegateStartPlan, RemoteDelegation, RemoteRequest, Requester, plan_worker,
        require_delegate_authority,
    },
    store_error::store_error,
};
use se_config::config_policy::ConfigFile;
use se_store::{PermissionProfile, Snapshot};
use se_types::{
    AgentId, Detail, SeError, details,
    remote::{RemoteDelegate, RemoteDelegateWorker},
};

/// The source machine's policy, applied before the request leaves it: a
/// temporary agent cannot delegate (depth 1), an agent needs its create grant
/// and a pair admitted by this machine's `[delegation].allow` (inheriting its
/// own provider and a non-bypass profile within `max_preset` when omitted), and
/// every lifetime is lowered to this machine's cap.
pub fn admit_source_delegate<R: Snapshot>(
    configuration: Option<&ConfigFile>,
    request: &mut RemoteDelegate,
    cx: &mut Cx<'_, R>,
) -> Result<()> {
    request.validate()?;
    let configuration = configuration.ok_or_else(|| {
        scope::unreadable(
            "remote delegation policy",
            "this host has no bound configuration; restart it with se up",
        )
    })?;
    match &cx.admission.actor {
        Actor::Agent(caller) => {
            let caller = caller.clone();
            require_delegate_authority("remote.delegate", cx)?;
            let (parent, _) = crate::ops::agent::caller_profile(&caller, cx)?;
            let provider = request.provider.unwrap_or_else(|| parent.provider.into());
            request.provider = Some(provider);
            let profile = match request.profile.as_deref() {
                Some(profile) => profile.to_owned(),
                None => {
                    let inherited = inherited_remote_profile(configuration, &parent)?;
                    request.profile = Some(inherited.clone());
                    inherited
                }
            };
            let resolved = configuration.resolve_profile(&profile, provider, true)?;
            if resolved.bypass {
                return Err(SeError::new(Detail::ConfigurationInvalid(
                    details::ConfigurationInvalid {
                        subject: "remote delegate profile".into(),
                        reason: format!(
                            "'{}' bypasses the sandbox, which remote delegation never admits",
                            resolved.name
                        ),
                        next_step: "Choose a non-bypass --profile such as default or locked for remote delegation.".into(),
                    },
                )));
            }
            configuration.require_within_max_preset(resolved.preset, "remote.delegate")?;
            crate::ops::agent::require_within_parent_preset(
                configuration,
                &parent,
                provider,
                &profile,
            )?;
            // The destination picks its own ACP harness, so no entry for one
            // named harness here can speak for the worker it will start.
            configuration.require_delegation_allowed(provider, None, &profile, false)?;
        }
        Actor::Human(_) => {
            if let Some(profile) = request.profile.as_deref() {
                let provider = request.provider.unwrap_or_default();
                let resolved = configuration.resolve_profile(profile, provider, true)?;
                if resolved.bypass {
                    return Err(SeError::new(Detail::ConfigurationInvalid(
                        details::ConfigurationInvalid {
                            subject: "remote delegate profile".into(),
                            reason: format!(
                                "'{}' bypasses the sandbox, which remote delegation never admits",
                                resolved.name
                            ),
                            next_step: "Choose a non-bypass --profile such as default or locked for remote delegation.".into(),
                        },
                    )));
                }
            }
        }
        Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            return Err(SeError::invalid(
                "remote delegate caller",
                "a local Owner terminal or a launched agent session",
            ));
        }
    }
    let cap = configuration.delegation.ttl_seconds();
    request.ttl_seconds = Some(request.ttl_seconds.map_or(cap, |ttl| ttl.min(cap)));
    Ok(())
}

/// The original remote key, scoped to its authenticated origin.
pub fn delegate_key(
    attribution: &RemoteAttribution,
    key: &se_types::IdempotencyKey,
) -> Result<se_types::IdempotencyKey> {
    let source = attribution.source.as_ref().map(|s| s.address());
    let intent = serde_json::to_vec(&("remote-delegate/v1", source, key))
        .map_err(|_| scope::unreadable("remote delegate key", "stable origin encoding failed"))?;
    se_types::IdempotencyKey::new(format!(
        "remote-delegate-{}",
        se_types::hex_lower(&Sha256::digest(intent))
    ))
}

/// Destination admission. The anchor is a saved, non-temporary agent this
/// grant may launch; the worker's pair must be in the destination's own
/// `[delegation].remote_allow`, and its permission may not exceed the anchor's.
pub fn plan_delegate<R: Snapshot>(
    admission: RemoteAdmission,
    input: RemoteDelegate,
    attribution: RemoteAttribution,
    kernel: &Kernel,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<DelegateStartPlan> {
    if admission.verb != RemoteVerb::Launch
        || admission.targets.as_slice() != std::slice::from_ref(&input.target)
        || cx.admission.actor != Actor::Remote(admission.grant.principal.clone())
        || cx.admission.scope != Scope::Project(input.target.project.clone())
        || cx.admission.session.is_some()
        || attribution.grant != admission.grant.grant
        || attribution.principal != admission.grant.principal
    {
        return Err(scope::unreadable(
            "remote delegate authority",
            "the native admission differs from this exact Owner-approved destination identity",
        ));
    }
    input.validate()?;
    configuration.validate()?;
    let supplied = serde_json::to_value(&input)
        .map_err(|error| scope::unreadable("remote delegate intent", &error.to_string()))?;
    let anchor = &input.target;
    if ephemeral_ttl(cx, &anchor.agent)?.is_some() {
        return Err(SeError::new(Detail::StateConflict(details::StateConflict {
            subject: "remote delegate".into(),
            reason: "a temporary agent cannot anchor delegation (depth limit is 1)".into(),
            next_step: "Ask the destination Owner to allow a saved agent with se remote permissions --name <saved-alias> --launch in a terminal.".into(),
            stop_conflict: None,
        }))
        .with_committed(se_types::ErrorCommitted::No));
    }
    let (saved, revision) = crate::ops::agent::caller_profile(&anchor.agent, cx)?;
    let review = super::launch::launch_review(configuration, revision, &saved)?;
    let inherited_profile = inherited_remote_profile(configuration, &saved)?;
    let request = DelegateStart {
        task: input.task,
        role: input.role,
        provider: Some(input.provider.unwrap_or(saved.provider.into())),
        harness: None,
        model: None,
        profile: Some(input.profile.unwrap_or(inherited_profile)),
        handoff: None,
        ttl_seconds: input.ttl_seconds,
        // The destination Owner's consent does not cover making worktrees.
        worktree: false,
        idempotency_key: delegate_key(&attribution, &input.idempotency_key)?,
    };
    let origin = RemoteDelegation {
        anchor: anchor.clone(),
        attribution,
        anchor_profile: saved.clone(),
        review: review.clone(),
        worker_access: None,
    };
    let mut plan = plan_worker(
        kernel,
        request,
        configuration,
        Requester::Remote(Box::new(RemoteRequest { origin, supplied })),
        cx,
    )?;
    let worker_profile = se_store::Profile {
        provider_settings: Default::default(),
        provider: plan.stored_provider,
        model: plan.model.clone(),
        permission: plan.permission,
        harness: plan.harness.clone(),
        named_profile: plan.named_profile.clone(),
        effort: None,
        external: false,
    };
    let worker_access = super::launch::profile_access(configuration, &worker_profile)?;
    if plan.existing_agent.is_none() {
        crate::ops::agent::require_within_parent_preset(
            configuration,
            &saved,
            plan.provider,
            &plan.named_profile,
        )?;
        if plan.permission == PermissionProfile::NamedFullBypass
            || plan.permission > saved.permission
            || worker_access.sandbox == se_types::remote::LaunchSandbox::FullAccess
            || !review.access.admits(&worker_access)
        {
            return Err(SeError::new(Detail::ConfigurationInvalid(
                details::ConfigurationInvalid {
                    subject: "remote delegate profile".into(),
                    reason: format!(
                        "'{}' grants more than the anchor's Owner-approved permissions, or full bypass",
                        plan.named_profile
                    ),
                    next_step: "Choose a non-bypass profile no broader than the anchor's from the destination's [delegation].remote_allow.".into(),
                },
            )));
        }
    }
    if let Some(remote) = &mut plan.remote {
        remote.worker_access = Some(worker_access);
    }
    Ok(plan)
}

/// Resolve the inherited non-bypass remote profile capped by `[delegation].max_preset`.
fn inherited_remote_profile(
    configuration: &ConfigFile,
    parent: &se_store::Profile,
) -> Result<String> {
    use se_config::config_policy::Preset;
    let cap = configuration
        .delegation
        .max_preset
        .unwrap_or(Preset::Default)
        .min(Preset::Default);
    if parent.permission != PermissionProfile::NamedFullBypass {
        let parent_level = crate::ops::agent::parent_preset(configuration, parent)?;
        if parent_level <= cap && !parent.named_profile.is_empty() {
            return Ok(parent.named_profile.clone());
        }
        return Ok(match parent_level.min(cap) {
            Preset::Locked => "locked".to_owned(),
            Preset::Default | Preset::Full => "default".to_owned(),
        });
    }
    Ok(match cap {
        Preset::Locked => "locked".to_owned(),
        Preset::Default | Preset::Full => "default".to_owned(),
    })
}

/// The worker as its store saved it, whichever request created it.
pub fn saved_worker<R: Snapshot>(
    cx: &mut Cx<'_, R>,
    anchor: &RemoteTarget,
    agent: &AgentId,
    name: &str,
) -> Result<RemoteDelegateWorker> {
    let ttl_seconds = ephemeral_ttl(cx, agent)?.ok_or_else(|| {
        scope::unreadable(
            "remote delegate worker",
            "the original registration is not a temporary agent",
        )
    })?;
    let profile = saved_profile(cx, agent)?;
    Ok(RemoteDelegateWorker {
        anchor: anchor.clone(),
        name: name.to_owned(),
        provider: profile.provider.into(),
        profile: profile.named_profile,
        ttl_seconds,
    })
}

fn ephemeral_ttl<R: Snapshot>(cx: &mut Cx<'_, R>, agent: &AgentId) -> Result<Option<u32>> {
    let record = scope::require_present(
        cx.read
            .principal(Actor::Agent(agent.clone()))
            .map_err(|e| store_error(&e))?,
        "remote delegate agent",
        "Ask the destination Owner to choose a saved agent with se remote permissions --name <saved-alias> --launch in a terminal.",
    )?;
    match &record.original.as_deref().unwrap_or(&record.current).body {
        EventBody::PrincipalRegistered { ephemeral, .. } => {
            Ok(ephemeral.as_ref().map(|spec| spec.ttl_seconds))
        }
        _ => Err(scope::unreadable(
            "remote delegate agent",
            "the original registration is unavailable",
        )),
    }
}

fn saved_profile<R: Snapshot>(cx: &mut Cx<'_, R>, agent: &AgentId) -> Result<se_store::Profile> {
    let record = scope::require_present(
        cx.read
            .profile(agent.clone())
            .map_err(|e| store_error(&e))?,
        "remote delegate saved profile",
        "Ask the destination Owner to save a launch profile for this agent with se agent add or se config.",
    )?;
    match record.current.body {
        EventBody::ProfileSaved { profile, .. } => Ok(profile),
        _ => Err(scope::unreadable(
            "remote delegate saved profile",
            "wrong immutable profile event",
        )),
    }
}
