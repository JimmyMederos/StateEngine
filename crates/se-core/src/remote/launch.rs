//! Delegate only the saved target's normal headless launch, retaining its origin.
use super::*;
use crate::{
    commit::Cx,
    dispatch::Kernel,
    ops::{
        agent_launch::{AgentLaunch, LaunchPlan},
        delegate::require_delegate_authority,
        process_plan,
        tenure::Tenure,
    },
};
use se_config::config_policy::{ConfigFile, EffectiveSandbox, Preset};
use se_store::{
    PermissionProfile, Profile, Revision, Snapshot,
    remote::{LaunchBasis, RemoteChild},
};
use se_types::remote::{LaunchAccess, LaunchPreset, LaunchReview, LaunchSandbox, RemoteLaunch};

pub fn launch_key(
    attribution: &RemoteAttribution,
    key: &se_types::IdempotencyKey,
) -> Result<se_types::IdempotencyKey> {
    let source = attribution.source.as_ref().map(|s| s.address());
    let intent = serde_json::to_vec(&("remote-launch/v1", source, key))
        .map_err(|_| scope::unreadable("remote launch key", "stable origin encoding failed"))?;
    se_types::IdempotencyKey::new(format!(
        "remote-launch-{}",
        se_types::hex_lower(&Sha256::digest(intent))
    ))
}

/// The source machine's policy, applied before a launch leaves it. An agent
/// caller roots its own tree and holds its create grant: a temporary worker never
/// starts remote work, so an agent the destination revoked cannot reach it
/// again under a worker's fresh address. The source stamps the caller's
/// ceiling, which the destination enforces against the saved target it alone
/// can read; the Owner's request carries none. Unreadable callers refuse.
pub fn admit_source_launch<R: Snapshot>(
    configuration: Option<&ConfigFile>,
    request: &mut RemoteLaunch,
    cx: &mut Cx<'_, R>,
) -> Result<()> {
    let caller = match &cx.admission.actor {
        Actor::Agent(caller) => caller.clone(),
        // Not a worker this machine launched; the destination's pairing
        // consent and the native admission govern these callers.
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            request.ceiling = None;
            return Ok(());
        }
    };
    if !matches!(
        Tenure::read(&caller, cx)?,
        Some(Tenure::Saved | Tenure::IdleExternal)
    ) {
        return Err(se_types::SeError::new(se_types::Detail::StateConflict(se_types::details::StateConflict {
            subject: "remote launch".into(),
            reason: "a temporary agent, or one whose registration is unreadable, cannot launch remote agents".into(),
            next_step: "Return your result to the parent agent; a saved agent with remote access can launch it.".into(),
            stop_conflict: None,
        }))
        .with_committed(se_types::ErrorCommitted::No));
    }
    require_delegate_authority("remote.launch", cx)?;
    let configuration = configuration.ok_or_else(|| {
        scope::unreadable(
            "remote launch policy",
            "this host has no bound configuration; restart it with se up",
        )
    })?;
    let (parent, _) = crate::ops::agent::caller_profile(&caller, cx)?;
    request.ceiling = Some(source_ceiling(configuration, &parent)?);
    Ok(())
}

/// The caller's own effective capabilities, as local delegation compares them:
/// its saved sandbox and effective preset lowered to `[delegation].max_preset`
/// and below full bypass, which remote delegation never admits, and the network
/// access and Git metadata writes its resolved profile grants.
fn source_ceiling(configuration: &ConfigFile, caller: &Profile) -> Result<LaunchAccess> {
    let sandbox = match caller.permission {
        PermissionProfile::ReadOnly => LaunchSandbox::ReadOnly,
        PermissionProfile::WorkspaceWrite | PermissionProfile::NamedFullBypass => {
            LaunchSandbox::WorkspaceWrite
        }
    };
    let policy = match configuration.delegation.max_preset {
        Some(Preset::Locked) => LaunchSandbox::ReadOnly,
        Some(Preset::Default | Preset::Full) | None => LaunchSandbox::WorkspaceWrite,
    };
    let parent_preset = crate::ops::agent::parent_preset(configuration, caller)?;
    let preset = match configuration.delegation.max_preset {
        Some(max) => parent_preset.min(max),
        None => parent_preset,
    };
    let (network, git_write) = crate::ops::agent::parent_network_and_git(configuration, caller);
    Ok(LaunchAccess {
        sandbox: sandbox.min(policy),
        preset: launch_preset(preset),
        network,
        git_write,
    })
}

/// What `profile`, saved at `revision`, may do under `configuration`, as its
/// Owner reviews it: the broader of its saved and resolved sandbox, its
/// resolved preset and network access, and its Git metadata write grant.
/// Resolved effective access for `profile` under `configuration` (detached launch).
pub fn profile_access(configuration: &ConfigFile, profile: &Profile) -> Result<LaunchAccess> {
    let resolved =
        configuration.resolve_profile(&profile.named_profile, profile.provider.into(), true)?;
    let resolved_sandbox = match resolved.sandbox {
        _ if resolved.bypass => LaunchSandbox::FullAccess,
        EffectiveSandbox::ReadOnly => LaunchSandbox::ReadOnly,
        EffectiveSandbox::WorkspaceWrite => LaunchSandbox::WorkspaceWrite,
        EffectiveSandbox::Bypass => LaunchSandbox::FullAccess,
    };
    let saved_sandbox = match profile.permission {
        PermissionProfile::ReadOnly => LaunchSandbox::ReadOnly,
        PermissionProfile::WorkspaceWrite => LaunchSandbox::WorkspaceWrite,
        PermissionProfile::NamedFullBypass => LaunchSandbox::FullAccess,
    };
    Ok(LaunchAccess {
        sandbox: resolved_sandbox.max(saved_sandbox),
        preset: if saved_sandbox == LaunchSandbox::FullAccess {
            LaunchPreset::Full
        } else {
            launch_preset(resolved.preset)
        },
        network: resolved.network,
        git_write: configuration
            .profiles
            .get(&profile.named_profile)
            .is_some_and(|p| p.git_write),
    })
}

pub fn launch_review(
    configuration: &ConfigFile,
    revision: Revision,
    profile: &Profile,
) -> Result<LaunchReview> {
    let access = profile_access(configuration, profile)?;
    se_store::remote::launch_review(revision, profile, access)
        .map_err(|error| crate::store_error::store_error(&error))
}

fn launch_preset(preset: Preset) -> LaunchPreset {
    match preset {
        Preset::Locked => LaunchPreset::Locked,
        Preset::Default => LaunchPreset::Default,
        Preset::Full => LaunchPreset::Full,
    }
}

/// An agent on the source machine starts a destination agent as its remote
/// child: a non-external pair in this machine's `[delegation].remote_allow`
/// within `max_preset`, below full bypass and no broader than the source's
/// stamped ceiling in sandbox, network or Git writes. The store rechecks the
/// returned limits against the review it seals to the fenced profile.
fn require_remote_child(
    configuration: &ConfigFile,
    profile: &Profile,
    review: &LaunchReview,
    ceiling: Option<LaunchAccess>,
) -> Result<RemoteChild> {
    crate::ops::agent::require_delegated_profile(configuration, profile, true)?;
    let refusal = |reason: &str, next_step: &str| {
        se_types::SeError::new(se_types::Detail::CapabilityInvalid(
            se_types::details::CapabilityInvalid {
                subject: "remote launch".into(),
                reason: reason.into(),
                next_step: next_step.into(),
            },
        ))
    };
    let ceiling = ceiling.ok_or_else(|| {
        refusal(
            "the source machine did not state its agent's permission ceiling",
            "Update StateEngine on the source machine, then retry the launch with a new key.",
        )
    })?;
    if !ceiling.admits(&review.access) {
        return Err(refusal(
            "the saved agent's sandbox, preset, network access or Git writes are broader than the calling agent's, or it has full access, which remote delegation never admits",
            "Launch a destination agent whose saved profile is no broader than yours and below full access, or ask the destination Owner to narrow its profile.",
        ));
    }
    Ok(limits(configuration, ceiling))
}

fn limits(configuration: &ConfigFile, ceiling: LaunchAccess) -> RemoteChild {
    RemoteChild {
        ceiling,
        max_preset: configuration.delegation.max_preset.map(launch_preset),
    }
}

pub fn plan_launch<R: Snapshot>(
    admission: RemoteAdmission,
    input: RemoteLaunch,
    attribution: RemoteAttribution,
    kernel: &Kernel,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<LaunchPlan> {
    if !admitted(
        &admission,
        RemoteVerb::Launch,
        &input.target,
        &attribution,
        cx,
    ) {
        return Err(scope::unreadable(
            "remote launch authority",
            "the native admission differs from this exact Owner-approved destination identity",
        ));
    }
    let request = AgentLaunch {
        target_agent_id: Some(input.target.agent),
        resume: input.resume,
        model: None,
        task: None,
        detach: true,
        override_live: false,
        force_selection: None,
        expected_harness: None,
        expected_model: None,
        expected_profile: None,
        idempotency_key: launch_key(&attribution, &input.idempotency_key)?,
        owner_agent: None,
        owner_provider: None,
    };
    let ceiling = input.ceiling;
    let mut plan = process_plan::launch(kernel, request, configuration, cx)?;
    let se_types::Read::Present { value: saved } = &plan.control.profile else {
        return Err(scope::unreadable(
            "remote launch profile",
            "the exact saved profile revision is unavailable",
        ));
    };
    let review = launch_review(configuration, saved.revision, &plan.profile)?;
    let child = match (attribution.source.is_some(), plan.replayed) {
        (false, _) => None,
        (true, false) => Some(require_remote_child(
            configuration,
            &plan.profile,
            &review,
            ceiling,
        )?),
        // A retry of a committed launch: the writer still rechecks its limits.
        (true, true) => ceiling.map(|ceiling| limits(configuration, ceiling)),
    };
    plan.remote_basis = Some(LaunchBasis {
        review,
        child,
        worker_review: None,
    });
    if !plan.replayed && (!plan.control.processes.is_empty() || !plan.control.sessions.is_empty()) {
        return Err(se_types::SeError::new(se_types::Detail::CapabilityInvalid(se_types::details::CapabilityInvalid {
            subject:"remote launch".into(),reason:"the selected agent already has live or unresolved work; launch consent does not authorize stopping it".into(),
            next_step:"Use its current session from remote list, or ask the destination Owner to finish its existing lifecycle before starting it through pairing consent.".into(),
        })));
    }
    // A saved conversation may hold the Owner's private instructions, which a
    // remote peer's agent never receives.
    let (id, name) = (plan.project.id.as_str(), plan.project.name.as_str());
    let resumed = matches!(plan.conversation, se_types::Read::Present { .. });
    if !plan.replayed && resumed && configuration.may_have_project_instructions(id, name) {
        return Err(se_types::SeError::new(se_types::Detail::CapabilityInvalid(se_types::details::CapabilityInvalid {
            subject: "remote resume".into(),
            reason: "this project gives its local agents the Owner's private instructions, which its saved conversations may hold and a remote peer's agent never receives".into(),
            next_step: "Launch the agent without resume for a fresh conversation, or ask the destination Owner to resume it locally.".into(),
        })));
    }
    plan.remote = Some(attribution);
    Ok(plan)
}
