//! Delegate only the saved target's normal headless launch, retaining its origin.
use super::*;
use crate::{
    commit::Cx,
    dispatch::Kernel,
    ops::{
        agent_launch::{AgentLaunch, LaunchPlan},
        process_plan,
    },
};
use se_store::Snapshot;
use se_types::remote::RemoteLaunch;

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

/// The source machine's policy, applied before a launch leaves it: a temporary
/// worker never starts remote work, so an agent the destination revoked cannot
/// reach it again under a worker's fresh address. Unreadable callers refuse.
pub fn admit_source_launch<R: Snapshot>(cx: &mut Cx<'_, R>) -> Result<()> {
    let caller = match &cx.admission.actor {
        Actor::Agent(caller) => caller.clone(),
        // Not a worker this machine launched; the destination's pairing
        // consent and the native admission govern these callers.
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => return Ok(()),
    };
    if crate::ops::delegate::principal_is_ephemeral(cx, &caller)? != Some(false) {
        return Err(se_types::SeError::new(se_types::Detail::StateConflict(se_types::details::StateConflict {
            subject: "remote launch".into(),
            reason: "a temporary agent, or one whose registration is unreadable, cannot launch remote agents".into(),
            next_step: "Return your result to the parent agent; a saved agent with remote access can launch it.".into(),
        })));
    }
    Ok(())
}

pub fn plan_launch<R: Snapshot>(
    admission: RemoteAdmission,
    input: RemoteLaunch,
    attribution: RemoteAttribution,
    kernel: &Kernel,
    configuration: &se_config::config_policy::ConfigFile,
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
        idempotency_key: launch_key(&attribution, &input.idempotency_key)?,
        owner_agent: None,
        owner_provider: None,
    };
    let mut plan = process_plan::launch(kernel, request, configuration, cx)?;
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
