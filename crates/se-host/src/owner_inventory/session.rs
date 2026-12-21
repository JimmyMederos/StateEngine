//! Which agent's process tree holds a session caller.
use super::{OwnerInventoryMode, decode_owner_inventory_with_mode, unreadable};
use se_store::OwnerGuardInventory;
use se_types::Result;

/// A session credential presented from inside a managed agent's process tree
/// must be that agent's own: the host checks its IPC peer, and the CLI checks
/// itself before a direct read. A caller outside every managed tree (the
/// owner's shell, an IDE or bridge helper) shares the OS user's trust and may
/// present it. Custody is read in the read-only mode, so an in-flight launch
/// never blocks an agent's own calls; unreadable custody or ancestry refuses
/// rather than reading the caller as outside.
pub fn verify_session_process(
    inventory: &OwnerGuardInventory,
    target: se_proc::OwnerTarget<'_>,
    agent: &se_types::AgentId,
) -> Result<()> {
    let decoded = decode_owner_inventory_with_mode(inventory, OwnerInventoryMode::ReadOnly)?;
    let observed = se_proc::observe_owner(target, &decoded.records)
        .map_err(|e| se_core::scope::unreadable("session caller ancestry", &e.to_string()))?;
    verify_session_trees(observed.agent_trees(), &decoded.agents, agent)
}

/// [`verify_session_process`] for the native IPC peer the host admits.
#[cfg(feature = "runtime")]
pub(crate) fn verify_session_peer(
    inventory: &OwnerGuardInventory,
    peer: &crate::PeerProof,
    agent: &se_types::AgentId,
) -> Result<()> {
    let native = peer.native();
    let start = crate::host_process::proc_start(native.started());
    let target = se_proc::OwnerTarget::Process {
        pid: se_proc::ProcessId(native.pid()),
        start: &start,
    };
    verify_session_process(inventory, target, agent)
}

/// Only witnessed membership counts: a vanished Windows job proves no tree,
/// and a shared helper's tree names no agent. Every managed agent starts
/// under the host, never inside another agent, so a process witnessed in
/// any other agent's tree is refused even when it also sits in the
/// credential's own; every match is read, and one naming no custody record
/// refuses as unreadable.
pub(crate) fn verify_session_trees(
    trees: &[se_proc::AgentTreeMatch],
    agents: &[Option<se_types::AgentId>],
    agent: &se_types::AgentId,
) -> Result<()> {
    let mut other = None;
    for found in trees {
        let Some(slot) = agents.get(found.record_index) else {
            return Err(unreadable("an agent-tree match names no custody record"));
        };
        if found.basis == se_proc::AgentTreeBasis::VanishedPersistentJob {
            continue;
        }
        if let Some(holder) = slot
            && holder != agent
        {
            other = other.or(Some(holder));
        }
    }
    let Some(holder) = other else {
        return Ok(());
    };
    Err(se_types::SeError::new(se_types::Detail::CapabilityInvalid(
        se_types::details::CapabilityInvalid {
            subject: "SE_SESSION".into(),
            reason: format!(
                "the session belongs to agent {agent}, but this process runs inside agent {holder}'s process tree"
            ),
            next_step: "Use the session StateEngine gave the agent this process belongs to; one agent never acts with another agent's session.".into(),
        },
    )))
}

#[cfg(test)]
mod tests {
    /// A session caller in another agent's witnessed tree is refused, even
    /// alongside its own; its own tree, a shared helper tree, a vanished job
    /// or no tree at all is not. A match naming no record is unreadable.
    #[test]
    fn a_session_is_refused_only_inside_another_agents_witnessed_tree() -> se_types::Result<()> {
        use se_proc::{AgentTreeBasis as B, AgentTreeMatch};
        let own = se_types::AgentId::from_parts(1_700_000_000_002, [1; 10])?;
        let other = se_types::AgentId::from_parts(1_700_000_000_003, [2; 10])?;
        let agents = [Some(own.clone()), Some(other.clone()), None];
        let at = |record_index, basis| AgentTreeMatch {
            record_index,
            basis,
        };
        let check = |trees: &[AgentTreeMatch]| super::verify_session_trees(trees, &agents, &own);
        assert!(check(&[]).is_ok());
        assert!(check(&[at(0, B::Ancestor)]).is_ok());
        assert!(check(&[at(2, B::Cgroup)]).is_ok());
        assert!(check(&[at(0, B::Ancestor), at(2, B::Cgroup)]).is_ok());
        assert!(check(&[at(1, B::VanishedPersistentJob)]).is_ok());
        assert!(check(&[at(0, B::Ancestor), at(1, B::VanishedPersistentJob)]).is_ok());
        for conflicting in [
            [at(1, B::Ancestor), at(0, B::ProcessGroup)],
            [at(0, B::Ancestor), at(1, B::Cgroup)],
        ] {
            let refused = check(&conflicting).err().map(|e| e.to_string());
            assert!(refused.is_some_and(|text| text.contains(other.as_str())));
        }
        let refused = check(&[at(1, B::WindowsJob)]).err().map(|e| e.to_string());
        assert!(refused.is_some_and(|text| text.contains(other.as_str())));
        assert!(check(&[at(3, B::Ancestor)]).is_err());
        assert!(check(&[at(3, B::VanishedPersistentJob)]).is_err());
        assert!(check(&[at(0, B::Ancestor), at(3, B::Ancestor)]).is_err());
        Ok(())
    }
}
