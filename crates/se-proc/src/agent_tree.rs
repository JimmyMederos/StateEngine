//! One precedence for every consumer of an owner probe's agent-tree matches.
use crate::{AgentTreeBasis, AgentTreeMatch};

/// How a target relates to recorded agent trees: any witnessed match wins
/// over a vanished persistent job, which stands only as the sole relation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentTreeRelation<'a> {
    Outside,
    Witnessed(&'a AgentTreeMatch),
    UnobservablePersistentJob(&'a AgentTreeMatch),
}

impl<'a> AgentTreeRelation<'a> {
    pub fn of(trees: &'a [AgentTreeMatch]) -> Self {
        let witnessed = |found: &&AgentTreeMatch| match found.basis {
            AgentTreeBasis::ExactRoot
            | AgentTreeBasis::Ancestor
            | AgentTreeBasis::ProcessGroup
            | AgentTreeBasis::Session
            | AgentTreeBasis::Cgroup
            | AgentTreeBasis::TrackedMember
            | AgentTreeBasis::WindowsJob => true,
            AgentTreeBasis::VanishedPersistentJob => false,
        };
        match (trees.iter().find(witnessed), trees.first()) {
            (Some(found), _) => Self::Witnessed(found),
            (None, Some(found)) => Self::UnobservablePersistentJob(found),
            (None, None) => Self::Outside,
        }
    }
}
