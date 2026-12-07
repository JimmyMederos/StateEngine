//! The shared agent-tree precedence used by the CLI owner check, the host's
//! IPC owner check and automatic host start.
use se_proc::{AgentTreeBasis as B, AgentTreeMatch, AgentTreeRelation as R};

fn found(record_index: usize, basis: B) -> AgentTreeMatch {
    AgentTreeMatch {
        record_index,
        basis,
    }
}

/// A witnessed match wins wherever it appears; a vanished persistent job
/// stands only alone.
#[test]
fn a_witnessed_match_always_wins_over_a_vanished_persistent_job() {
    let vanished = found(0, B::VanishedPersistentJob);
    let witnessed = found(1, B::WindowsJob);
    assert_eq!(R::of(&[]), R::Outside);
    assert_eq!(
        R::of(std::slice::from_ref(&vanished)),
        R::UnobservablePersistentJob(&vanished)
    );
    let mixed = [vanished.clone(), witnessed.clone()];
    assert_eq!(R::of(&mixed), R::Witnessed(&mixed[1]));
    let reversed = [witnessed, vanished];
    assert_eq!(R::of(&reversed), R::Witnessed(&reversed[0]));
}
