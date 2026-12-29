//! Refusals for operations the kernel never plans: owner CLI routes, remote
//! brokers and registered metadata produce their own output instead.
use crate::scope;
use se_types::SeError;

pub(super) fn remote_refused() -> SeError {
    SeError::invalid(
        "remote execution",
        "the protected source host broker; no direct store or Owner fallback",
    )
}

/// Home-wide owner work: a diagnostic bundle, a store restore, a credential
/// recovery, a harness descriptor or the delegation policy. The kernel refuses
/// all of it, so it never reaches an agent, a seat's mail or the Chief of Staff.
/// Exhaustive matches use this pattern for the group; an operation in neither
/// the group nor the match still fails to compile there.
#[macro_export]
macro_rules! home_owner_work {
    () => {
        $crate::ops::AnyOp::DiagnosticBundle(_)
            | $crate::ops::AnyOp::StoreRestore(_)
            | $crate::ops::AnyOp::CredentialRecover(_)
            | $crate::ops::AnyOp::HarnessAdd(_)
            | $crate::ops::AnyOp::HarnessList(_)
            | $crate::ops::AnyOp::DelegationSet(_)
    };
}

pub(super) fn home_owner_refused() -> SeError {
    SeError::invalid(
        "home-wide owner adapter",
        "the installed owner CLI; home-wide work is not a project-session tool",
    )
}

pub(super) fn doctor_refused() -> SeError {
    SeError::invalid(
        "doctor adapter",
        "the installed owner CLI with current native observations",
    )
}

pub(super) fn project_move_refused() -> SeError {
    SeError::invalid(
        "project move adapter",
        "the owner CLI with the native git identity observation",
    )
}

pub(super) fn worktree_remove_refused() -> SeError {
    SeError::invalid(
        "worktree remove adapter",
        "the local CLI with the non-following filesystem link guard",
    )
}

pub(super) fn metadata_refused() -> SeError {
    scope::unreadable(
        "metadata dispatch",
        "registered metadata produced no output",
    )
}
