//! Exact-birth liveness for a judge that watches its fixture's processes.
//!
//! Three answers stay apart: the recorded birth is alive, it is proved gone
//! (absent, exited, or its PID now names another birth), or the read failed.
use se_proc::{MachineId, NativeState, ProcessIdentity, ProcessRead};

#[derive(Debug)]
pub enum Liveness {
    Alive,
    Gone,
    Unreadable(String),
}

pub fn liveness(machine: &MachineId, expected: &ProcessIdentity) -> Liveness {
    match se_proc::read_process(machine.clone(), expected.pid) {
        Ok(ProcessRead::Present(live)) if live.identity.same_birth(expected) => match live.state {
            NativeState::Running | NativeState::Stopped => Liveness::Alive,
            NativeState::ExitedAwaitingReap | NativeState::Exited => Liveness::Gone,
        },
        // The PID names another birth, so the recorded one has ended.
        Ok(ProcessRead::Present(_) | ProcessRead::Absent { .. }) => Liveness::Gone,
        Ok(ProcessRead::ExitedRecord { start, .. }) if start == expected.start => Liveness::Gone,
        Ok(other) => Liveness::Unreadable(format!("an unattributable record: {other:?}")),
        Err(error) => Liveness::Unreadable(format!("{error:?}")),
    }
}
