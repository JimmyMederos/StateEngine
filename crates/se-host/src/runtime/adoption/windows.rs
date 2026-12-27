//! Which provider window each observed conversation was last seen in, so one
//! that died without its end hook does not hold the conversation back.
use super::*;
use crate::adoption::Input;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

/// Windows remembered at once. Past it a new one is not remembered, and a
/// conversation its window left behind waits for the next host start.
const MAXIMUM: usize = 1024;

/// One observed window: its session, and the exact process that ran it.
#[derive(Clone)]
pub(super) struct Window {
    pub(super) identity: crate::SessionIdentity,
    pub(super) input: Input,
    pub(super) binding: Vec<u8>,
    pid: u32,
    started: se_types::StartIdentity,
}

impl Window {
    pub(super) fn of(
        identity: &crate::SessionIdentity,
        input: &Input,
        provider: &se_proc::native_ipc::NativeIpcPeer,
    ) -> Self {
        Self {
            identity: identity.clone(),
            input: input.clone(),
            binding: provider.binding(),
            pid: provider.pid(),
            started: provider.started().clone(),
        }
    }
}

/// This host's windows by conversation. An earlier host's sessions were ended
/// when this one started.
#[derive(Clone, Default)]
pub(crate) struct Windows(Arc<Mutex<HashMap<se_types::AgentId, Window>>>);

impl Windows {
    fn lock(&self) -> Result<MutexGuard<'_, HashMap<se_types::AgentId, Window>>> {
        self.0.lock().map_err(|_| {
            se_core::scope::unreadable("observed windows", "the window registry is poisoned")
        })
    }
    pub(super) fn saw(&self, window: Window) -> Result<()> {
        let mut windows = self.lock()?;
        let agent = window.identity.agent.clone();
        if windows.len() < MAXIMUM || windows.contains_key(&agent) {
            windows.insert(agent, window);
        }
        Ok(())
    }
    /// Whether this exact window is observed now.
    pub(super) fn holds(&self, identity: &crate::SessionIdentity) -> Result<bool> {
        let windows = self.lock()?;
        let window = windows.get(&identity.agent);
        Ok(window.is_some_and(|window| window.identity.session == identity.session))
    }
    fn earlier(&self, identity: &crate::SessionIdentity) -> Result<Option<Window>> {
        let windows = self.lock()?;
        let window = windows.get(&identity.agent);
        Ok(window
            .filter(|window| window.identity.session != identity.session)
            .cloned())
    }
    pub(super) fn closed(&self, identity: &crate::SessionIdentity) -> Result<()> {
        let mut windows = self.lock()?;
        let last = windows.get(&identity.agent);
        if last.is_some_and(|window| window.identity.session == identity.session) {
            windows.remove(&identity.agent);
        }
        Ok(())
    }
}

/// Whether the process that ran a window is proved gone: no process has its
/// ID, or another birth does. One that cannot be read is not proof.
fn gone(state_directory: &std::path::Path, window: &Window) -> Result<bool> {
    let machine = crate::state_files::machine_identity_in(state_directory)?;
    let read = se_proc::read_process(machine, se_proc::ProcessId(window.pid));
    Ok(match read {
        Ok(se_proc::ProcessRead::Present(live)) => {
            live.state == se_proc::NativeState::ExitedAwaitingReap
                || crate::host_process::same_start(&live.identity.start, &window.started)
                    == Some(false)
        }
        Ok(se_proc::ProcessRead::Absent { .. } | se_proc::ProcessRead::ExitedRecord { .. }) => true,
        Err(_) => false,
    })
}

impl HostedRouter {
    /// End the session of the window this conversation was open in before,
    /// once that window's process is gone. While it lives the conversation is
    /// its own, and the store refuses the second window as before.
    pub(super) async fn retire_dead_window(
        &self,
        identity: &crate::SessionIdentity,
        owner: &Admission,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some(window) = self.sources.windows.earlier(identity)? else {
            return Ok(());
        };
        let (state, checked) = (self.execution.state_directory.clone(), window.clone());
        let dead = self
            .execution
            .blocking
            .run_owned(deadline, move || gone(&state, &checked))
            .await?;
        if !dead {
            return Ok(());
        }
        let _serial = super::super::pool::within(
            deadline,
            self.sources
                .observed_serial(&window.identity.session)?
                .lock_owned(),
        )
        .await?;
        // Another hook may have retired it while this one waited.
        if !self.sources.windows.holds(&window.identity)? {
            return Ok(());
        }
        let admitted = Admission {
            actor: Actor::Agent(window.identity.agent.clone()),
            session: Some(window.identity.session.clone()),
            ..owner.clone()
        };
        self.end_observed(window, owner.clone(), admitted, true, deadline)
            .await
    }
}
