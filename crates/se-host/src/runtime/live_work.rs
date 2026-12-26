//! What a host is doing for its agents right now, for a stop asked for only
//! while that is nothing.
use super::ExecutionContext;
use se_core::{admission::read_scope, ops::receipt, store_error::store_error};
use se_store::{Actor, Admission, Scope, Snapshot};
use se_types::{AgentId, Detail, LifecycleId, ProjectId, Read, Result, SeError, details};
use std::collections::BTreeMap;

/// One thing a stop would end, or whose own end is still being settled.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LiveWork {
    /// A managed agent that is starting, running or being cleaned up.
    Agent { project: ProjectId, agent: AgentId },
    /// An approved external seat whose lease has not ended.
    ExternalSeat { project: ProjectId, agent: AgentId },
    /// An external agent waiting for its Owner's approval.
    PendingClaim {
        project: ProjectId,
        agent: AgentId,
        claim: String,
    },
    /// A seat being approved, revoked or settled at this moment, or revoked
    /// without a proved outcome.
    SeatChange { project: ProjectId, agent: AgentId },
    /// A recorded agent process whose exit is not proved.
    Unproved { lifecycle: LifecycleId },
    /// Stop, removal and delegation requests that have not finished.
    Requests { count: usize },
}

impl LiveWork {
    fn agent(&self) -> Option<(&ProjectId, &AgentId)> {
        match self {
            Self::Agent { project, agent }
            | Self::ExternalSeat { project, agent }
            | Self::PendingClaim { project, agent, .. }
            | Self::SeatChange { project, agent } => Some((project, agent)),
            Self::Unproved { .. } | Self::Requests { .. } => None,
        }
    }

    fn describe(&self, names: &Names) -> String {
        match self {
            Self::Agent { project, agent } => names.of(project, agent),
            Self::ExternalSeat { project, agent } => {
                format!("the live external seat of {}", names.of(project, agent))
            }
            Self::PendingClaim {
                project,
                agent,
                claim,
            } => format!(
                "pending external claim {claim} for {}",
                names.of(project, agent)
            ),
            Self::SeatChange { project, agent } => {
                format!("a seat change in progress for {}", names.of(project, agent))
            }
            Self::Unproved { lifecycle } => {
                format!("an agent process whose exit is not proved (lifecycle {lifecycle})")
            }
            Self::Requests { count } => {
                format!("{count} unfinished stop, removal or delegation request(s)")
            }
        }
    }
}

/// Names for a refusal. One that cannot be read leaves the ID to stand alone.
#[derive(Default)]
struct Names {
    projects: BTreeMap<ProjectId, String>,
    agents: BTreeMap<AgentId, String>,
    chief: Option<AgentId>,
}

impl Names {
    fn read(context: &ExecutionContext, live: &[LiveWork]) -> Self {
        let mut names = Self::default();
        if !live.iter().any(|work| work.agent().is_some()) {
            return names;
        }
        // A name is a courtesy: the refusal stands with IDs when a read fails.
        if let Err(error) = names.read_chief(context) {
            diagnostic!("A conditional stop names agents by ID: {error}");
        }
        for (project, agent) in live.iter().filter_map(LiveWork::agent) {
            if !names.agents.contains_key(agent)
                && let Err(error) = names.read_agent(context, project, agent)
            {
                diagnostic!("A conditional stop names agent {agent} by ID: {error}");
            }
        }
        names
    }

    fn read_chief(&mut self, context: &ExecutionContext) -> Result<()> {
        let read = snapshot(context, Scope::Registry, |read| {
            read.coordination().map_err(|error| store_error(&error))
        })?;
        if let Read::Present { value } = read {
            self.chief = value
                .home
                .and_then(|home| home.chief)
                .map(|chief| chief.agent);
        }
        Ok(())
    }

    fn read_agent(
        &mut self,
        context: &ExecutionContext,
        project: &ProjectId,
        agent: &AgentId,
    ) -> Result<()> {
        let unnamed = !self.projects.contains_key(project);
        let (named, record) = snapshot(context, Scope::Project(project.clone()), |read| {
            let named = receipt::named_agent(read, agent)?;
            let record = match unnamed {
                true => Some(
                    read.project(project.clone())
                        .map_err(|error| store_error(&error))?,
                ),
                false => None,
            };
            Ok((named, record))
        })?;
        self.agents.insert(agent.clone(), named.name);
        if let Some(Read::Present { value }) = record
            && let Some(name) = se_core::scope::project_name(&value)
        {
            self.projects.insert(project.clone(), name);
        }
        Ok(())
    }

    fn of(&self, project: &ProjectId, agent: &AgentId) -> String {
        let named = match self.agents.get(agent) {
            Some(name) => format!("{name} ({agent})"),
            None => agent.to_string(),
        };
        if self.chief.as_ref() == Some(agent) {
            return format!("the Chief of Staff {named}");
        }
        match self.projects.get(project) {
            Some(name) => format!("agent {named} in {name}"),
            None => format!("agent {named} in project {project}"),
        }
    }
}

/// One Owner read of `scope` in this host's own generation.
fn snapshot<T>(
    context: &ExecutionContext,
    scope: Scope,
    read: impl FnOnce(&mut se_store::SqliteSnapshot) -> Result<T>,
) -> Result<T> {
    let owner = Admission {
        scope,
        actor: Actor::Human(context.owner.clone()),
        session: None,
        generation: context.generation.get(),
    };
    let mut snapshot = super::executor::checked_pooled_phase(&context.reads, context.generation)?
        .into_snapshot(read_scope(&owner))
        .map_err(|error| store_error(&error))?;
    let result = read(&mut snapshot);
    super::executor::close_read(result, snapshot.close())
}

/// Everything live in this host. When that is nothing, neither the seat
/// registry nor the coordinator takes on new work from the same moment, so the
/// stop this allows ends nothing. After any other answer both go on.
pub(super) fn close_if_idle(context: &ExecutionContext) -> Result<Vec<LiveWork>> {
    let external = &context.external;
    let mut live = external.close_if_idle(super::start::now_unix_micros()?)?;
    let closed = live.is_empty();
    let managed = match context.custody.get() {
        Some(custody) => custody.live_work(closed),
        None => Ok(Vec::new()),
    };
    // The coordinator's own close is final, so it is asked last.
    if closed && !managed.as_ref().is_ok_and(Vec::is_empty) {
        external.reopen()?;
    }
    live.extend(managed?);
    live.sort();
    live.dedup();
    Ok(live)
}

/// The refusal that names every one of them. Reads names, so it blocks.
pub(super) fn refusal(context: &ExecutionContext, live: &[LiveWork]) -> SeError {
    let names = Names::read(context, live);
    let described: Vec<_> = live.iter().map(|work| work.describe(&names)).collect();
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: "stop only if idle".into(),
        reason: format!(
            "The host was not stopped, because it is not idle: {}.",
            described.join("; ")
        ),
        next_step: "Stop these agents, revoke these seats or let the requests finish, then try again. An unconditional se down ends all of them.".into(),
    }))
    .with_committed(se_types::ErrorCommitted::No)
}

#[cfg(all(test, feature = "listener", target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        external::{
            ActiveLease, activity,
            registry::{ExternalRegistry, NewClaim},
        },
        runtime::test_support::*,
    };
    use std::sync::{Arc, Mutex};

    /// A coordinator that gives one scripted answer, and otherwise is idle.
    #[derive(Default)]
    struct Scripted {
        answer: Mutex<Option<Result<Vec<LiveWork>>>>,
        asked_to_close: Mutex<Vec<bool>>,
    }

    fn poisoned() -> SeError {
        SeError::invalid("fixture", "an unpoisoned script")
    }

    impl crate::CustodyExecutor for Scripted {
        fn live_work(&self, close: bool) -> Result<Vec<LiveWork>> {
            self.asked_to_close
                .lock()
                .map_err(|_| poisoned())?
                .push(close);
            let answer = self.answer.lock().map_err(|_| poisoned())?.take();
            answer.unwrap_or_else(|| Ok(Vec::new()))
        }
        fn execute<'a>(
            &'a self,
            _: se_core::ports::CustodyPlan,
            _: Admission,
            _: &'a crate::client::lease::Deadline,
        ) -> crate::HostFuture<'a, se_core::ops::AnyOutput> {
            Box::pin(async { Err(SeError::invalid("fixture", "a live-work question")) })
        }
        fn shutdown<'a>(
            &'a self,
            _: &'a crate::client::lease::Deadline,
        ) -> crate::HostFuture<'a, crate::CustodyShutdown> {
            Box::pin(async { Ok(crate::CustodyShutdown::default()) })
        }
    }

    /// Open a claim for the fixture agent, and drop it again if that worked.
    fn claim(external: &ExternalRegistry, f: &Fixture) -> Result<()> {
        let claim = external.open_claim(NewClaim {
            project_id: f.project.clone(),
            agent_id: f.a.clone(),
            agent_name: "visitor".into(),
            peer_binding: vec![1],
            peer_pid: 1,
            peer_executable: None,
            peer_image_sha256: [1; 32],
            connection_nonce: [1; 32],
            host_generation: se_types::Generation::new(1)?,
            now_us: super::super::start::now_unix_micros()?,
            bridge: Arc::default(),
        })?;
        external.cancel_pending_claim(&claim.claim_id);
        Ok(())
    }

    fn lease(f: &Fixture) -> std::result::Result<ActiveLease, Box<dyn std::error::Error>> {
        Ok(ActiveLease {
            project_id: f.project.clone(),
            agent_id: f.a.clone(),
            agent_name: "visitor".into(),
            session_id: session::session()?,
            credential_id: session::record()?,
            lease_generation: 1,
            peer_pid: 1,
            peer_executable: None,
            peer_image_sha256: [1; 32],
            host_generation: se_types::Generation::new(1)?,
            expires_at_us: i64::MAX,
            reconcile_required: false,
            pending_write: None,
            approval_observer_lost: false,
            retired: Arc::new(tokio::sync::watch::channel(false).0),
            activity: activity::idle(),
        })
    }

    /// Protects: an unsettled revocation blocks a conditional stop; a stop that
    /// is refused, for whatever reason, leaves the host taking claims; and one
    /// that is allowed takes no claim or seat from then on, while what is left
    /// may still end.
    #[test]
    fn seats_and_agents_close_together_or_not_at_all() -> Check {
        let f = Fixture::new()?;
        seed(&f)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let context = host.execution_context();
            let coordinator = Arc::new(Scripted::default());
            let installed = context.custody.set(coordinator.clone());
            installed.map_err(|_| "the fixture host already had a coordinator")?;
            let external = &context.external;

            let seat = session::session()?;
            external.ensure_revoke_identity(&f.project, &f.a, &seat, true)?;
            let changing = LiveWork::SeatChange {
                project: f.project.clone(),
                agent: f.a.clone(),
            };
            assert_eq!(close_if_idle(&context)?, [changing]);
            claim(external, &f)?;
            let writes = &context.pending_writes;
            external.settle_pending_revocation(writes, &f.project, &f.a, &seat, false)?;

            let busy = vec![LiveWork::Requests { count: 1 }];
            *coordinator.answer.lock().map_err(|_| poisoned())? = Some(Ok(busy.clone()));
            assert_eq!(close_if_idle(&context)?, busy);
            claim(external, &f)?;
            *coordinator.answer.lock().map_err(|_| poisoned())? = Some(Err(poisoned()));
            assert!(close_if_idle(&context).is_err());
            claim(external, &f)?;

            assert!(close_if_idle(&context)?.is_empty());
            let asked = coordinator.asked_to_close.lock().map(|asked| asked.clone());
            assert_eq!(asked.map_err(|_| poisoned())?, [false, true, true, true]);
            let refused = claim(external, &f).err().ok_or("a claim opened")?;
            assert_eq!(refused.code(), se_types::Code::StateConflict, "{refused}");
            assert!(external.approval_lock(&f.project, &f.a).is_err());
            assert!(external.record_active_lease(lease(&f)?).is_err());
            external.agent_lock(&f.project, &f.a)?;
            external.record_active_lease(ActiveLease {
                reconcile_required: true,
                ..lease(&f)?
            })?;
            drop(context);
            release_host(&f, host).await
        })
    }
}
