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
    /// A seat being approved, revoked or settled at this moment.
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

/// Everything live in this host. When that is nothing, the coordinator admits
/// no new work from the same moment, so the stop this allows ends nothing.
pub(super) fn close_if_idle(context: &ExecutionContext) -> Result<Vec<LiveWork>> {
    let mut live = context
        .external
        .live_work(super::start::now_unix_micros()?)?;
    if let Some(custody) = context.custody.get() {
        live.extend(custody.live_work(live.is_empty())?);
    }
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
}
