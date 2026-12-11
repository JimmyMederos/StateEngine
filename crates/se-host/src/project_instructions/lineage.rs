//! Who a seat descends from. Every managed session records who launched it, so
//! a session a remote peer started is found again however many local agents
//! stand between it and the seat.
use super::SeatOrigin;
use se_core::store_error::store_error;
use se_store::{Actor, Admission, EventBody, ReadPhase, Scope, SessionSurface, Snapshot};
use se_types::{AgentId, ProjectId, Result, SessionId};
use std::{num::NonZeroU32, time::Duration};

/// More launches than any real chain holds; a longer one is never proved local.
const MAX_LAUNCHES: usize = 1024;
/// Pages of one agent's own sessions read to find the one before a relaunch.
const MAX_PAGES: usize = 64;

/// Whoever made one launch.
enum Launcher {
    Origin(SeatOrigin),
    Agent(AgentId, SessionId),
}

fn launcher(actor: &Actor, session: Option<&SessionId>) -> Launcher {
    match (actor, session) {
        (Actor::Agent(agent), Some(session)) => Launcher::Agent(agent.clone(), session.clone()),
        (Actor::Human(_) | Actor::Chief(_), _) => Launcher::Origin(SeatOrigin::Local),
        // Nothing proves an agent without its session, or a guest, is local.
        (Actor::Agent(_), None) | (Actor::Remote(_) | Actor::Guest, _) => {
            Launcher::Origin(SeatOrigin::RemotePeer)
        }
    }
}

/// A seat's project and who started it. The Owner is local and a remote
/// principal is a remote peer; a guest, a session-less agent, or the Chief of
/// Staff acting on an attached project is no seat of that project at all.
pub(super) fn of_seat(
    phase: ReadPhase,
    seat: &Admission,
) -> Result<(ReadPhase, Option<(ProjectId, SeatOrigin)>)> {
    let Scope::Project(project) = &seat.scope else {
        return Ok((phase, None));
    };
    let (phase, origin) = match (&seat.actor, &seat.session) {
        (Actor::Agent(agent), Some(session)) => {
            let launch = (agent.clone(), session.clone());
            of_session(phase, project, launch, seat.generation)?
        }
        (Actor::Human(_), _) => (phase, SeatOrigin::Local),
        (Actor::Remote(_), _) => (phase, SeatOrigin::RemotePeer),
        (Actor::Agent(_), None) | (Actor::Guest | Actor::Chief(_), _) => return Ok((phase, None)),
    };
    Ok((phase, Some((project.clone(), origin))))
}

/// Who a planned launch descends from, through the agent session making it.
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub(super) async fn of_launch(
    store: &crate::runtime::store::Store,
    deadline: &crate::client::lease::Deadline,
    plan: &se_core::ops::agent_launch::LaunchPlan,
    caller: &Admission,
) -> Result<SeatOrigin> {
    if plan.remote.is_some() || plan.delegated_from.is_some() {
        return Ok(SeatOrigin::RemotePeer);
    }
    let launch = match launcher(&caller.actor, caller.session.as_ref()) {
        Launcher::Origin(origin) => return Ok(origin),
        // An agent relaunching itself acts as its replacement, which is not
        // recorded yet: the session being replaced is the one that asked.
        Launcher::Agent(agent, session) if session == plan.session => {
            let se_types::Read::Present { value } = &plan.control.latest_session else {
                return Ok(SeatOrigin::RemotePeer);
            };
            let Some((replaced, _)) = prepared(value) else {
                return Ok(SeatOrigin::RemotePeer);
            };
            (agent, replaced.clone())
        }
        Launcher::Agent(agent, session) => (agent, session),
    };
    let (reads, project) = (store.reads.clone(), plan.project.id.clone());
    let generation = store.generation.get();
    store
        .pool
        .run(crate::BlockingClass::Foreground, deadline, move || {
            let phase = reads.read_phase().map_err(|e| store_error(&e))?;
            let (phase, origin) = of_session(phase, &project, launch, generation)?;
            super::close_read(Ok(origin), phase.close())
        })
        .await
}

/// Follow a recorded session back through every agent session that launched
/// the one before it, to the Owner or to a remote peer.
fn of_session(
    mut phase: ReadPhase,
    project: &ProjectId,
    launch: (AgentId, SessionId),
    generation: u64,
) -> Result<(ReadPhase, SeatOrigin)> {
    let (mut agent, mut session) = launch;
    for _ in 0..MAX_LAUNCHES {
        if phase
            .session_launched_remotely(project, &agent, &session)
            .map_err(|e| store_error(&e))?
        {
            return Ok((phase, SeatOrigin::RemotePeer));
        }
        let record = se_core::scope::require_present(
            phase
                .agent_session(project, &agent, &session)
                .map_err(|e| store_error(&e))?,
            "launching session",
            "Relaunch the agent from the Owner's terminal.",
        )?;
        // Only the Owner's approval or their own terminal seats a session
        // StateEngine did not start.
        let Some((_, surface)) = prepared(&record) else {
            return Ok((phase, SeatOrigin::RemotePeer));
        };
        if let Some(SessionSurface::External | SessionSurface::Observed) = surface {
            return Ok((phase, SeatOrigin::Local));
        }
        let recorded = &record.original.as_deref().unwrap_or(&record.current).header;
        (agent, session) = match launcher(&recorded.actor, recorded.session.as_ref()) {
            Launcher::Origin(origin) => return Ok((phase, origin)),
            // An agent that relaunched itself recorded its own replacement.
            Launcher::Agent(same, own) if own == session => {
                let scope = se_core::admission::read_scope(&Admission {
                    scope: Scope::Project(project.clone()),
                    actor: Actor::Agent(same.clone()),
                    session: Some(own.clone()),
                    generation,
                });
                let before;
                (phase, before) = phase
                    .with_snapshot(scope, |read| replaced_by(read, &own))
                    .map_err(|e| store_error(&e))?;
                match before? {
                    Some(before) => (same, before),
                    None => return Ok((phase, SeatOrigin::RemotePeer)),
                }
            }
            Launcher::Agent(agent, session) => (agent, session),
        };
    }
    Ok((phase, SeatOrigin::RemotePeer))
}

/// The agent's session recorded just before `session`, in its own snapshot.
fn replaced_by<S: Snapshot>(read: &mut S, session: &SessionId) -> Result<Option<SessionId>> {
    let one = NonZeroU32::MIN;
    let (mut before, mut after) = (None, None);
    for _ in 0..MAX_PAGES {
        let page = read
            .sessions(se_store::ReadBudget {
                page: se_types::PageRequest {
                    after,
                    limit: one.saturating_add(99),
                    max_bytes: one.saturating_add(1024 * 1024 - 1),
                },
                deadline: Duration::from_millis(250),
            })
            .map_err(|e| store_error(&e))?;
        for record in page.items() {
            match prepared(record) {
                Some((found, _)) if found == session => return Ok(before),
                Some((found, _)) => before = Some(found.clone()),
                None => {}
            }
        }
        after = match page.next() {
            Some(next) if !page.items().is_empty() => Some(next.clone()),
            _ => return Ok(None),
        };
    }
    Ok(None)
}

/// The session an original preparation records; no other event proves a launch.
fn prepared(record: &se_store::ProjectionRecord) -> Option<(&SessionId, Option<SessionSurface>)> {
    let EventBody::SessionPrepared {
        session, surface, ..
    } = &record.original.as_deref().unwrap_or(&record.current).body
    else {
        return None;
    };
    Some((session, *surface))
}
