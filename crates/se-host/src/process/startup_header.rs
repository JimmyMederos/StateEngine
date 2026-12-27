//! Compact live startup header for managed agent launches.
//!
//! Reads unread mail and open/blocked assignments from one bounded snapshot
//! scoped to the target seat's own authorized admission. Absent, unknown,
//! unreadable, scope-restricted, or truncated reads are surfaced as bounded,
//! path-free categories and never collapsed into zero.
use super::owned::Work;
use crate::client::lease::Deadline;
use se_core::ops::{
    agent_launch::LaunchPlan,
    assignment::{AssignmentState, classify_open_record},
    continuity::{Exchange, last_exchange},
};
use se_mcp::prompt::{
    ManagedStartupHeader, StartupAssignmentScope, StartupAssignments, StartupCount, StartupNote,
    StartupReadFault,
};
use se_store::{Actor, EventBody, ProjectionRecord, ReadBudget, Snapshot, StoreErrorCode};
use se_types::{AgentId, Page, PageRequest, Read, SeError};
use std::{num::NonZeroU32, time::Duration};

const ASSIGNMENT_LIMIT: NonZeroU32 = match NonZeroU32::new(100) {
    Some(n) => n,
    None => NonZeroU32::MIN,
};
const ASSIGNMENT_MAX_BYTES: NonZeroU32 = match NonZeroU32::new(192 * 1024) {
    Some(n) => n,
    None => NonZeroU32::MIN,
};

/// What each side of an earlier conversation's last exchange may take.
const EXCHANGE_BYTES: usize = 300;

impl super::LaunchCoordinator {
    /// The launch's first input: the live startup header, then its task.
    pub(super) async fn initial_input(
        &self,
        plan: &LaunchPlan,
        work: &Work,
        deadline: &Deadline,
    ) -> se_types::Result<se_types::Body> {
        let agent_id = plan.agent.id.clone();
        // A launch that reopens the saved conversation still has it in view.
        let anew = !matches!(plan.conversation, Read::Present { .. });
        let counts = match deadline.remaining() {
            Ok(remaining) => {
                let timeout = remaining.min(Duration::from_secs(2));
                // Always read under the target seat's own authorized session
                // admission so the header matches what the seat itself can
                // read via MCP.
                let seat_admission = self.session_admission(work);
                self.store
                    .read(seat_admission, deadline, move |cx| {
                        let mut counts = read_live_counts(cx.read, &agent_id, timeout);
                        if anew {
                            let last = last_exchange(&agent_id, EXCHANGE_BYTES, cx);
                            counts.earlier = last.map_err(|error| classify_se_error(&error));
                        }
                        Ok(counts)
                    })
                    .await
            }
            Err(err) => Err(err),
        };
        let LiveCounts {
            unread_mail,
            saved_note,
            assignments,
            earlier,
        } = counts.unwrap_or_else(|err| LiveCounts::fault(classify_se_error(&err)));
        let header = ManagedStartupHeader {
            seat_name: plan.agent.name.clone(),
            agent_id: plan.agent.id.clone(),
            project_name: plan.project.name.clone(),
            project_id: plan.project.id.clone(),
            unread_mail,
            assignments,
            saved_note,
            earlier,
            chief: plan.workspace == se_core::ops::agent_launch::LaunchWorkspace::CoordinationHome,
        };
        // A canonical agent ID is a safe, unambiguous mail selector even
        // after a rename. Keep the caller's original launch intent unchanged.
        let task = plan.input.task.as_deref();
        let addressed = work
            .initial_task_requester
            .as_ref()
            .zip(task)
            .map(|(id, task)| {
                format!("Requested by agent {id}. Reply with stateengine_msg_send to {id}.\n{task}")
            });
        se_mcp::prompt::initial_input_with_header(&header, addressed.as_deref().or(task))
    }
}

fn classify_store_error(code: StoreErrorCode) -> StartupReadFault {
    match code {
        StoreErrorCode::Absent => StartupReadFault::Absent,
        StoreErrorCode::ScopeMismatch => StartupReadFault::ScopeRestricted,
        StoreErrorCode::MigrationRequired | StoreErrorCode::MigrationFailed => {
            StartupReadFault::SchemaUpgradeRequired
        }
        StoreErrorCode::Busy | StoreErrorCode::Backpressure => StartupReadFault::TimedOut,
        _ => StartupReadFault::Unreadable,
    }
}

fn classify_se_error(err: &SeError) -> StartupReadFault {
    match err.class() {
        se_types::Class::Cancelled => StartupReadFault::TimedOut,
        se_types::Class::Unauthorized | se_types::Class::Refused => {
            StartupReadFault::ScopeRestricted
        }
        se_types::Class::Unknown => StartupReadFault::Unknown,
        _ => StartupReadFault::Unreadable,
    }
}

/// What waits for a seat, as one snapshot read it.
struct LiveCounts {
    unread_mail: StartupCount,
    saved_note: StartupNote,
    assignments: StartupAssignments,
    earlier: Result<Option<Exchange>, StartupReadFault>,
}

impl LiveCounts {
    fn fault(fault: StartupReadFault) -> Self {
        Self {
            unread_mail: StartupCount::Fault(fault),
            saved_note: StartupNote::Fault(fault),
            assignments: StartupAssignments::Fault(fault),
            earlier: Err(fault),
        }
    }
}

fn read_live_counts<R: Snapshot>(
    read: &mut R,
    agent_id: &AgentId,
    timeout: Duration,
) -> LiveCounts {
    let head = match read.resume_head(Actor::Agent(agent_id.clone())) {
        Ok(Read::Present { value }) => Ok(value),
        Ok(Read::Absent { .. }) => Err(StartupReadFault::Absent),
        Ok(Read::Unknown { .. }) => Err(StartupReadFault::Unknown),
        Ok(Read::Unreadable { .. }) => Err(StartupReadFault::Unreadable),
        Err(err) => Err(classify_store_error(err.code)),
    };
    let (unread_mail, saved_note) = match head {
        Ok(head) if head.working_state.is_some() => {
            (StartupCount::Exact(head.unread), StartupNote::Saved)
        }
        Ok(head) => (StartupCount::Exact(head.unread), StartupNote::None),
        Err(fault) => (StartupCount::Fault(fault), StartupNote::Fault(fault)),
    };
    let scope = match read.project_captain() {
        Ok(Read::Present { value }) => match &value.current.body {
            EventBody::ProjectCaptainChanged {
                captain: Some(Actor::Agent(id)),
                ..
            } if id == agent_id => Ok(StartupAssignmentScope::Project),
            EventBody::ProjectCaptainChanged { .. } => Ok(StartupAssignmentScope::Own),
            _ => Err(StartupReadFault::Unreadable),
        },
        Ok(Read::Absent { .. }) => Ok(StartupAssignmentScope::Own),
        Ok(Read::Unknown { .. }) => Err(StartupReadFault::Unknown),
        Ok(Read::Unreadable { .. }) => Err(StartupReadFault::Unreadable),
        Err(err) => Err(classify_store_error(err.code)),
    };
    let assignments = match scope {
        Err(fault) => StartupAssignments::Fault(fault),
        Ok(scope) => {
            let budget = ReadBudget {
                page: PageRequest {
                    after: None,
                    limit: ASSIGNMENT_LIMIT,
                    max_bytes: ASSIGNMENT_MAX_BYTES,
                },
                deadline: timeout,
            };
            match read.open_assignments(budget) {
                Ok(page) => summarize_assignments(&page, agent_id, scope),
                Err(err) => StartupAssignments::Fault(classify_store_error(err.code)),
            }
        }
    };
    LiveCounts {
        unread_mail,
        saved_note,
        assignments,
        earlier: Ok(None),
    }
}

fn summarize_assignments(
    page: &Page<ProjectionRecord>,
    agent_id: &AgentId,
    scope: StartupAssignmentScope,
) -> StartupAssignments {
    let (mut mine_open, mut mine_working, mut mine_blocked) = (0usize, 0usize, 0usize);
    for record in page.items() {
        let Ok((_, assignee, _, state)) = classify_open_record(record) else {
            return StartupAssignments::Fault(StartupReadFault::Unreadable);
        };
        if &assignee == agent_id {
            match state {
                AssignmentState::Open => mine_open += 1,
                AssignmentState::Working => mine_working += 1,
                AssignmentState::Blocked => mine_blocked += 1,
            }
        }
    }
    StartupAssignments::Observed {
        scope,
        mine_open,
        mine_working,
        mine_blocked,
        project_total: page.items().len(),
        complete: page.window().complete(),
    }
}
