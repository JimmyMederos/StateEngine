//! What this host knows about each listed external seat: whether its lease is
//! live, and the turn its client last reported.
use super::ExecutionContext;
use se_core::ops::{AgentRow, AnyOutput};
use se_store::{Admission, Scope};
use se_types::{ProjectId, Read};

/// Overlay the live leases on the rows of an agent read.
pub(super) fn observe(context: &ExecutionContext, admission: &Admission, output: &mut AnyOutput) {
    let Scope::Project(project) = &admission.scope else {
        return;
    };
    let rows: &mut [AgentRow] = match output {
        AnyOutput::ProjectStatus(status) => match &mut status.value.agents {
            Some(agents) => agents.items_mut(),
            None => return,
        },
        AnyOutput::AgentList(list) => list.value.page.items_mut(),
        AnyOutput::AgentShow(status) => match &mut status.value.agent {
            Read::Present { value } => std::slice::from_mut(value),
            _ => return,
        },
        _ => return,
    };
    let now_us = super::start::now_unix_micros().unwrap_or(0);
    for row in rows {
        overlay(context, project, row, now_us);
    }
}

fn overlay(context: &ExecutionContext, project: &ProjectId, row: &mut AgentRow, now_us: i64) {
    let Some(view) = row.external_seat.as_mut() else {
        return;
    };
    if let Ok(Some(lease)) = context.external.active_lease(project, &row.id, now_us) {
        view.state = "active".into();
        view.session_id = Some(lease.session_id);
        view.lease_generation = Some(lease.lease_generation);
        view.activity = Some(lease.activity.borrow().phase.reported().as_str().into());
        view.expires_at = se_core::ops::receipt::timestamp(lease.expires_at_us).ok();
        view.revocation_reason = None;
    } else if view.state == "active" {
        // Host restarted without an active connection in this generation.
        view.state = "expired".into();
        view.lease_generation = None;
        view.expires_at = None;
    }
}
