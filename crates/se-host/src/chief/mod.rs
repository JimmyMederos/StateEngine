//! The Chief of Staff's operations on attached projects. The caller's
//! verified admission decides who may run them; each attached project is
//! then read or written through its own Chief of Staff admission, which the
//! store re-checks as attached, so a revoked project drops out at once.
mod directive;
pub(crate) mod workdir;

use crate::client::lease::Deadline;
use crate::runtime::{ExecutedCall, ExecutionContext, HostedCall, HostedInput};
use se_core::{
    admission::read_scope,
    chief::{inbox, rollup},
    commit::Cx,
    ops::{AnyOp, inputs::Validate},
    store_error::store_error,
};
use se_store::{Admission, Snapshot, SqliteSnapshot};
use se_types::Result;

/// Run one of the Chief of Staff's operations the host routes itself.
pub(crate) async fn execute(
    context: &ExecutionContext,
    call: HostedCall,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    let HostedInput::Operation(op) = &call.input else {
        return Err(se_types::SeError::invalid(
            "Chief of Staff operation",
            "an operation",
        ));
    };
    match op.chief_route() {
        Some(se_core::chief::ChiefRoute::Status) => status(context, call, deadline).await,
        Some(se_core::chief::ChiefRoute::Inbox) => read_inbox(context, call, deadline).await,
        Some(se_core::chief::ChiefRoute::Escalate) => {
            directive::escalate(context, call, deadline).await
        }
        Some(se_core::chief::ChiefRoute::Direct { project, kind }) => {
            let selector = project.to_owned();
            directive::direct(context, call, selector, kind, deadline).await
        }
        None => Err(se_types::SeError::invalid(
            op.meta().name,
            "a Chief of Staff host-routed operation",
        )),
    }
}

fn completed(output: se_core::ops::AnyOutput) -> ExecutedCall {
    ExecutedCall {
        host_phases: Default::default(),
        output,
        write_timings: None,
        committed: None,
        capture_commits: vec![],
        capture_keys: vec![],
    }
}

/// Mail to the Chief of Staff in one named or every attached project.
async fn read_inbox(
    context: &ExecutionContext,
    call: HostedCall,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    let HostedInput::Operation(op) = call.input else {
        return Err(se_types::SeError::invalid("chief.inbox", "an inbox read"));
    };
    let AnyOp::ChiefInbox(input) = *op else {
        return Err(se_types::SeError::invalid("chief.inbox", "an inbox read"));
    };
    input.validate()?;
    let caller = call.admission;
    let output = context
        .run_foreground(deadline, move |context| {
            let targets = directive::targets(context, &caller)?;
            let selected = match &input.project {
                Some(selector) => {
                    vec![directive::resolve(context, &caller, &targets, selector)?]
                }
                None => targets
                    .attached
                    .iter()
                    .map(|project| {
                        let admission =
                            rollup::project_admission(&caller, &targets.chief, project.clone());
                        (project.clone(), admission)
                    })
                    .collect(),
            };
            let projects = selected
                .into_iter()
                .map(|(project, admission)| {
                    (
                        project,
                        read(context, &admission, |cx| inbox::project(&input, cx)),
                    )
                })
                .collect();
            Ok(inbox::output(&targets, projects))
        })
        .await?;
    Ok(completed(output.into()))
}

async fn status(
    context: &ExecutionContext,
    call: HostedCall,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    let caller = call.admission;
    let output = context
        .run_foreground(deadline, move |context| {
            let targets = read(context, &caller, rollup::targets)?;
            let projects = targets.as_ref().map_or_else(Vec::new, |targets| {
                targets
                    .attached
                    .iter()
                    .map(|project| {
                        let admission =
                            rollup::project_admission(&caller, &targets.chief, project.clone());
                        (project.clone(), read(context, &admission, rollup::project))
                    })
                    .collect()
            });
            Ok(rollup::output(targets.as_ref(), projects))
        })
        .await?;
    Ok(completed(output.into()))
}

/// One finite snapshot under `admission`, closed before it returns.
fn read<T>(
    context: &ExecutionContext,
    admission: &Admission,
    work: impl FnOnce(&mut Cx<'_, SqliteSnapshot>) -> Result<T>,
) -> Result<T> {
    let phase = crate::runtime::executor::checked_pooled_phase(&context.reads, context.generation)?;
    let mut snapshot = phase
        .into_snapshot(read_scope(admission))
        .map_err(|e| store_error(&e))?;
    let result = work(&mut Cx {
        read: &mut snapshot,
        admission,
    });
    crate::runtime::executor::close_read(result, snapshot.close())
}
