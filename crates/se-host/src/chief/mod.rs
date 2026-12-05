//! The Chief of Staff's cross-project status. The caller's verified
//! admission decides who may read it; each attached project is then read
//! through its own read-only Chief of Staff admission, which the store
//! re-checks as attached, so a revoked project drops out at once.
pub(crate) mod workdir;

use crate::client::lease::Deadline;
use crate::runtime::{ExecutedCall, ExecutionContext, HostedCall};
use se_core::{admission::read_scope, chief::rollup, commit::Cx, store_error::store_error};
use se_store::{Admission, Snapshot, SqliteSnapshot};
use se_types::Result;

pub(crate) async fn status(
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
    Ok(ExecutedCall {
        host_phases: Default::default(),
        output: output.into(),
        write_timings: None,
        committed: None,
        capture_commits: vec![],
        capture_keys: vec![],
    })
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
