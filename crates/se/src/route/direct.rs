//! One synchronous direct route; the caller owns the shared OS lease and verified authority.
use se_core::{
    admission::{HumanTerminal, read_scope},
    commit::{Cx, OpStep},
    dispatch::Kernel,
    ops::{AnyOp, AnyOutput},
    ports::{CustodyPlan, Then},
    store_error::{store_error, write_error},
};
use se_store::{Admission, DirectStore, ReadStore, RuntimeLease, Snapshot};
use se_types::{Detail, EventId, IdempotencyKey, Result, SeError, details};

pub enum Outcome {
    Complete(AnyOutput),
    Committed {
        output: AnyOutput,
        key: Option<IdempotencyKey>,
        natural_events: Vec<EventId>,
        events: Vec<EventId>,
    },
    Custody(CustodyPlan),
}
impl Outcome {
    /// The route's output. A custody plan here was never routed to its host
    /// coordinator, which is an internal fault rather than a result.
    pub fn into_output(self) -> Result<AnyOutput> {
        match self {
            Outcome::Complete(output) | Outcome::Committed { output, .. } => Ok(output),
            Outcome::Custody(plan) => Err(SeError::new(se_types::Detail::Internal(
                se_types::details::Internal {
                    report_id: "unrouted-cli-custody".into(),
                    location: match plan {
                        CustodyPlan::AtlasAugment(_) => "host Atlas augmentation reader",
                        CustodyPlan::AtlasRead(_) => "host Atlas reader",
                        CustodyPlan::ClaudeHook(_) => "hook",
                        CustodyPlan::Initialize(_) => "init",
                        #[cfg(feature = "import")]
                        CustodyPlan::ImportNode(_) => "host history importer",
                        CustodyPlan::ObserveStatus(_) => "status",
                        CustodyPlan::RuntimeUp(_) => "runtime.up",
                        CustodyPlan::RuntimeDown(_) => "runtime.down",
                        CustodyPlan::Uninstall(_) => "uninstall",
                        CustodyPlan::Launch(_) => "host launch coordinator",
                        CustodyPlan::Stop(_) => "host stop coordinator",
                        CustodyPlan::AgentWake(_) => "host wake coordinator",
                        CustodyPlan::DelegateStart(_) | CustodyPlan::DelegateCancel(_) => {
                            "host delegation coordinator"
                        }
                        CustodyPlan::Remove(_) => "host removal coordinator",
                        CustodyPlan::Forget(_) => "host erasure coordinator",
                    }
                    .into(),
                },
            ))),
        }
    }
}
/// A custody result carries no store read lease. The caller must release its
/// direct shared runtime lease before activating or forwarding to a host.
pub fn execute<S: DirectStore>(
    store: &mut S,
    lease: &dyn RuntimeLease,
    admission: &Admission,
    terminal: &HumanTerminal,
    kernel: &Kernel,
    op: AnyOp,
    selections: &se_core::ops::CliSelections,
    prior_write: bool,
) -> Result<Outcome> {
    let operation = op.meta().name;
    let step = plan(
        store,
        admission,
        terminal,
        kernel,
        op,
        selections,
        prior_write,
    )?;
    match step {
        OpStep::Complete(output) => Ok(Outcome::Complete(output)),
        OpStep::Custody(plan) => Ok(Outcome::Custody(plan)),
        OpStep::Commit { batch, then } => {
            let key = batch.request.as_ref().map(|request| request.key.clone());
            let natural_events = if key.is_none() {
                batch
                    .events
                    .iter()
                    .map(|event| event.header.event.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let receipt = store
                .append(batch, lease)
                .map_err(|error| write_error(&error, operation, key.as_ref(), &natural_events))?;
            let committed_events = receipt.events.clone();
            let continuation = (|| {
                let mut snapshot = store
                    .snapshot(read_scope(admission))
                    .map_err(|e| store_error(&e))?;
                let output = kernel.committed(
                    then,
                    receipt,
                    &mut Cx {
                        read: &mut snapshot,
                        admission,
                    },
                );
                let closed = snapshot.close().map_err(|e| store_error(&e));
                match output {
                    Ok(output) => {
                        closed?;
                        Ok(output)
                    }
                    Err(error) => Err(match closed {
                        Ok(()) => error,
                        Err(close) => error.with_cause(close),
                    }),
                }
            })();
            continuation
                .map(|output| Outcome::Committed {
                    output,
                    key: key.clone(),
                    natural_events: natural_events.clone(),
                    events: committed_events.clone(),
                })
                .map_err(|error| {
                    committed_failure(
                        operation,
                        key.as_ref(),
                        &natural_events,
                        &committed_events,
                        error,
                    )
                })
        }
    }
}

fn plan<S: ReadStore>(
    store: &S,
    admission: &Admission,
    terminal: &HumanTerminal,
    kernel: &Kernel,
    op: AnyOp,
    selections: &se_core::ops::CliSelections,
    prior_write: bool,
) -> Result<OpStep<AnyOutput, Then, CustodyPlan>> {
    let mut snapshot = store.snapshot(read_scope(admission)).map_err(|e| {
        let error = store_error(&e);
        if prior_write {
            error
        } else {
            error.with_committed(se_types::ErrorCommitted::No)
        }
    })?;
    let planned = plan_snapshot(&mut snapshot, admission, terminal, kernel, op, selections);
    let closed = snapshot.close().map_err(|e| store_error(&e));
    let step = match planned {
        Ok(step) => {
            closed?;
            step
        }
        Err(error) => {
            return Err(match closed {
                Ok(()) => error,
                Err(close) => error.with_cause(close),
            });
        }
    };
    Ok(step)
}

pub fn plan_snapshot<R: Snapshot>(
    snapshot: &mut R,
    admission: &Admission,
    terminal: &HumanTerminal,
    kernel: &Kernel,
    mut op: AnyOp,
    selections: &se_core::ops::CliSelections,
) -> Result<OpStep<AnyOutput, Then, CustodyPlan>> {
    let selected = selections.apply(
        &mut op,
        &mut Cx {
            read: snapshot,
            admission,
        },
    );
    selected.and_then(|()| {
        kernel.plan(
            op,
            &mut Cx {
                read: snapshot,
                admission,
            },
            terminal,
        )
    })
}

/// A received append receipt is definitive even if later readback/cleanup fails.
pub fn committed_failure(
    operation: &str,
    key: Option<&IdempotencyKey>,
    natural_events: &[EventId],
    committed_events: &[EventId],
    error: SeError,
) -> SeError {
    SeError::new(Detail::CommittedResponseUnavailable(
        details::CommittedResponseUnavailable {
            operation: operation.into(),
            key: key.map(ToString::to_string),
            natural_events: natural_events.to_vec().into_boxed_slice(),
            committed_events: committed_events.to_vec().into_boxed_slice(),
            reason: error.body.message().into(),
        },
    ))
    .with_cause(error)
}

/// Execute under the direct writer lease, naming a committed operation when
/// the store close fails after COMMIT.
pub(super) fn execute_direct(
    cx: &crate::bootstrap::Bootstrap,
    files: &super::files::Files,
    caller: &super::admit::Caller,
    selections: &se_core::ops::CliSelections,
    op: AnyOp,
    lease: super::files::DirectLease<&super::files::Files>,
) -> Result<AnyOutput> {
    use se_core::scope;
    use se_store::{SqliteFactory, StoreFactory, StoreOptions};
    use std::time::Duration;
    let store_options = StoreOptions {
        state_directory: cx.home.clone(),
        busy_timeout: Duration::from_millis(250),
    };
    let mut store = super::setup::uncommitted(scope::require_present(
        SqliteFactory::open_direct(&store_options, &lease)
            .map_err(|e| super::setup::uncommitted_store(&e))?,
        "initialized direct store",
        "Restore access to the initialized store in this same data home before retrying with the original --key; do not recreate or replace the store.",
    ))?;
    let base_facts = super::setup::uncommitted(super::execute::facts())?;
    let harness_prep = match &op {
        AnyOp::AgentCreate(input) => input.harness.as_deref().map(|h| (h, input.provider)),
        AnyOp::AgentConfigure(input) => input.harness.as_deref().map(|h| (h, None)),
        _ => None,
    };
    let (configuration, config_published) = if let Some((harness, provider)) = harness_prep
        && matches!(caller.admission.actor, se_store::Actor::Human(_))
        && caller.admission.session.is_none()
    {
        super::harness_setup::prepare_direct_agent_harness(cx, files, harness, provider)?
    } else {
        (cx.config.value.clone(), false)
    };
    // The same data home the host binds for its own writes.
    let kernel_result = Kernel::new(base_facts).and_then(|k| k.with_configuration(configuration));
    let kernel = (if config_published {
        kernel_result
    } else {
        super::setup::uncommitted(kernel_result)
    })?
    .with_config_origin(cx.config.origin.label())
    .with_command_home(&cx.home);
    let operation_name = op.meta().name;
    let result = execute(
        &mut store,
        &lease,
        &caller.admission,
        &caller.terminal,
        &kernel,
        op,
        selections,
        config_published,
    );
    let closed = store.close().map_err(|e| store_error(&e));
    match result {
        Ok(outcome) => {
            if let Err(error) = closed {
                return Err(match &outcome {
                    Outcome::Committed {
                        key,
                        natural_events,
                        events,
                        ..
                    } => committed_failure(
                        operation_name,
                        key.as_ref(),
                        natural_events,
                        events,
                        error,
                    ),
                    _ => error,
                });
            }
            outcome.into_output()
        }
        Err(error) => Err(match closed {
            Ok(()) => error,
            Err(close) => error.with_cause(close),
        }),
    }
}
