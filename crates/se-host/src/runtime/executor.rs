//! The sole async store bridge. Synchronous planning, submission and continuation
//! run on bounded blocking jobs; only the owned commit completion is awaited.
use super::failure::WriteIdentity;
use super::timings::{self, Mode};
use super::*;
use crate::client::lease::Deadline;
use se_core::{
    admission::{HumanTerminal, read_scope},
    commit::{Cx, OpStep},
    dispatch::Kernel,
    ops::AnyOutput,
    ports::{CustodyPlan, Then},
    store_error::store_error,
};
use se_store::{Admission, AtomicBatch, Snapshot, SqliteSnapshot};
use se_types::{Read, Result, SeError};
use std::future::Future;

type Step = OpStep<AnyOutput, Then, CustodyPlan>;
pub(super) struct Planned {
    step: Step,
    observations: Vec<crate::AgentObservationPlan>,
    kernel: Kernel,
    admission: Admission,
    terminal: HumanTerminal,
    operation: &'static str,
    natural_key: Option<String>,
}
/// The plan fields the commit arm consumes after the step is dispatched.
struct CommitFields {
    kernel: Kernel,
    admission: Admission,
    operation: &'static str,
    natural_key: Option<String>,
}
/// The optional runtime resources the status and atlas arms consume while planning.
struct PlanResources<'a> {
    atlas: Option<(
        &'a crate::atlas_runtime::read_port::AtlasOwnerPort,
        Option<crate::atlas_runtime::record_fence::RecordFeedTicket>,
    )>,
    status_home: Option<&'a std::path::Path>,
}
/// The explicit bound prevents a later snapshot/SQL-handle change from silently
/// making the host's concrete execution future local to a worker thread.
#[expect(
    clippy::manual_async_fn,
    reason = "The public handoff checks its future is Send."
)]
pub fn execute(
    context: ExecutionContext,
    call: ExecutionCall,
) -> impl Future<Output = Result<ExecutedCall>> + Send {
    async move {
        let ExecutionCall { admitted, deadline } = call;
        if admitted
            .input
            .as_op()
            .is_some_and(se_core::ops::AnyOp::is_remote)
        {
            return super::remote::execute(&context, admitted, &deadline).await;
        }
        if admitted
            .input
            .as_op()
            .is_some_and(se_core::ops::AnyOp::is_chief_routed)
        {
            return crate::chief::execute(&context, admitted, &deadline).await;
        }
        let mut admitted = admitted;
        let is_outside_home = matches!(
            admitted.input.as_op(),
            Some(
                se_core::ops::AnyOp::HarnessAdd(_)
                    | se_core::ops::AnyOp::DelegationSet(_)
                    | se_core::ops::AnyOp::ConfigList(_)
                    | se_core::ops::AnyOp::MessageWait(_)
            )
        ) || matches!(
            admitted.input.as_op(),
            Some(se_core::ops::AnyOp::ConfigGet(input)) if input.key.starts_with("delegation.")
        );
        if is_outside_home && let HostedInput::Operation(op) = admitted.input {
            return match *op {
                se_core::ops::AnyOp::HarnessAdd(input) => {
                    crate::harness_setup::live::execute_harness_add(
                        &context,
                        input,
                        &admitted.admission,
                        &deadline,
                    )
                    .await
                }
                se_core::ops::AnyOp::DelegationSet(input) => {
                    crate::delegation_config::execute(
                        &context,
                        input,
                        &admitted.admission,
                        &deadline,
                    )
                    .await
                }
                se_core::ops::AnyOp::ConfigGet(input) => {
                    crate::delegation_config::execute_read(
                        &context,
                        crate::delegation_config::HomeConfigRead::DelegationGet(input),
                        &admitted.admission,
                        &deadline,
                    )
                    .await
                }
                se_core::ops::AnyOp::ConfigList(input) => {
                    crate::delegation_config::execute_read(
                        &context,
                        crate::delegation_config::HomeConfigRead::List(input),
                        &admitted.admission,
                        &deadline,
                    )
                    .await
                }
                se_core::ops::AnyOp::MessageWait(input) => {
                    crate::http::mail::wait::execute(
                        &context,
                        input,
                        &admitted.admission,
                        &deadline,
                    )
                    .await
                }
                _ => Err(se_core::scope::unreadable(
                    "hosted operation",
                    "unexpected dispatch arm",
                )),
            };
        }
        if let Some(updated) =
            crate::harness_setup::delegate_prep::prepare_for_call(&context, &admitted, &deadline)
                .await?
        {
            admitted.kernel = admitted.kernel.with_configuration(updated)?;
        }
        run(context, admitted, deadline).await
    }
}

/// Plan, commit and complete one admitted call through the ordinary path.
/// The Chief of Staff's operations re-enter here once the host has checked
/// the caller and admitted the attached project they act on.
pub(crate) async fn run(
    context: ExecutionContext,
    admitted: HostedCall,
    deadline: Deadline,
) -> Result<ExecutedCall> {
    #[cfg(feature = "remote")]
    let mut admitted = admitted;
    #[cfg(feature = "remote")]
    if let Err(error) = super::remote::resume_mail(&context, &admitted, &deadline).await
        && let Some(operation) = admitted.input.as_op_mut()
    {
        match operation {
            se_core::ops::AnyOp::Resume(input) => input.source_failure = Some(error.into_body()),
            se_core::ops::AnyOp::SessionContext(input) => {
                input.source_failure = Some(error.into_body())
            }
            _ => (),
        }
    }
    if matches!(
        admitted.input.as_op(),
        Some(se_core::ops::AnyOp::ProjectStatus(_) | se_core::ops::AnyOp::AgentShow(_))
    ) && let se_store::Scope::Project(project) = &admitted.admission.scope
    {
        crate::external::lifecycle::reconcile_expired_on_execution(
            &context,
            &context.owner,
            Some(project),
            None,
            &deadline,
        )
        .await?;
    }
    let reader = context.reads.clone();
    let generation = context.generation;
    let planning_context = context.clone();
    let plan_deadline = deadline.clone();
    let (prepared, planning) =
        timings::blocking(&context.blocking, Mode::Finite, &deadline, move || {
            let planner = super::planning::Planner::new(&planning_context);
            let phase = checked_pooled_phase(&reader, generation)?;
            planner.prepare(phase, admitted, plan_deadline)
        })
        .await?;
    prepared
        .execute(
            context,
            se_core::ops::HostPhaseTimings {
                planning: Some(planning),
                ..Default::default()
            },
        )
        .await
}

pub(super) async fn finish(
    context: ExecutionContext,
    planned: Planned,
    deadline: Deadline,
    host_phases: se_core::ops::HostPhaseTimings,
) -> Result<ExecutedCall> {
    let Planned {
        step,
        observations,
        kernel,
        admission,
        terminal,
        operation,
        natural_key,
    } = planned;
    match step {
        OpStep::Complete(output) => {
            finish_complete(
                context,
                admission,
                output,
                observations,
                deadline,
                host_phases,
            )
            .await
        }
        OpStep::Commit { batch, then } => {
            finish_commit(
                context,
                batch,
                then,
                CommitFields {
                    kernel,
                    admission,
                    operation,
                    natural_key,
                },
                deadline,
                host_phases,
            )
            .await
        }
        #[cfg(feature = "import")]
        OpStep::Custody(CustodyPlan::ImportNode(input)) => {
            finish_import(context, input, admission, kernel, deadline, host_phases).await
        }
        OpStep::Custody(CustodyPlan::Initialize(input)) => {
            finish_init(
                context,
                input,
                admission,
                kernel,
                terminal,
                deadline,
                host_phases,
            )
            .await
        }
        OpStep::Custody(CustodyPlan::Forget(input)) => {
            finish_forget(context, input, admission, deadline, host_phases).await
        }
        OpStep::Custody(plan) => {
            finish_custody(context, plan, admission, deadline, host_phases).await
        }
    }
}
/// Observe the completed output and hand it to native custody.
async fn finish_complete(
    context: ExecutionContext,
    admission: Admission,
    mut output: AnyOutput,
    observations: Vec<crate::AgentObservationPlan>,
    deadline: Deadline,
    host_phases: se_core::ops::HostPhaseTimings,
) -> Result<ExecutedCall> {
    let native = matches!(&output, AnyOutput::ProjectStatus(_))
        .then(|| context.custody.get().cloned())
        .flatten();
    if !observations.is_empty() || native.is_some() {
        let observe_deadline = deadline.clone();
        let command_home = context.state_directory.clone();
        let observed_admission = admission.clone();
        output = context
            .blocking
            .run(BlockingClass::Foreground, &deadline, move || {
                observe_deadline.remaining()?;
                se_harness::observation::output::observe(
                    &mut output,
                    observations,
                    observe_deadline.at(),
                    &command_home,
                    crate::state_files::machine_identity_in,
                )?;
                if let Some(native) = native {
                    native.observe_native_output(
                        &mut output,
                        &observed_admission,
                        &observe_deadline,
                    )?;
                }
                observe_deadline.remaining()?;
                Ok(output)
            })
            .await?;
    }
    if let Some(custody) = context.custody.get() {
        output = custody.observe_output(output, &deadline).await?;
        output = custody.observe_peers(output, &admission, &deadline).await?;
    }
    if !matches!(admission.actor, se_store::Actor::Human(_)) {
        strip_owner_approvals(&mut output);
    }
    enrich_external_seats(&context, &admission, &mut output);
    Ok(ExecutedCall {
        host_phases,
        output,
        write_timings: None,
        committed: None,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}

fn strip_owner_approvals(output: &mut AnyOutput) {
    match output {
        AnyOutput::ProjectStatus(status) => {
            if let Some(agents) = &mut status.value.agents {
                for row in agents.items_mut() {
                    row.pending_approvals.clear();
                }
            }
        }
        AnyOutput::AgentList(list) => {
            for row in list.value.page.items_mut() {
                row.pending_approvals.clear();
            }
        }
        AnyOutput::AgentShow(show) => {
            if let Read::Present { value } = &mut show.value.agent {
                value.pending_approvals.clear();
            }
        }
        _ => {}
    }
}

fn enrich_external_seats(
    context: &ExecutionContext,
    admission: &Admission,
    output: &mut AnyOutput,
) {
    let se_store::Scope::Project(project) = &admission.scope else {
        return;
    };
    let now_us = super::start::now_unix_micros().unwrap_or(0);
    let update = |row: &mut se_core::ops::AgentRow| {
        let Some(view) = row.external_seat.as_mut() else {
            return;
        };
        if let Ok(Some(lease)) = context.external.active_lease(project, &row.id, now_us) {
            view.state = "active".into();
            view.session_id = Some(lease.session_id);
            view.lease_generation = Some(lease.lease_generation);
            view.expires_at = se_core::ops::receipt::timestamp(lease.expires_at_us).ok();
            view.revocation_reason = None;
        } else if view.state == "active" {
            // Host restarted without an active connection in this generation.
            view.state = "expired".into();
            view.lease_generation = None;
            view.expires_at = None;
        }
    };
    match output {
        AnyOutput::ProjectStatus(status) => {
            if let Some(agents) = &mut status.value.agents {
                for row in agents.items_mut() {
                    update(row);
                }
            }
        }
        AnyOutput::AgentShow(status) => {
            if let se_types::Read::Present { value } = &mut status.value.agent {
                update(value);
            }
        }
        _ => (),
    }
}
/// Submit the batch and run the committed continuation on a pooled read phase.
async fn finish_commit(
    context: ExecutionContext,
    batch: AtomicBatch,
    then: Then,
    fields: CommitFields,
    deadline: Deadline,
    mut host_phases: se_core::ops::HostPhaseTimings,
) -> Result<ExecutedCall> {
    let generation = context.generation;
    let CommitFields {
        kernel,
        admission,
        operation,
        natural_key,
    } = fields;
    let identity = WriteIdentity {
        operation,
        natural_key,
        key: batch.request.as_ref().map(|request| request.key.clone()),
        natural_events: if batch.request.is_none() {
            batch
                .events
                .iter()
                .map(|event| event.header.event.clone())
                .collect()
        } else {
            Vec::new()
        },
    };
    let (mut receipt, submission, completion_wait_us) =
        super::submit::measured(&context, batch, &identity, &deadline).await?;
    host_phases.submission = Some(submission);
    host_phases.completion_wait_us = Some(completion_wait_us);
    let committed = CommittedWrite {
        operation: identity.operation.into(),
        key: identity.key.clone(),
        natural_events: identity.natural_events.clone(),
        committed_events: receipt.events.clone(),
    };
    let write_timings = receipt.write_timings.take();
    let finish_deadline = deadline.clone();
    let pool = context.blocking.clone();
    let custody = context.custody.get().cloned();
    let (mut output, continuation) = timings::blocking(&pool, Mode::Finite, &deadline, move || {
        finish_deadline.remaining()?;
        let phase = checked_pooled_phase(&context.reads, generation)?;
        let mut read = phase
            .into_snapshot(read_scope(&admission))
            .map_err(|error| store_error(&error))?;
        let result = kernel.committed(
            then,
            receipt,
            &mut Cx {
                read: &mut read,
                admission: &admission,
            },
        );
        close_read(result, read.close())
    })
    .await
    .map_err(|error| committed.response_error(error))?;
    if let AnyOutput::ConfigSet(receipt) = &mut output
        && receipt.value.key.ends_with(".profile")
        && !matches!(receipt.value.commit.state, se_types::CommitState::Replayed)
        && receipt.value.current_revision == receipt.value.revision
        && let Some(custody) = custody
    {
        receipt.value.active_session_profile = match custody
            .active_session_profile(&receipt.value.project.id, &receipt.value.agent.id)
        {
            Ok(crate::ActiveSessionProfile::None) => None,
            Ok(crate::ActiveSessionProfile::Running(profile)) => {
                Some(Read::Present { value: profile })
            }
            Ok(crate::ActiveSessionProfile::RunningUnknown) => Some(Read::Unknown {
                what: "the running session keeps its launch-time permissions until restarted"
                    .into(),
            }),
            Err(error) => Some(Read::Unreadable {
                source: "active session profile".into(),
                reason: error.to_string(),
                error: Some(Box::new(error.body)),
            }),
        };
    }
    host_phases.continuation = Some(continuation);
    Ok(ExecutedCall {
        host_phases,
        output,
        write_timings,
        committed: Some(committed),
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}
#[cfg(feature = "import")]
/// Execute the imported node plan through the history import bridge.
async fn finish_import(
    context: ExecutionContext,
    input: se_core::ops::ImportNode,
    admission: Admission,
    kernel: Kernel,
    deadline: Deadline,
    host_phases: se_core::ops::HostPhaseTimings,
) -> Result<ExecutedCall> {
    Ok(ExecutedCall {
        host_phases,
        output: super::history_import::execute(context, input, admission, kernel, &deadline)
            .await?,
        write_timings: None,
        committed: None,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}
/// Execute live project registration through the authoritative hosted writer.
async fn finish_init(
    context: ExecutionContext,
    input: se_core::ops::ProjectInit,
    admission: Admission,
    kernel: Kernel,
    terminal: HumanTerminal,
    deadline: Deadline,
    host_phases: se_core::ops::HostPhaseTimings,
) -> Result<ExecutedCall> {
    let (output, committed) =
        super::project_init::execute(context, input, admission, kernel, terminal, &deadline)
            .await?;
    Ok(ExecutedCall {
        host_phases,
        output,
        write_timings: None,
        committed,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}
/// Execute a store forget plan through the forget bridge.
async fn finish_forget(
    context: ExecutionContext,
    input: se_core::ops::StoreForget,
    admission: Admission,
    deadline: Deadline,
    host_phases: se_core::ops::HostPhaseTimings,
) -> Result<ExecutedCall> {
    Ok(ExecutedCall {
        host_phases,
        output: super::forget::execute(context, input, admission, &deadline).await?,
        write_timings: None,
        committed: None,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}
/// Dispatch a native custody plan to the typed coordinator.
async fn finish_custody(
    context: ExecutionContext,
    plan: CustodyPlan,
    admission: Admission,
    deadline: Deadline,
    host_phases: se_core::ops::HostPhaseTimings,
) -> Result<ExecutedCall> {
    match context.custody.get() {
        Some(custody) => {
            let is_human = matches!(admission.actor, se_store::Actor::Human(_));
            let mut output = custody.execute(plan, admission, &deadline).await?;
            if !is_human {
                strip_owner_approvals(&mut output);
            }
            Ok(ExecutedCall {
                host_phases,
                output,
                write_timings: None,
                committed: None,
                capture_commits: Vec::new(),
                capture_keys: Vec::new(),
            })
        }
        None => Err(se_core::scope::unreadable(
            "host native custody",
            "the typed native coordinator must resolve this plan before store execution; no transaction or synthetic receipt was produced",
        )),
    }
}
pub(super) fn plan(
    phase: se_store::ReadPhase,
    call: HostedCall,
    status_home: Option<&std::path::Path>,
    atlas: Option<(
        &crate::atlas_runtime::read_port::AtlasOwnerPort,
        Option<crate::atlas_runtime::record_fence::RecordFeedTicket>,
    )>,
) -> Result<Planned> {
    let natural_key = match &call.input {
        HostedInput::Capture(capture) => Some(format!(
            "session={:?}, provider={:?}, conversation={}, turn={}",
            call.admission.session,
            capture.request.provider,
            capture.request.conversation,
            capture.request.vendor_turn
        )),
        _ => None,
    };
    let operation = match &call.input {
        HostedInput::Operation(operation) => operation.meta().name,
        HostedInput::Capture(_) => "hook.claude",
    };
    let HostedCall {
        remote_credential: _,
        input,
        kernel,
        admission,
        terminal,
        selections,
    } = call;
    let mut read = phase
        .into_snapshot(read_scope(&admission))
        .map_err(|error| store_error(&error))?;
    let plan_arm = || {
        let mut cx = Cx {
            read: &mut read,
            admission: &admission,
        };
        match input {
            HostedInput::Operation(operation) => plan_operation(
                *operation,
                selections,
                &mut cx,
                PlanResources { atlas, status_home },
                &kernel,
                terminal.clone(),
                &admission,
            ),
            HostedInput::Capture(capture) => plan_capture(capture, selections, &mut cx),
        }
    };
    let result = plan_arm();
    let result = result.and_then(|step| {
        let observations = match &step {
            OpStep::Complete(output) => {
                se_harness::observation::output::prepare(&admission.scope, output, &mut read)?
            }
            _ => Vec::new(),
        };
        Ok((step, observations))
    });
    let (step, observations) = close_read(result, read.close())?;
    Ok(Planned {
        step,
        observations,
        kernel,
        admission,
        terminal,
        operation,
        natural_key,
    })
}
/// Plan a trusted operation against the planning snapshot.
fn plan_operation(
    mut operation: se_core::ops::AnyOp,
    selections: Option<se_core::ops::CliSelections>,
    cx: &mut Cx<'_, SqliteSnapshot>,
    resources: PlanResources<'_>,
    kernel: &Kernel,
    terminal: HumanTerminal,
    admission: &Admission,
) -> Result<Step> {
    let PlanResources { atlas, status_home } = resources;
    if let Some(selections) = selections {
        selections.apply(&mut operation, cx)?;
    }
    let context_bytes = match &operation {
        se_core::ops::AnyOp::SessionContext(input) => Some(input.byte_budget),
        _ => None,
    };
    if let Some(output) = se_cli_spec::metadata_output(&operation)? {
        return Ok(OpStep::Complete(output));
    }
    match kernel.plan(operation, cx, &terminal)? {
        OpStep::Complete(mut output)
            if matches!(output, AnyOutput::Resume(_) | AnyOutput::SessionContext(_)) =>
        {
            if let Some((owner, ticket)) = atlas {
                crate::atlas_continuity::attach(
                    owner,
                    ticket,
                    cx.read,
                    admission,
                    &mut output,
                    context_bytes,
                )?;
            }
            Ok(OpStep::Complete(output))
        }
        OpStep::Custody(CustodyPlan::ObserveStatus(input)) => match status_home {
            Some(home) => Ok(OpStep::Complete(super::status::prepare(input, home, cx)?)),
            None => Ok(OpStep::Custody(CustodyPlan::ObserveStatus(input))),
        },
        OpStep::Custody(CustodyPlan::AtlasAugment(input)) => {
            let result = atlas.map_or_else(
                || Ok(se_core::ops::AtlasHookOutput::default()),
                |(owner, ticket)| {
                    crate::atlas_hooks::owner_augment(owner, ticket, &input, cx.read, admission)
                },
            );
            Ok(OpStep::Complete(result?.into()))
        }
        OpStep::Custody(CustodyPlan::AtlasRead(request)) => {
            let (owner, ticket) = atlas.ok_or_else(|| {
                se_core::scope::unreadable(
                    "Atlas owner reader",
                    "the admitted runtime must supply its existing controller read port",
                )
            })?;
            Ok(OpStep::Complete(crate::atlas_queries::owner_read(
                owner,
                ticket,
                &request,
                cx.read,
                admission,
                super::start::now_unix_micros()? / 1000,
            )?))
        }
        step => Ok(step),
    }
}
/// Plan a trusted capture against the planning snapshot.
fn plan_capture(
    capture: Box<super::call::TrustedCapture>,
    selections: Option<se_core::ops::CliSelections>,
    cx: &mut Cx<'_, SqliteSnapshot>,
) -> Result<Step> {
    if selections.is_some() {
        return Err(SeError::invalid(
            "capture routing",
            "no CLI selection metadata on a trusted capture",
        ));
    }
    Ok(
        match se_core::ops::hook::plan(capture.request, capture.facts, cx)? {
            OpStep::Complete(output) => OpStep::Complete(output),
            OpStep::Commit { batch, then } => OpStep::Commit { batch, then },
            OpStep::Custody(never) => match never {},
        },
    )
}
pub(crate) fn close_read<T>(result: Result<T>, closed: se_store::StoreResult<()>) -> Result<T> {
    match (result, closed) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(store_error(&error)),
        (Err(original), Err(error)) => Err(original.with_cause(error)),
    }
}
#[cfg(feature = "listener")]
pub(crate) fn check_generation(
    reader: &se_store::SqliteReader,
    expected: se_types::Generation,
) -> Result<()> {
    let phase = checked_phase(reader, expected)?;
    close_read(Ok(()), phase.close())
}
#[cfg(any(test, feature = "grapt", feature = "listener"))]
pub(super) fn checked_phase(
    reader: &se_store::SqliteReader,
    expected: se_types::Generation,
) -> Result<se_store::ReadPhase> {
    let phase = reader.read_phase().map_err(|error| store_error(&error))?;
    generation_phase(phase, expected)
}
pub(crate) fn checked_pooled_phase(
    reader: &se_store::ReadPhasePool,
    expected: se_types::Generation,
) -> Result<se_store::ReadPhase> {
    let phase = reader.read_phase().map_err(|error| store_error(&error))?;
    generation_phase(phase, expected)
}
fn generation_phase(
    phase: se_store::ReadPhase,
    expected: se_types::Generation,
) -> Result<se_store::ReadPhase> {
    let result = phase
        .runtime_owner()
        .map_err(|error| store_error(&error))
        .and_then(|owner| match owner {
            Read::Present { value } if value.generation == expected => Ok(()),
            Read::Present { .. } => Err(SeError::invalid(
                "execution generation",
                "the same committed runtime owner generation",
            )),
            Read::Absent { checked } => Err(se_core::scope::unreadable(
                "execution generation",
                &format!("runtime owner absent: {checked}"),
            )),
            Read::Unreadable { source, reason, .. } => {
                Err(se_core::scope::unreadable(&source, &reason))
            }
            Read::Unknown { what } => {
                Err(se_core::scope::unreadable("execution generation", &what))
            }
        });
    match result {
        Ok(()) => Ok(phase),
        Err(error) => close_read(Err(error), phase.close()),
    }
}

#[cfg(test)]
#[path = "read_phase_tests.rs"]
pub(crate) mod read_phase_tests;
