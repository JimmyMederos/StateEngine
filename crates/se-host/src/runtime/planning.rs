//! The admission read becomes the planning snapshot inside the same worker.
//! Only owned plans leave this module; no SQL handle crosses an await.
use super::{executor, *};
use crate::client::lease::Deadline;
use se_core::{admission::read_scope, store_error::store_error};
use se_store::{Admission, SqliteSnapshot};
use se_types::{Read, Result, SeError};
use std::sync::Arc;

pub struct PreparedCall(Prepared);
enum Prepared {
    ExpiredAtlasHook,
    Plan(Box<executor::Planned>, Deadline),
}
pub(super) struct Planner {
    atlas: Arc<crate::atlas_runtime::read_port::AtlasOwnerPort>,
    external: Arc<crate::external::ExternalRegistry>,
    ticket: Result<Option<crate::atlas_runtime::record_fence::RecordFeedTicket>>,
    generation: se_types::Generation,
    status_home: Option<std::path::PathBuf>,
}
impl Planner {
    /// Capture the record fence before opening the store snapshot, preserving
    /// the existing Atlas/store ordering without caching caller authority.
    pub(super) fn new(context: &ExecutionContext) -> Self {
        Self {
            ticket: context.atlas.records.ticket(),
            atlas: Arc::clone(&context.atlas),
            external: Arc::clone(&context.external),
            generation: context.generation,
            status_home: context
                .custody
                .get()
                .filter(|custody| custody.prepares_status())
                .map(|_| context.state_directory.clone()),
        }
    }
    /// Calls that wait or write before they plan, so must hold no store read:
    /// one that settles expired external leases first, a call trace waiting its
    /// turn, and a question about an index that is only just starting.
    pub(super) fn defers(&self, call: &HostedCall) -> bool {
        use se_core::ops::AnyOp;
        if super::long_read::is_long(&call.input) {
            return true;
        }
        match (call.input.as_op(), &call.admission.scope) {
            (Some(AnyOp::ProjectStatus(_) | AnyOp::AgentShow(_) | AnyOp::AgentList(_)), _) => {
                super::start::now_unix_micros()
                    .map_or(true, |now_us| self.external.has_reconcilable_leases(now_us))
            }
            (Some(asked), scope) => {
                crate::atlas_queries::patience(&self.atlas, asked, scope, call.folder()).is_some()
            }
            _ => false,
        }
    }
    pub(super) fn prepare(
        self,
        phase: se_store::ReadPhase,
        call: HostedCall,
        deadline: Deadline,
    ) -> Result<PreparedCall> {
        let selection = (|| {
            if call.admission.generation != self.generation.get() {
                return Err(SeError::invalid(
                    "admitted execution generation",
                    "this exact context's committed generation",
                ));
            }
            let deadline =
                if let Some(se_core::ops::AnyOp::AtlasAugment(input)) = call.input.as_op() {
                    match input
                        .deadline
                        .and_then(|end| end.checked_duration_since(std::time::Instant::now()))
                        .filter(|remaining| !remaining.is_zero())
                    {
                        Some(remaining) => deadline.stage(remaining)?,
                        None => return Ok(None),
                    }
                } else {
                    deadline
                };
            deadline.remaining()?;
            let needs_atlas = matches!(call.input.as_op(), Some(operation)
                if operation.atlas_options().is_some() || matches!(operation,
                    se_core::ops::AnyOp::AtlasAugment(_) | se_core::ops::AnyOp::Resume(_) | se_core::ops::AnyOp::SessionContext(_)));
            let ticket = if needs_atlas {
                match self.ticket {
                    Ok(ticket) => ticket,
                    Err(error) if matches!(call.input.as_op(), Some(op) if op.atlas_options().is_some()) =>
                    {
                        return Err(error);
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            Ok(Some((deadline, ticket)))
        })();
        match selection {
            Ok(Some((deadline, ticket))) => executor::plan(
                phase,
                call,
                self.status_home.as_deref(),
                Some((&self.atlas, ticket)),
            )
            .map(|plan| PreparedCall(Prepared::Plan(Box::new(plan), deadline))),
            Ok(None) => {
                executor::close_read(Ok(PreparedCall(Prepared::ExpiredAtlasHook)), phase.close())
            }
            Err(error) => executor::close_read(Err(error), phase.close()),
        }
    }
}
impl PreparedCall {
    pub(super) fn is_pure_read(&self) -> bool {
        match &self.0 {
            Prepared::Plan(plan, _) => plan.read_only,
            Prepared::ExpiredAtlasHook => true,
        }
    }
    pub(super) async fn execute(
        self,
        context: ExecutionContext,
        host_phases: se_core::ops::HostPhaseTimings,
    ) -> Result<ExecutedCall> {
        self.execute_with_prior_write(context, host_phases, false)
            .await
    }
    pub(super) async fn execute_with_prior_write(
        self,
        context: ExecutionContext,
        host_phases: se_core::ops::HostPhaseTimings,
        prior_write: bool,
    ) -> Result<ExecutedCall> {
        match self.0 {
            Prepared::Plan(plan, deadline) => {
                executor::finish(context, *plan, deadline, host_phases, prior_write).await
            }
            Prepared::ExpiredAtlasHook => Ok(ExecutedCall {
                host_phases,
                output: se_core::ops::AtlasHookOutput::default().into(),
                write_timings: None,
                committed: None,
                reply_committed: None,
                capture_commits: Vec::new(),
                capture_keys: Vec::new(),
            }),
        }
    }
}

/// The caller may transfer the same pin to a snapshot only after a successful check.
pub(crate) fn check_phase<T>(
    mut phase: se_store::ReadPhase,
    check: impl FnOnce(&mut se_store::ReadPhase) -> Result<T>,
) -> Result<(se_store::ReadPhase, T)> {
    match check(&mut phase) {
        Ok(value) => Ok((phase, value)),
        Err(error) => super::close_read(Err(error), phase.close()),
    }
}

pub(crate) fn with_phase<T>(
    mut phase: se_store::ReadPhase,
    read: impl FnOnce(&mut se_store::ReadPhase) -> Result<T>,
) -> Result<T> {
    super::close_read(read(&mut phase), phase.close())
}

impl AdmissionContext {
    pub(crate) fn admission_phase(&self) -> Result<se_store::ReadPhase> {
        let phase = self.open_phase()?;
        check_phase(phase, |pin| self.check_generation(pin)).map(|(pin, ())| pin)
    }

    pub(crate) fn with_read_phase<T>(
        &self,
        read: impl FnOnce(&mut se_store::ReadPhase) -> Result<T>,
    ) -> Result<T> {
        with_phase(self.admission_phase()?, read)
    }
}

impl ExecutionContext {
    pub(crate) fn read_snapshot<T>(
        &self,
        admission: &Admission,
        read: impl FnOnce(&mut SqliteSnapshot) -> Result<T>,
    ) -> Result<T> {
        super::with_snapshot(
            checked_pooled_phase(&self.reads, self.generation)?,
            read_scope(admission),
            read,
        )
    }
}

#[cfg(feature = "listener")]
pub(crate) fn check_generation(
    reader: &se_store::SqliteReader,
    expected: se_types::Generation,
) -> Result<()> {
    let phase = checked_phase(reader, expected)?;
    super::close_read(Ok(()), phase.close())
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
    check_phase(phase, |phase| {
        phase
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
            })
    })
    .map(|(phase, ())| phase)
}
