//! Owned planning facts and typed continuations; no writer, clock, RNG or read lease is retained.
use crate::{commit::*, scope};
use se_store::{
    Actor, AtomicBatch, CommitReceipt, Door, EventBody, EventHeader, InputText, IntentDigest,
    NewEvent, RequestIdentity, Snapshot,
};
use se_types::{AgentId, EventId, IdempotencyKey, MessageId, Result, SeError};
use sha2::{Digest, Sha256};

mod agents;
mod chief;
mod core_ops;
mod queries;
mod refusals;

use agents::*;
use core_ops::*;
use queries::*;
use refusals::*;

/// The step, continuation and custody plan shared by every dispatched operation.
pub(crate) type PlanStep =
    OpStep<crate::ops::AnyOutput, crate::ports::Then, crate::ports::CustodyPlan>;

/// The adapter allocates fresh IDs/time per invocation, before entering the pure planner.
/// These observations are excluded from the normalized intent digest.
#[derive(Clone)]
pub struct CallFacts {
    pub event: EventId,
    pub message: MessageId,
    pub agent: AgentId,
    pub profile_event: EventId,
    pub notification_event: EventId,
    pub notification_message: MessageId,
    pub occurred_at_us: i64,
    pub door: Door,
}
pub struct Kernel {
    facts: Option<CallFacts>,
    configuration: Option<se_config::config_policy::ConfigFile>,
    config_origin: Option<String>,
    read_at: Option<se_types::UnixMicros>,
    command_home: Option<std::path::PathBuf>,
}
impl Kernel {
    pub fn new(facts: CallFacts) -> Result<Self> {
        if facts.occurred_at_us < 0 {
            return Err(SeError::invalid(
                "occurred_at",
                "nonnegative Unix microseconds",
            ));
        }
        Ok(Self {
            facts: Some(facts),
            configuration: None,
            config_origin: None,
            read_at: None,
            command_home: None,
        })
    }
    pub const fn read_only() -> Self {
        Self {
            facts: None,
            configuration: None,
            config_origin: None,
            read_at: None,
            command_home: None,
        }
    }
    pub fn read_only_at(at: se_types::UnixMicros) -> Self {
        Self {
            facts: None,
            configuration: None,
            config_origin: None,
            read_at: Some(at),
            command_home: None,
        }
    }
    /// Adapter-resolved presentation scope, never a model-supplied selector.
    /// The data home this call runs against, when the caller bound one.
    pub fn command_home(&self) -> Option<&std::path::Path> {
        self.command_home.as_deref()
    }
    pub fn with_command_home(mut self, home: &std::path::Path) -> Self {
        self.command_home = Some(home.to_owned());
        self
    }
    fn observed_at(&self) -> Result<se_types::UnixMicros> {
        match (self.read_at, self.facts.as_ref()) {
            (Some(at), _) => Ok(at),
            (_, Some(facts)) => {
                se_types::UnixMicros::new(u64::try_from(facts.occurred_at_us).map_err(|_| {
                    SeError::invalid("observation clock", "nonnegative Unix microseconds")
                })?)
            }
            _ => Err(SeError::invalid(
                "continuity clock",
                "an adapter-supplied observation time on this read-only kernel",
            )),
        }
    }
    /// Already resolved file policy from the admitted native route. This is not
    /// a model-facing operation argument or a fallback to ambient defaults.
    pub fn with_configuration(
        mut self,
        configuration: se_config::config_policy::ConfigFile,
    ) -> Result<Self> {
        configuration.validate()?;
        self.configuration = Some(configuration);
        Ok(self)
    }
    /// Adapter-resolved origin of the bound configuration. Adapters that do
    /// not carry one leave it absent; origins are never invented.
    pub fn with_config_origin(mut self, origin: String) -> Self {
        self.config_origin = Some(origin);
        self
    }
    /// The adapter-resolved file policy bound to this call, if any.
    pub fn configuration(&self) -> Option<&se_config::config_policy::ConfigFile> {
        self.configuration.as_ref()
    }
    pub(crate) fn facts(&self) -> Result<&CallFacts> {
        self.facts.as_ref().ok_or_else(|| {
            SeError::invalid(
                "write allocation",
                "fresh adapter-provided IDs and time before planning a mutation",
            )
        })
    }
    pub(crate) fn event<R: Snapshot>(
        &self,
        body: EventBody<InputText>,
        cx: &Cx<'_, R>,
    ) -> Result<NewEvent> {
        let facts = self.facts()?;
        Ok(NewEvent {
            header: EventHeader {
                event: facts.event.clone(),
                scope: cx.admission.scope.clone(),
                actor: cx.admission.actor.clone(),
                session: cx.admission.session.clone(),
                origin: cx.read.info().id,
                door: facts.door,
                occurred_at_us: facts.occurred_at_us,
                cause: None,
                supersedes: None,
            },
            body,
        })
    }
    pub(crate) fn request_identity(
        &self,
        operation: &'static str,
        key: IdempotencyKey,
        intent: &serde_json::Value,
    ) -> Result<RequestIdentity> {
        let bytes = serde_json::to_vec(
            &serde_json::json!({"operation":operation,"codec_version":1,"arguments":intent}),
        )
        .map_err(|e| scope::unreadable("normalized operation intent", &e.to_string()))?;
        Ok(RequestIdentity {
            key,
            intent: IntentDigest {
                operation,
                codec_version: 1,
                sha256: Sha256::digest(bytes).into(),
            },
        })
    }
    pub(crate) fn batch_with_identity<R: Snapshot>(
        &self,
        identity: RequestIdentity,
        event: NewEvent,
        cx: &Cx<'_, R>,
    ) -> Result<AtomicBatch> {
        Ok(AtomicBatch {
            expected_incarnation: cx.read.info().incarnation,
            admission: cx.admission.clone(),
            request: Some(identity),
            events: vec![event],
            import_checkpoint: None,
            delegated: None,
        })
    }
    pub(crate) fn batch<R: Snapshot>(
        &self,
        operation: &'static str,
        key: IdempotencyKey,
        intent: serde_json::Value,
        event: NewEvent,
        cx: &Cx<'_, R>,
    ) -> Result<AtomicBatch> {
        let identity = self.request_identity(operation, key, &intent)?;
        self.batch_with_identity(identity, event, cx)
    }

    fn prepare_plan<R: Snapshot>(
        &self,
        op: &crate::ops::AnyOp,
        cx: &Cx<'_, R>,
        terminal: &crate::admission::HumanTerminal,
    ) -> Result<Option<PlanStep>> {
        if let Some(output) = crate::ops::metadata_output(op)? {
            return Ok(Some(OpStep::Complete(output)));
        }
        op.validate()?;
        crate::admission::admit_call(op, cx.admission, terminal, self.configuration.as_ref())?;
        Ok(None)
    }

    /// The host releases the finite snapshot/worker after this returns, awaits
    /// only the store completion, then opens a fresh admitted continuation read.
    pub fn plan<R: Snapshot>(
        &self,
        op: crate::ops::AnyOp,
        cx: &mut Cx<'_, R>,
        terminal: &crate::admission::HumanTerminal,
    ) -> Result<PlanStep> {
        if let Some(step) = self.prepare_plan(&op, cx, terminal)? {
            return Ok(step);
        }
        self.step(op, cx, terminal)
    }

    /// The step of an operation `prepare_plan` admitted.
    fn step<R: Snapshot>(
        &self,
        op: crate::ops::AnyOp,
        cx: &mut Cx<'_, R>,
        terminal: &crate::admission::HumanTerminal,
    ) -> Result<PlanStep> {
        use crate::{ops::AnyOp, ports::CustodyPlan};
        match op {
            AnyOp::AtlasAsk(input) => plan_atlas_read(crate::ops::AtlasRead::Ask(input)),
            AnyOp::AtlasFind(input) => plan_atlas_read(crate::ops::AtlasRead::Find(input)),
            AnyOp::AtlasInspect(input) => plan_atlas_read(crate::ops::AtlasRead::Inspect(input)),
            AnyOp::AtlasRefs(input) => plan_atlas_read(crate::ops::AtlasRead::Refs(input)),
            AnyOp::AtlasImpact(input) => plan_atlas_read(crate::ops::AtlasRead::Impact(input)),
            AnyOp::AtlasChanges(input) => plan_atlas_read(crate::ops::AtlasRead::Changes(input)),
            AnyOp::AtlasOutline(input) => plan_atlas_read(crate::ops::AtlasRead::Outline(input)),
            AnyOp::AtlasTrace(input) => plan_atlas_trace(input),
            AnyOp::AtlasCallers(input) => plan_atlas_trace(input.into()),
            AnyOp::AtlasCalls(input) => plan_atlas_trace(input.into()),
            AnyOp::AtlasMap(input) => plan_atlas_read(crate::ops::AtlasRead::Map(input)),
            AnyOp::AtlasCoverage(input) => plan_atlas_read(crate::ops::AtlasRead::Coverage(input)),
            AnyOp::ClientWatch(_)
            | AnyOp::RemotePrepareSend(_)
            | AnyOp::RemoteList(_)
            | AnyOp::RemoteWatch(_)
            | AnyOp::RemoteSend(_)
            | AnyOp::RemoteLaunch(_)
            | AnyOp::RemoteStop(_)
            | AnyOp::RemoteDelegate(_)
            | AnyOp::RemoteAtlas(_) => Err(remote_refused()),
            AnyOp::Resume(input) => plan_resume(self, input, cx),
            AnyOp::HandoffExport(input) => plan_handoff_export(self, input, cx),
            AnyOp::SessionContext(input) => plan_session_context(self, input, cx),
            AnyOp::AgentList(input) => plan_agent_list(input, cx),
            AnyOp::AgentLaunch(input) => plan_agent_launch(self, input, cx),
            AnyOp::AgentStop(input) => plan_agent_stop(input, cx),
            AnyOp::AgentWake(input) => plan_agent_wake(input, cx),
            AnyOp::DelegateStart(input) => plan_delegate_start(self, input, cx),
            AnyOp::DelegateCancel(i) => crate::ops::delegate::step_cancel(i, cx),
            AnyOp::ProjectRemove(input) => plan_project_remove(input, cx),
            AnyOp::AgentShow(input) => plan_agent_show(input, cx),
            AnyOp::AssignmentWrite(input) => crate::ops::assignment::write(self, input, cx),
            AnyOp::AssignmentList(input) => plan_assignment_list(input, cx),
            AnyOp::CaptainShow(_) => complete_step(crate::ops::captain::show(cx)),
            AnyOp::CaptainSet(input) => plan_captain_set(self, input, cx),
            op @ (AnyOp::ChiefShow(_)
            | AnyOp::ChiefInit(_)
            | AnyOp::ChiefAttach(_)
            | AnyOp::ChiefRevoke(_)
            | AnyOp::ChiefLaunch(_)
            | AnyOp::ChiefResume(_)
            | AnyOp::ChiefStop(_)
            | AnyOp::ChiefStatus(_)
            | AnyOp::ChiefInbox(_)
            | AnyOp::ChiefSend(_)
            | AnyOp::ChiefAssign(_)
            | AnyOp::ChiefWake(_)
            | AnyOp::ChiefRead(_)
            | AnyOp::ChiefDismiss(_)
            | AnyOp::ChiefEscalate(_)) => chief::plan_chief(self, op, cx),
            AnyOp::CaptainClear(input) => plan_captain_clear(self, input, cx),
            AnyOp::ConfigGet(input) => plan_config_get(self, input, cx),
            AnyOp::ConfigSet(input) => plan_config_set(self, input, cx),
            AnyOp::ConfigList(input) => plan_config_list(self, input),
            AnyOp::AgentCreate(input) => plan_agent_create(self, input, cx),
            AnyOp::AgentRename(input) => plan_agent_rename(self, input, cx),
            AnyOp::AgentConfigure(input) => plan_agent_configure(self, input, terminal, cx),
            AnyOp::AgentExport(input) => plan_agent_export(self, &input, cx),
            AnyOp::AgentMove(input) => crate::ops::agent_transfer::plan_move(self, input, cx),
            AnyOp::AgentImport(input) => plan_agent_import(self, input, cx),
            AnyOp::MessageRead(input) => plan_message_read(self, input, cx),
            AnyOp::MessageAck(input) => plan_message_ack(self, input, cx),
            AnyOp::MessageDismiss(input) => plan_message_dismiss(self, input, cx),
            AnyOp::MessageSend(input) => message_send_step(self, input, cx),
            AnyOp::WorkingStateSet(input) => working_state_set_step(self, input, cx),
            AnyOp::SessionPublishTurn(input) => crate::ops::publish_turn::write(self, input, cx),
            AnyOp::WorkingStateGet(input) => plan_working_state_get(input, cx),
            AnyOp::IdentityWhoami(input) => plan_identity_whoami(input, cx),
            AnyOp::HistoryList(input) => plan_history_list(input, cx),
            AnyOp::HistorySearch(input) => plan_history_search(input, cx),
            AnyOp::EventRead(input) => complete_step(crate::ops::event::read(input, cx)),
            AnyOp::MessageList(input) => plan_message_list(self, input, cx),
            AnyOp::MessageInbox(input) => plan_message_inbox(self, input, cx),
            AnyOp::DiagnosticBundle(_)
            | AnyOp::StoreRestore(_)
            | AnyOp::CredentialRecover(_)
            | AnyOp::HarnessAdd(_)
            | AnyOp::HarnessList(_)
            | AnyOp::DelegationSet(_)
            | AnyOp::MessageWait(_) => Err(home_owner_refused()),
            AnyOp::DoctorInspect(_) | AnyOp::DoctorRepair(_) => Err(doctor_refused()),
            AnyOp::ProjectInit(input) => Ok(OpStep::Custody(CustodyPlan::Initialize(input))),
            // The owner CLI route performs the native git identity proof and
            // commits the roots revision directly; the kernel never plans it.
            AnyOp::ProjectMove(_) => Err(project_move_refused()),
            // The CLI route runs the non-following link guard and deletes the
            // local linked worktree directly without touching the store.
            AnyOp::WorktreeRemove(_) => Err(worktree_remove_refused()),
            #[cfg(feature = "import")]
            AnyOp::ImportNode(input) => Ok(OpStep::Custody(CustodyPlan::ImportNode(input))),
            AnyOp::StoreForget(input) => Ok(OpStep::Custody(CustodyPlan::Forget(input))),
            AnyOp::ProjectStatus(input) => Ok(OpStep::Custody(CustodyPlan::ObserveStatus(input))),
            AnyOp::RuntimeUp(input) => Ok(OpStep::Custody(CustodyPlan::RuntimeUp(input))),
            AnyOp::RuntimeDown(input) => Ok(OpStep::Custody(CustodyPlan::RuntimeDown(input))),
            AnyOp::Uninstall(input) => Ok(OpStep::Custody(CustodyPlan::Uninstall(input))),
            AnyOp::AtlasAugment(input) => Ok(OpStep::Custody(CustodyPlan::AtlasAugment(input))),
            AnyOp::HookClaude(input) => Ok(OpStep::Custody(CustodyPlan::ClaudeHook(input))),
            AnyOp::MetaVersion(_)
            | AnyOp::MetaHelp(_)
            | AnyOp::MetaGuide(_)
            | AnyOp::MetaSchema(_) => Err(metadata_refused()),
        }
    }

    pub fn committed<R: Snapshot>(
        &self,
        then: crate::ports::Then,
        receipt: CommitReceipt,
        cx: &mut Cx<'_, R>,
    ) -> Result<crate::ops::AnyOutput> {
        use crate::ports::Then;
        let maintenance_failed = receipt.maintenance_failed;
        let output: Result<crate::ops::AnyOutput> = match then {
            Then::Assignment(then) => crate::ops::assignment::committed(then, receipt, cx),
            Then::PublishTurn(then) => crate::ops::publish_turn::committed(then, receipt, cx),
            Then::Captain(then) => crate::ops::captain::committed(then, receipt, cx),
            Then::Chief(then) => crate::chief::committed(then, receipt, self.command_home(), cx),
            Then::AgentConfig(then) => {
                Ok(crate::ops::agent_config_receipt::committed(then, receipt, cx)?.into())
            }
            Then::ProjectMove(then) => {
                Ok(crate::ops::project::move_committed(then, receipt, cx)?.into())
            }
            Then::AgentCreate(then) => Ok(crate::ops::agent::committed(then, receipt, cx)?.into()),
            Then::AgentRename(then) => {
                Ok(crate::ops::agent::rename_committed(then, receipt, cx)?.into())
            }
            Then::AgentConfigure(then) => {
                Ok(crate::ops::agent::configure_committed(then, receipt, cx)?.into())
            }
            Then::AgentMove(then) => {
                Ok(crate::ops::agent_transfer::move_committed(then, receipt, cx)?.into())
            }
            Then::AgentImport(then) => {
                Ok(crate::ops::agent_transfer::import_committed(then, receipt, cx)?.into())
            }
            Then::Capture(then) => Ok(crate::ops::hook::committed(then, receipt, cx)?.into()),
            Then::MessageMark(then) => crate::ops::message_mark::committed(cx, then, receipt),
            Then::MessageSend(then) => {
                let raw = self.message_committed(then, receipt, cx)?;
                Ok(crate::ops::receipt::message(raw, cx)?.into())
            }
            Then::WorkingStateSet(then) => {
                let raw = self.working_state_committed(then, receipt, cx)?;
                Ok(crate::ops::receipt::working_state(raw, cx)?.into())
            }
        };
        output.map(|value| value.with_maintenance_pending(maintenance_failed))
    }
}

pub(crate) fn admitted<R: Snapshot>(cx: &Cx<'_, R>) -> Result<()> {
    scope::project(cx.admission)?;
    match (&cx.admission.actor, &cx.admission.session) {
        (Actor::Agent(_), Some(_)) | (Actor::Human(_), None) => Ok(()),
        (Actor::Agent(_), None)
        | (Actor::Human(_), Some(_))
        | (Actor::Remote(_) | Actor::Guest | Actor::Chief(_), _) => Err(scope::unreadable(
            "admitted write",
            "actor and session binding disagree",
        )),
    }
}

/// [`admitted`], or the read-and-direct admission the host mints for the
/// Chief of Staff on one attached project after checking who called; the
/// store re-checks the attachment and the captain inside every write.
pub(crate) fn admitted_or_chief<R: Snapshot>(cx: &Cx<'_, R>) -> Result<()> {
    if matches!(
        (&cx.admission.actor, &cx.admission.session),
        (Actor::Chief(_), None)
    ) {
        scope::project(cx.admission)?;
        return Ok(());
    }
    admitted(cx)
}

/// [`admitted`] for an operation the Owner may run as an external seat with
/// no live session. `admission::authorize` already confines a session-less
/// agent to `external_seat::admits_without_session`.
pub(crate) fn admitted_seat_op<R: Snapshot>(cx: &Cx<'_, R>) -> Result<()> {
    if matches!(
        (&cx.admission.actor, &cx.admission.session),
        (Actor::Agent(_), None)
    ) {
        scope::project(cx.admission)?;
        return Ok(());
    }
    admitted(cx)
}

fn complete_step<T>(result: Result<T>) -> Result<PlanStep>
where
    T: Into<crate::ops::AnyOutput>,
{
    result.map(|value| OpStep::Complete(value.into()))
}

fn plan_delegate_start<R: Snapshot>(
    kernel: &Kernel,
    input: crate::ops::DelegateStart,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    crate::ops::delegate::step_start(kernel, input, kernel.configuration.as_ref(), cx)
}
