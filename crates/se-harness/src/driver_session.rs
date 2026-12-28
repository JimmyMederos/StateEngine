//! Uniform retained-session interface shared by ACP stdio and native Pi RPC
//! drivers so `se-host` lifecycle consumers stay driver-agnostic.
use crate::{
    CallContext,
    acp::{ActiveProgress, CompletedTurn, Observation, OfferFailure},
    harness::binding::{ApprovalAnswer, FormAnswer, PendingApproval},
};
use se_types::Result;
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone)]
pub enum DriverSession {
    Acp(Arc<crate::acp::Session>),
    PiRpc(Arc<crate::pi_rpc::Session>),
}

macro_rules! forward_sync {
    ($self:expr, $method:ident ( $($arg:expr),* )) => {
        match $self {
            Self::Acp(s) => s.$method($($arg),*),
            Self::PiRpc(s) => s.$method($($arg),*),
        }
    };
}

macro_rules! forward_async {
    ($self:expr, $method:ident ( $($arg:expr),* )) => {
        match $self {
            Self::Acp(s) => s.$method($($arg),*).await,
            Self::PiRpc(s) => s.$method($($arg),*).await,
        }
    };
}

impl DriverSession {
    pub(crate) async fn retain(
        driver: se_config::config_policy::harness::Driver,
        io: Arc<dyn crate::ProviderIoPlatform>,
        home: &std::path::Path,
        resolved: &se_config::config_policy::ResolvedProfile,
        request: &crate::HarnessRequest,
        (transport, provider_exit): (crate::ProviderTransport, crate::harness::ProviderExitProof),
        generation: se_types::Generation,
    ) -> Self {
        if driver == se_config::config_policy::harness::Driver::PiRpc {
            return Self::PiRpc(
                crate::pi_rpc::retain_for_harness(
                    io,
                    home,
                    resolved,
                    request,
                    transport,
                    provider_exit,
                    generation,
                )
                .await,
            );
        }
        let policy = crate::acp::PermissionPolicy::from_saved(resolved, request.permissions);
        let access = crate::acp::WorkspaceAccess::from_saved_sandbox(resolved.sandbox);
        let (connection, incoming) = crate::acp::Connection::open(io, transport, generation).await;
        let allow_terminal = matches!(
            (resolved.sandbox, policy),
            (
                se_config::config_policy::EffectiveSandbox::Bypass,
                crate::acp::PermissionPolicy::NeverAsk
            )
        );
        Self::Acp(
            crate::acp::Session::retain_with_capabilities(
                connection,
                incoming,
                policy,
                access,
                allow_terminal,
                provider_exit,
            )
            .await,
        )
    }
    pub fn arm(&self, wake: &Arc<tokio::sync::Notify>) -> Result<()> {
        forward_sync!(self, arm(wake))
    }
    pub fn observe(&self) -> Result<Observation> {
        forward_sync!(self, observe())
    }
    pub fn live_idle(&self) -> crate::harness::binding::LiveIdle {
        use crate::harness::binding::LiveIdle;
        let Ok(observed) = self.observe() else {
            return LiveIdle::Uncertain("protocol session state is unreadable");
        };
        if observed.failure.is_some() {
            return LiveIdle::Uncertain("protocol session stream reported a failure");
        }
        if !observed.permissions.is_empty() {
            return LiveIdle::AtWork("pending tool approval awaits a decision");
        }
        if observed.form_open {
            return LiveIdle::AtWork("pending elicitation form awaits a response");
        }
        if observed.active_input.is_some() {
            return LiveIdle::AtWork("active turn in progress");
        }
        if observed.cancelling {
            return LiveIdle::AtWork("turn cancellation is in progress");
        }
        LiveIdle::Idle
    }
    pub fn context(&self) -> Result<Option<crate::harness::context_usage::ContextUsage>> {
        forward_sync!(self, context())
    }
    pub async fn prompt(&self, key: String, text: String, cx: CallContext) -> Result<u64> {
        forward_async!(self, prompt(key, text, cx))
    }
    pub async fn prompt_tracked(
        &self,
        key: String,
        text: String,
        cx: CallContext,
    ) -> std::result::Result<u64, OfferFailure> {
        forward_async!(self, prompt_tracked(key, text, cx))
    }
    pub fn prompt_frame_bytes(&self, id: u64, conversation: &str, text: &str) -> Result<u64> {
        match self {
            Self::Acp(_) => crate::acp::prompt_frame_bytes(id, conversation, text),
            Self::PiRpc(_) => crate::pi_rpc::prompt_frame_bytes(id, text),
        }
    }
    pub async fn cancel(&self, cx: CallContext) -> Result<()> {
        forward_async!(self, cancel(cx))
    }
    pub async fn finish_input(&self, cx: CallContext) -> Result<()> {
        forward_async!(self, finish_input(cx))
    }
    pub async fn drain_stream(&self, cx: &CallContext) -> Result<()> {
        forward_async!(self, drain_stream(cx))
    }
    pub async fn close(&self, cx: CallContext) -> Result<()> {
        forward_async!(self, close(cx))
    }
    pub fn pending_approvals(&self) -> Result<Vec<PendingApproval>> {
        forward_sync!(self, pending_approvals())
    }
    pub async fn resolve_approval(
        &self,
        harness_request_id: &str,
        answer: ApprovalAnswer<'_>,
        cx: CallContext,
    ) -> Result<()> {
        match self {
            Self::Acp(session) => {
                session
                    .resolve_approval(harness_request_id, answer, cx)
                    .await
            }
            Self::PiRpc(session) => {
                let (decision, reason) = answer.plain()?;
                session
                    .resolve_approval(harness_request_id, decision, reason, cx)
                    .await
            }
        }
    }
    pub async fn answer_form(
        &self,
        harness_request_id: &str,
        answer: FormAnswer<'_>,
        cx: CallContext,
    ) -> Result<()> {
        match self {
            Self::Acp(session) => session.answer_form(harness_request_id, answer, cx).await,
            Self::PiRpc(_) => Err(crate::harness::binding::no_forms()),
        }
    }
    pub fn completed(&self, request: u64) -> Result<CompletedTurn> {
        forward_sync!(self, completed(request))
    }
    pub fn flush_autonomous(&self) -> Result<Option<u64>> {
        forward_sync!(self, flush_autonomous())
    }
    pub fn acknowledge(&self, request: u64) -> Result<()> {
        forward_sync!(self, acknowledge(request))
    }
    pub fn discard_after_capture_opt_out(&self, request: u64) -> Result<()> {
        forward_sync!(self, discard_after_capture_opt_out(request))
    }
    pub fn active_progress(
        &self,
        input_key: &str,
        from_order: usize,
    ) -> Result<Option<ActiveProgress>> {
        forward_sync!(self, active_progress(input_key, from_order))
    }
    pub fn interrupted_prefix(&self) -> Result<Option<(String, Value)>> {
        forward_sync!(self, interrupted_prefix())
    }
}

pub(crate) fn attach_replay(
    request: &crate::HarnessRequest,
) -> Result<Option<(&str, Vec<crate::acp::CapturedMessage>)>> {
    let err = |reason: &str| se_core::scope::unreadable("ACP binding", reason);
    match &request.resume {
        se_types::Read::Present { value } => Ok(Some((
            value.as_str(),
            request
                .replay
                .clone()
                .ok_or_else(|| err("complete committed replay is required before resuming"))?,
        ))),
        se_types::Read::Absent { .. } => Ok(None),
        se_types::Read::Unreadable { reason, .. } => Err(err(reason)),
        se_types::Read::Unknown { what } => Err(err(what)),
    }
}

pub(crate) fn encode_incarnation(
    session: &DriverSession,
    request: &crate::HarnessRequest,
    conversation: &se_types::ProviderSessionId,
    record: &se_proc::ProcessRecord,
) -> Result<Vec<u8>> {
    let mut obj = serde_json::json!({
        "schema": "se.acp-completed-source/v1",
        "project": request.identity.project,
        "agent": request.identity.agent,
        "session": request.identity.session,
        "conversation": conversation,
        "lifecycle": record.lifecycle,
        "root": record.root,
        "owner": record.owner,
    });
    if let Some(path) = session.observe()?.transcript_path {
        obj["transcript_path_sha256"] =
            serde_json::json!(crate::observation::capture::transcript_path_digest(&path)?);
    }
    serde_json::to_vec(&obj).map_err(|e| se_core::scope::unreadable("ACP binding", &e.to_string()))
}
