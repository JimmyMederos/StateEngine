//! Client call budgets and the bounded records shared by local and remote viewers.
use super::inputs::Validate;
use schemars::JsonSchema;
use se_types::{Result, SeError, remote::RemoteWatch};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientWatchCall {
    pub request: RemoteWatch,
    /// Local CLI names resolved in the selected project before IPC.
    #[serde(skip)]
    #[schemars(skip)]
    pub target_selectors: Vec<String>,
    /// Non-authoritative source-side reader partition; absent keeps legacy reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reader_id: Option<[u8; 16]>,
    #[serde(default)]
    pub wait_ms: u32,
    #[serde(skip)]
    #[schemars(skip)]
    pub follow: bool,
}
impl Validate for ClientWatchCall {
    fn validate(&self) -> Result<()> {
        self.request.validate_local()?;
        if self.target_selectors.len() + self.request.targets.len()
            > se_types::remote::REMOTE_MAX_TARGETS
        {
            return Err(SeError::invalid("watch target", "at most 64 selectors"));
        }
        if self.wait_ms > 30_000 {
            return Err(SeError::invalid("watch wait_ms", "0..30000 milliseconds"));
        }
        Ok(())
    }
}

/// The operation selects a budget. Each transport supplies its own deadlines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallBudget {
    Ordinary,
    Launch,
    Watch,
    MailWait(u64),
    Erasure,
}

impl super::AnyOp {
    pub fn call_budget(&self) -> CallBudget {
        use super::AnyOp::*;
        match self {
            AgentLaunch(_) | DelegateStart(_) | ChiefLaunch(_) | ChiefResume(_) => {
                CallBudget::Launch
            }
            ClientWatch(_) | RemoteWatch(_) => CallBudget::Watch,
            MessageWait(input) => CallBudget::MailWait(input.bounded_timeout_seconds()),
            StoreForget(_) => CallBudget::Erasure,
            // Remote handoffs keep the ordinary 30s call bound. The local
            // supervisor's provider startup budget applies only on this host.
            RemoteLaunch(_) | RemoteDelegate(_) => CallBudget::Ordinary,
            #[cfg(feature = "import")]
            ImportNode(_) => CallBudget::Ordinary,
            AtlasAugment(_)
            | AtlasAsk(_)
            | AtlasFind(_)
            | AtlasInspect(_)
            | AtlasRefs(_)
            | AtlasImpact(_)
            | AtlasChanges(_)
            | AtlasMap(_)
            | AtlasCoverage(_)
            | AtlasOutline(_)
            | AtlasTrace(_)
            | AtlasCallers(_)
            | AtlasCalls(_)
            | RemotePrepareSend(_)
            | RemoteList(_)
            | RemoteAtlas(_)
            | RemoteStop(_)
            | RemoteSend(_)
            | MetaVersion(_)
            | MetaHelp(_)
            | MetaGuide(_)
            | MetaSchema(_)
            | IdentityWhoami(_)
            | ProjectInit(_)
            | CaptainSet(_)
            | CaptainClear(_)
            | AssignmentWrite(_)
            | AssignmentList(_)
            | ChiefInit(_)
            | ChiefShow(_)
            | ChiefAttach(_)
            | ChiefRevoke(_)
            | ChiefStatus(_)
            | ChiefStop(_)
            | ChiefSend(_)
            | ChiefAssign(_)
            | ChiefWake(_)
            | ChiefInbox(_)
            | ChiefRead(_)
            | ChiefDismiss(_)
            | ChiefEscalate(_)
            | CaptainShow(_)
            | ProjectMove(_)
            | WorktreeRemove(_)
            | DiagnosticBundle(_)
            | DoctorInspect(_)
            | DoctorRepair(_)
            | ProjectStatus(_)
            | EventRead(_)
            | HistoryList(_)
            | HistorySearch(_)
            | MessageSend(_)
            | MessageRead(_)
            | MessageAck(_)
            | MessageDismiss(_)
            | MessageList(_)
            | MessageInbox(_)
            | WorkingStateGet(_)
            | SessionPublishTurn(_)
            | WorkingStateSet(_)
            | HookClaude(_)
            | RuntimeUp(_)
            | RuntimeDown(_)
            | Uninstall(_)
            | AgentCreate(_)
            | AgentRename(_)
            | AgentConfigure(_)
            | Resume(_)
            | HandoffExport(_)
            | SessionContext(_)
            | AgentList(_)
            | AgentStop(_)
            | AgentWake(_)
            | DelegateCancel(_)
            | StoreRestore(_)
            | ProjectRemove(_)
            | AgentShow(_)
            | ConfigGet(_)
            | ConfigSet(_)
            | HarnessAdd(_)
            | DelegationSet(_)
            | HarnessList(_)
            | ConfigList(_) => CallBudget::Ordinary,
        }
    }
}
