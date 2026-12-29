//! Exhaustive routing classification for Chief of Staff operations on `AnyOp`.
use crate::ops::AnyOp::{self, *};

/// Attached-project directive routed by the host to one named project.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChiefDirectiveKind {
    Send,
    Assign,
    Wake,
    Read,
    Dismiss,
}

/// Exhaustive Chief of Staff host-routed operation classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChiefRoute<'a> {
    Status,
    Inbox,
    Escalate,
    Direct {
        project: &'a str,
        kind: ChiefDirectiveKind,
    },
}

impl AnyOp {
    /// Exhaustively classify Chief of Staff host-routed operations so adding a
    /// new `AnyOp` variant forces compile-time review here.
    pub fn chief_route(&self) -> Option<ChiefRoute<'_>> {
        match self {
            ChiefStatus(_) => Some(ChiefRoute::Status),
            ChiefInbox(_) => Some(ChiefRoute::Inbox),
            ChiefEscalate(_) => Some(ChiefRoute::Escalate),
            ChiefSend(i) => direct(&i.project, ChiefDirectiveKind::Send),
            ChiefAssign(i) => direct(&i.project, ChiefDirectiveKind::Assign),
            ChiefWake(i) => direct(&i.project, ChiefDirectiveKind::Wake),
            ChiefRead(i) => direct(&i.project, ChiefDirectiveKind::Read),
            ChiefDismiss(i) => direct(&i.project, ChiefDirectiveKind::Dismiss),
            #[cfg(feature = "import")]
            ImportNode(_) => None,
            AtlasAugment(_)
            | AtlasAsk(_)
            | AtlasFind(_)
            | AtlasInspect(_)
            | AtlasRefs(_)
            | AtlasImpact(_)
            | AtlasChanges(_)
            | AtlasOutline(_)
            | AtlasTrace(_)
            | AtlasCallers(_)
            | AtlasCalls(_)
            | AtlasMap(_)
            | AtlasCoverage(_)
            | ClientWatch(_)
            | RemotePrepareSend(_)
            | RemoteList(_)
            | RemoteWatch(_)
            | RemoteLaunch(_)
            | RemoteStop(_)
            | RemoteDelegate(_)
            | RemoteAtlas(_)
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
            | ChiefLaunch(_)
            | ChiefResume(_)
            | ChiefStop(_)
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
            | MessageWait(_)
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
            | AgentExport(_)
            | AgentMove(_)
            | AgentImport(_)
            | Resume(_)
            | HandoffExport(_)
            | SessionContext(_)
            | AgentList(_)
            | AgentLaunch(_)
            | AgentStop(_)
            | AgentWake(_)
            | DelegateStart(_)
            | DelegateCancel(_)
            | StoreRestore(_)
            | CredentialRecover(_)
            | StoreForget(_)
            | ProjectRemove(_)
            | AgentShow(_)
            | ConfigGet(_)
            | ConfigSet(_)
            | HarnessAdd(_)
            | DelegationSet(_)
            | HarnessList(_)
            | ConfigList(_) => None,
        }
    }
}

fn direct(project: &str, kind: ChiefDirectiveKind) -> Option<ChiefRoute<'_>> {
    Some(ChiefRoute::Direct { project, kind })
}
