//! What external admission hands to the host once a request is allowed.
use crate::external::{PendingClaimHandle, wait::WaitPrincipal};
use se_store::Admission;
use se_types::{AgentId, ProjectId};

/// Admitted external IPC request ready for async execution in `serve.rs`.
pub(crate) enum ExternalCall {
    ClaimOpen {
        handle: PendingClaimHandle,
    },
    ClaimWait {
        claim_id: String,
        peer_binding: Vec<u8>,
        connection_nonce: [u8; 32],
    },
    /// `chief_home` keeps the Chief of Staff's seat beside a project scope.
    List {
        project: Option<ProjectId>,
        chief_home: Option<ProjectId>,
    },
    Approve {
        claim_id: String,
    },
    ApproveTarget {
        project: Option<ProjectId>,
        target: String,
    },
    Revoke {
        project: ProjectId,
        agent: String,
    },
    MailWait {
        principal: WaitPrincipal,
        after: Option<se_types::Cursor>,
        timeout_ms: u64,
    },
    /// The Owner waiting as an external seat that has no live lease.
    SeatMailWait {
        project: ProjectId,
        agent: AgentId,
        after: Option<se_types::Cursor>,
        timeout_ms: u64,
    },
    SessionActivity {
        lease: crate::external::ActiveLease,
        state: crate::external::ActivityState,
        session_pinned: bool,
    },
    ToolApprovalList {
        project: Option<ProjectId>,
        chief_home: Option<ProjectId>,
    },
    ToolApprovalDecide(Box<ToolDecision>),
    RemoteApproval(Box<RemoteApprovalCall>),
}

/// The Owner's request about one paired machine, with the admission that
/// opens the Owner's own connection there.
pub(crate) struct RemoteApprovalCall {
    pub(crate) admission: Admission,
    pub(crate) terminal: se_core::admission::HumanTerminal,
    pub(crate) host: String,
    pub(crate) ask: RemoteApprovalAsk,
}

pub(crate) enum RemoteApprovalAsk {
    List(se_types::remote::RemoteApprovalList),
    Decide(Box<se_types::remote::RemoteApprovalDecide>),
}

/// The Owner's answer to one pending approval, as admission hands it on.
pub(crate) struct ToolDecision {
    pub(crate) project: Option<ProjectId>,
    pub(crate) chief_home: Option<ProjectId>,
    pub(crate) target: String,
    pub(crate) exact_id: bool,
    pub(crate) approve: bool,
    pub(crate) option_id: Option<String>,
    pub(crate) reason: Option<String>,
    pub(crate) form_response: Option<crate::external::FormResponse>,
}

impl ToolDecision {
    pub(crate) fn as_owner(&self) -> crate::OwnerDecision<'_> {
        crate::OwnerDecision {
            project: self.project.as_ref(),
            chief_home: self.chief_home.as_ref(),
            agent: None,
            target: &self.target,
            exact_id: self.exact_id,
            approve: self.approve,
            option_id: self.option_id.as_deref(),
            reason: self.reason.as_deref(),
            form_response: self.form_response.as_ref(),
        }
    }
}

impl ExternalCall {
    /// Calls that mint or retire a seat or answer an approval run to completion
    /// on the host even if their client disconnects, so what they committed is
    /// always recorded or rolled back.
    pub(crate) fn must_complete(&self) -> bool {
        match self {
            Self::Approve { .. }
            | Self::ApproveTarget { .. }
            | Self::Revoke { .. }
            | Self::ToolApprovalDecide(_) => true,
            Self::RemoteApproval(call) => match call.ask {
                RemoteApprovalAsk::Decide(_) => true,
                RemoteApprovalAsk::List(_) => false,
            },
            Self::ClaimOpen { .. }
            | Self::ClaimWait { .. }
            | Self::List { .. }
            | Self::MailWait { .. }
            | Self::SeatMailWait { .. }
            | Self::SessionActivity { .. }
            | Self::ToolApprovalList { .. } => false,
        }
    }
}
