//! Public provenance for native source-side return delivery; no credentials.
use se_types::{Cursor, MessageId, SessionId, remote::*};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailContact {
    pub source: RemoteAgentAddress,
    pub peer: RemoteHostId,
    pub target: RemoteTarget,
    pub original: MessageId,
    /// A local remote principal allocated for this exact contact route. It is
    /// never the foreign machine's delegated principal or a local Owner.
    pub principal: RemotePrincipalId,
    pub alias: String,
    pub request_key: se_types::IdempotencyKey,
    pub original_grant: RemoteGrantId,
    pub local_reply: Option<MessageId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingContact {
    pub source: RemoteAgentAddress,
    pub peer: RemoteHostId,
    pub target: RemoteTarget,
    pub alias: String,
    pub request_key: se_types::IdempotencyKey,
    pub original_grant: RemoteGrantId,
    pub local_reply: Option<MessageId>,
}

#[derive(Clone, Debug)]
pub struct MailRoute {
    pub peer: RemoteHostId,
    pub target: RemoteTarget,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReturnAttribution {
    pub message: MessageId,
    pub peer_message: MessageId,
    pub original: MessageId,
    pub source: RemoteAgentAddress,
    pub sender: RemoteAgentAddress,
    pub principal: RemotePrincipalId,
}

/// One temporary helper that `source` started on `peer`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteHelperId {
    pub source: RemoteAgentAddress,
    pub peer: RemoteHostId,
    pub target: RemoteTarget,
    pub session: SessionId,
}

/// A helper whose ending its sender has yet to hear. The event that records it
/// carries the sending agent and that agent's session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteHelper {
    pub source: RemoteAgentAddress,
    pub peer: RemoteHostId,
    pub target: RemoteTarget,
    pub session: SessionId,
    /// The helper's display name, already safe to print.
    pub name: String,
    /// The saved name of the paired machine.
    pub alias: String,
    /// When the destination's own lifetime limit has passed for certain.
    pub expires_at_us: i64,
}
impl RemoteHelper {
    pub fn id(&self) -> RemoteHelperId {
        RemoteHelperId {
            source: self.source.clone(),
            peer: self.peer,
            target: self.target.clone(),
            session: self.session.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MailboxChange {
    HelperStarted {
        record: RemoteHelper,
    },
    /// Its sender was told how it ended, in the same commit.
    HelperEnded {
        helper: RemoteHelperId,
    },
    Pending {
        record: PendingContact,
    },
    Contact {
        record: MailContact,
    },
    Received {
        record: ReturnAttribution,
    },
    Checkpoint {
        source: RemoteAgentAddress,
        peer: RemoteHostId,
        target: RemoteTarget,
        grant: RemoteGrantId,
        cursor: Cursor,
    },
}
