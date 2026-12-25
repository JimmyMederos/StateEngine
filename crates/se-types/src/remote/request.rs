use super::{REMOTE_MAX_TARGETS, REMOTE_REQUEST_BUDGET_BYTES, RemoteSourceSession, RemoteTarget};
use crate::{Body, Cursor, IdempotencyKey, MESSAGE_BODY_MAX_BYTES, Result, SeError, SessionId};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(super) fn validate_targets(targets: &[RemoteTarget], empty: bool) -> Result<()> {
    validate_target_set(targets, empty, "remote targets")
}

fn validate_target_set(targets: &[RemoteTarget], empty: bool, argument: &str) -> Result<()> {
    if (!empty && targets.is_empty())
        || targets.len() > REMOTE_MAX_TARGETS
        || targets.iter().collect::<BTreeSet<_>>().len() != targets.len()
    {
        return Err(SeError::invalid(
            argument,
            "at most 64 unique exact project/agent pairs",
        ));
    }
    Ok(())
}
fn default_limit() -> u16 {
    20
}
fn default_budget() -> u32 {
    32 * 1024
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteList {
    #[serde(default)]
    pub targets: Vec<RemoteTarget>,
    pub cursor: Option<Cursor>,
    #[serde(default = "default_limit")]
    pub limit: u16,
    #[serde(default = "default_budget")]
    pub budget: u32,
}
impl RemoteList {
    pub fn validate(&self) -> Result<()> {
        validate_targets(&self.targets, true)?;
        if !(1..=100).contains(&self.limit)
            || !(1024..=REMOTE_REQUEST_BUDGET_BYTES as u32).contains(&self.budget)
        {
            return Err(SeError::invalid(
                "remote list",
                "1..100 rows and1024..65536 encoded bytes",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteCursorSet {
    pub target: RemoteTarget,
    pub durable: Option<Cursor>,
    pub live: Option<Cursor>,
}

const WATCH_CURSOR_PREFIX: &str = "wc1.";

pub fn encode_watch_cursors(cursors: &[RemoteCursorSet]) -> serde_json::Result<String> {
    let bytes = serde_json::to_vec(cursors)?;
    Ok(format!(
        "{WATCH_CURSOR_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(bytes)
    ))
}

pub fn parse_watch_cursors(text: &str) -> Result<Vec<RemoteCursorSet>> {
    let invalid = || {
        SeError::invalid(
            "watch cursors",
            "a wc1. token or the preceding JSON cursor set",
        )
    };
    let decoded;
    let bytes = if let Some(token) = text.strip_prefix(WATCH_CURSOR_PREFIX) {
        decoded = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
        &decoded
    } else {
        text.as_bytes()
    };
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
enum WatchCursorInput {
    Set(Vec<RemoteCursorSet>),
    Token(String),
}

fn deserialize_watch_cursors<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<RemoteCursorSet>, D::Error> {
    match WatchCursorInput::deserialize(deserializer)? {
        WatchCursorInput::Set(cursors) => Ok(cursors),
        WatchCursorInput::Token(token) => {
            parse_watch_cursors(&token).map_err(serde::de::Error::custom)
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteWatch {
    #[serde(default)]
    pub targets: Vec<RemoteTarget>,
    #[serde(default, deserialize_with = "deserialize_watch_cursors")]
    #[schemars(with = "WatchCursorInput")]
    pub cursors: Vec<RemoteCursorSet>,
    pub visible: Option<RemoteTarget>,
    #[serde(default = "default_budget")]
    pub budget: u32,
    /// Opt-in producer age at response release. Add the measured release-to-flush
    /// span for an estimate without counting the long-poll wait. Independent
    /// machine suspend and clock-rate drift prevent a guaranteed upper bound.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub measure: bool,
}
impl RemoteWatch {
    pub fn validate(&self) -> Result<()> {
        self.validate_watch("remote watch", "remote targets")
    }

    pub fn validate_local(&self) -> Result<()> {
        self.validate_watch("watch", "watch target")
    }

    fn validate_watch(&self, argument: &str, target_argument: &str) -> Result<()> {
        validate_target_set(&self.targets, true, target_argument)?;
        let cursor_targets: Vec<_> = self.cursors.iter().map(|c| c.target.clone()).collect();
        validate_target_set(&cursor_targets, true, target_argument)?;
        if !(1024..=REMOTE_REQUEST_BUDGET_BYTES as u32).contains(&self.budget)
            || self
                .visible
                .as_ref()
                .is_some_and(|v| !self.targets.is_empty() && !self.targets.contains(v))
            || self
                .cursors
                .iter()
                .any(|c| !self.targets.is_empty() && !self.targets.contains(&c.target))
        {
            return Err(SeError::invalid(
                argument,
                "bounded output and cursors/visible target in the selected set",
            ));
        }
        Ok(())
    }
}

/// Start an existing Owner-approved identity with its saved profile.
/// Work arrives through ordinary remote send after the returned session starts.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteLaunch {
    pub target: RemoteTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<crate::ResumeSelection>,
    pub idempotency_key: IdempotencyKey,
    /// Stamped by the source host, never chosen by the caller: the most an
    /// agent caller may start on the destination, in every capability
    /// dimension. Absent for the Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub ceiling: Option<super::LaunchAccess>,
}

/// Stop one exact session this paired machine launched. The destination
/// refuses any other session, including later work on the same agent.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteStop {
    pub target: RemoteTarget,
    pub session: SessionId,
    pub idempotency_key: IdempotencyKey,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteSend {
    pub target: RemoteTarget,
    pub session: SessionId,
    pub body: Body,
    pub idempotency_key: IdempotencyKey,
}
impl RemoteSend {
    pub fn validate(&self) -> Result<()> {
        validate_body(&self.body)
    }
}
fn validate_body(body: &Body) -> Result<()> {
    if body.is_empty() {
        return Err(SeError::invalid("remote body", "nonempty UTF-8 text"));
    }
    if body.len() > MESSAGE_BODY_MAX_BYTES {
        return Err(SeError::too_large(
            "remote body",
            MESSAGE_BODY_MAX_BYTES,
            body.len(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteSendReply {
    pub source_message: crate::MessageId,
    pub target: RemoteTarget,
    pub reply_to: crate::MessageId,
    pub body: Body,
    pub idempotency_key: IdempotencyKey,
    pub kind: String,
    pub quiet: bool,
}
impl RemoteSendReply {
    pub fn validate(&self) -> Result<()> {
        validate_body(&self.body)?;
        if self.source_message.canonical_bytes()?.is_none()
            || self.idempotency_key.as_str() != format!("remote-reply-{}", self.source_message)
        {
            return Err(SeError::invalid(
                "remote reply identity",
                "the saved native source message ID and its original remote-reply key",
            ));
        }
        if !matches!(
            self.kind.as_str(),
            "note" | "task" | "question" | "answer" | "blocker" | "done" | "handoff" | "finding"
        ) {
            return Err(SeError::invalid(
                "remote reply kind",
                "an ordinary mail kind",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "operation",
    content = "input",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RemoteRequest {
    List(RemoteList),
    Watch(RemoteWatch),
    Send(RemoteSend),
    Launch(RemoteLaunch),
    Stop(RemoteStop),
    Delegate(super::RemoteDelegate),
    Reply(RemoteSendReply),
    Replies(RemoteReplies),
    ResolveContact(RemoteResolveContact),
    Atlas(Box<super::RemoteAtlas>),
    HelperOutcome(super::RemoteHelperOutcome),
    ApprovalList(super::RemoteApprovalList),
    ApprovalDecide(Box<super::RemoteApprovalDecide>),
}
impl RemoteRequest {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::List(v) => v.validate(),
            Self::Watch(v) => v.validate(),
            Self::Send(v) => v.validate(),
            Self::Launch(_) | Self::Stop(_) => Ok(()),
            Self::Delegate(v) => v.validate(),
            Self::Reply(v) => v.validate(),
            Self::Replies(v) => v.validate(),
            Self::ResolveContact(_) | Self::HelperOutcome(_) => Ok(()),
            Self::Atlas(v) => v.validate(),
            Self::ApprovalList(v) => v.validate(),
            Self::ApprovalDecide(v) => v.validate(),
        }
    }

    /// The operation and key of a request that changes the destination. Once
    /// sent, its outcome without a reply is unknown, never failed.
    pub fn mutation(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Send(v) => Some(("remote.send", v.idempotency_key.as_str())),
            Self::Reply(v) => Some(("remote.reply", v.idempotency_key.as_str())),
            Self::Launch(v) => Some(("remote.launch", v.idempotency_key.as_str())),
            Self::Stop(v) => Some(("remote.stop", v.idempotency_key.as_str())),
            Self::Delegate(v) => Some(("remote.delegate", v.idempotency_key.as_str())),
            // An approval takes one answer, so its own ID is the key.
            Self::ApprovalDecide(v) => Some(("remote.approval_decide", v.approval_id.as_str())),
            Self::List(_)
            | Self::Watch(_)
            | Self::Replies(_)
            | Self::ResolveContact(_)
            | Self::Atlas(_)
            | Self::HelperOutcome(_)
            | Self::ApprovalList(_) => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteResolveContact {
    pub target: RemoteTarget,
    pub original_grant: super::RemoteGrantId,
    pub idempotency_key: IdempotencyKey,
}

/// Return mail for this authenticated source address from one exact contact.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteReplies {
    pub target: RemoteTarget,
    pub after: Option<Cursor>,
    #[serde(default = "default_limit")]
    pub limit: u16,
    #[serde(default = "default_reply_budget")]
    pub budget: u32,
}
fn default_reply_budget() -> u32 {
    65536
}
impl RemoteReplies {
    pub fn validate(&self) -> Result<()> {
        if !(1..=20).contains(&self.limit)
            || !(49152..=REMOTE_REQUEST_BUDGET_BYTES as u32).contains(&self.budget)
        {
            return Err(SeError::invalid(
                "remote reply page",
                "1..20 messages and 49152..65536 encoded bytes",
            ));
        }
        Ok(())
    }
}

/// No caller actor, capability or Owner flag. Source is authenticated-broker attribution.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteInvocation {
    pub source: Option<RemoteSourceSession>,
    pub request: RemoteRequest,
}
