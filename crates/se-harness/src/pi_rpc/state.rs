//! Algebraic state machine and open/resume parsers for `pi --mode rpc`.
use super::{
    auth_failure,
    extension::validate_session_id,
    failure,
    permission::{PendingPermission, PermissionDelivery},
    turn::{PiTurn, extract_message_text},
};
use crate::acp::{
    CapturedMessage, CompletedTurn, PermissionPolicy, PermissionRefusal, WorkspaceAccess,
};
use se_types::{ErrorBody, NativePath, Result, SeError};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

pub struct SessionConfig {
    pub policy: PermissionPolicy,
    pub access: WorkspaceAccess,
    pub guard_tag: String,
    pub guard_command: String,
    pub mcp_server_name: String,
    pub sessions_dir: PathBuf,
    pub provider_exit: crate::harness::ProviderExitProof,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum Cancellation {
    #[default]
    None,
    Requested,
    Written,
}

#[derive(Default)]
pub(super) enum OpenPhase {
    #[default]
    Idle,
    Opening,
    Established {
        conversation: String,
        transcript_path: Option<NativePath>,
    },
}

impl OpenPhase {
    pub(super) fn conversation(&self) -> Option<&str> {
        match self {
            Self::Established { conversation, .. } => Some(conversation.as_str()),
            Self::Idle | Self::Opening => None,
        }
    }

    pub(super) fn transcript_path(&self) -> Option<NativePath> {
        match self {
            Self::Established {
                transcript_path, ..
            } => transcript_path.clone(),
            Self::Idle | Self::Opening => None,
        }
    }
}

pub(super) struct ActiveTurn {
    pub turn: PiTurn,
    pub started: std::time::Instant,
    pub permissions: BTreeMap<u64, PendingPermission>,
    pub cancelling: Cancellation,
    pub deferred_settlement: Option<bool>,
}

#[derive(Default)]
pub(super) enum TurnPhase {
    #[default]
    Idle,
    Active(ActiveTurn),
    Failed {
        turn: Option<ActiveTurn>,
        error: ErrorBody,
    },
}

impl TurnPhase {
    pub(super) fn active(&self) -> Option<&ActiveTurn> {
        match self {
            Self::Active(active) => Some(active),
            Self::Idle | Self::Failed { .. } => None,
        }
    }

    pub(super) fn active_mut(&mut self) -> Option<&mut ActiveTurn> {
        match self {
            Self::Active(active) => Some(active),
            Self::Idle | Self::Failed { .. } => None,
        }
    }

    pub(super) fn retained_turn(&self) -> Option<&ActiveTurn> {
        match self {
            Self::Active(active)
            | Self::Failed {
                turn: Some(active), ..
            } => Some(active),
            Self::Idle | Self::Failed { turn: None, .. } => None,
        }
    }

    pub(super) fn retained_turn_mut(&mut self) -> Option<&mut ActiveTurn> {
        match self {
            Self::Active(active)
            | Self::Failed {
                turn: Some(active), ..
            } => Some(active),
            Self::Idle | Self::Failed { turn: None, .. } => None,
        }
    }

    pub(super) fn failure(&self) -> Option<&ErrorBody> {
        match self {
            Self::Failed { error, .. } => Some(error),
            Self::Idle | Self::Active(_) => None,
        }
    }

    pub(super) fn fail(&mut self, error: ErrorBody) {
        let prev = std::mem::replace(self, Self::Idle);
        *self = match prev {
            Self::Idle => Self::Failed { turn: None, error },
            Self::Active(turn) => Self::Failed {
                turn: Some(turn),
                error,
            },
            already @ Self::Failed { .. } => already,
        };
    }

    pub(super) fn take_active(&mut self) -> Option<ActiveTurn> {
        if matches!(self, Self::Active(_))
            && let Self::Active(active) = std::mem::replace(self, Self::Idle)
        {
            return Some(active);
        }
        None
    }
}

#[derive(Default)]
pub(super) struct State {
    pub permission_refusal: Option<PermissionRefusal>,
    pub current_mode: Option<String>,
    pub context_window: Option<u64>,
    pub context: Option<crate::harness::context_usage::ContextUsage>,
    pub open: OpenPhase,
    pub phase: TurnPhase,
    pub completed: Vec<CompletedTurn>,
    pub used_keys: BTreeSet<String>,
    pub next_permission: u64,
    pub processed: u64,
    pub deferred_failure: Option<(u64, ErrorBody)>,
}

impl State {
    pub(super) fn effective_failure(&self) -> Option<&ErrorBody> {
        self.phase
            .failure()
            .or_else(|| self.deferred_failure.as_ref().map(|(_, b)| b))
    }

    pub(super) fn flush_deferred_failure(&mut self, drained: bool) {
        if let Some((target, _)) = self.deferred_failure
            && (drained || self.processed >= target)
            && let Some((_, body)) = self.deferred_failure.take()
        {
            self.phase.fail(body);
        }
    }

    pub(super) fn has_in_flight_delivery(&self) -> bool {
        self.phase.retained_turn().is_some_and(|active| {
            active
                .permissions
                .values()
                .any(|p| matches!(p.delivery, PermissionDelivery::Delivering { .. }))
        })
    }
}

pub(super) fn ready(state: &State) -> Result<()> {
    state
        .effective_failure()
        .map_or(Ok(()), |b| Err(SeError::from(b.clone())))
}

pub(super) fn verify_guard_command(commands_data: &Value, expected: &str) -> Result<()> {
    let found = commands_data
        .get("commands")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter().any(|entry| {
                entry.get("name").and_then(Value::as_str) == Some(expected)
                    && entry.get("source").and_then(Value::as_str) == Some("extension")
            })
        });
    if !found {
        return Err(failure(
            "Pi guard",
            "Pi did not register StateEngine's permission guard extension; verify @earendil-works/pi-coding-agent supports extensions and built-in MCP",
        ));
    }
    Ok(())
}

pub(super) fn validate_session_file_blocking(
    sessions_dir: &Path,
    raw: Option<&str>,
) -> Result<Option<NativePath>> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let candidate = Path::new(raw);
    if !candidate.is_absolute()
        || candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(failure(
            "Pi session",
            "Pi reported an invalid or non-absolute sessionFile path",
        ));
    }
    let canon_dir = std::fs::canonicalize(sessions_dir).map_err(|e| {
        failure(
            "Pi session",
            format!("managed Pi sessions directory could not be resolved: {e}"),
        )
    })?;
    let resolved = match std::fs::canonicalize(candidate) {
        Ok(canon_file) => canon_file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let (Some(parent), Some(name)) = (candidate.parent(), candidate.file_name()) else {
                return Err(failure(
                    "Pi session",
                    "Pi reported an invalid sessionFile path",
                ));
            };
            let canon_parent = std::fs::canonicalize(parent).map_err(|_| {
                failure(
                    "Pi session",
                    "Pi reported sessionFile outside StateEngine's session directory",
                )
            })?;
            canon_parent.join(name)
        }
        Err(_) => {
            return Err(failure(
                "Pi session",
                "Pi reported an unreadable sessionFile path",
            ));
        }
    };
    if !resolved.starts_with(&canon_dir) || resolved == canon_dir {
        return Err(failure(
            "Pi session",
            "Pi reported sessionFile outside StateEngine's session directory",
        ));
    }
    Ok(Some(NativePath::from_local(resolved)?))
}

pub(super) struct ParsedOpenState {
    pub session_id: String,
    pub session_file: Option<String>,
    pub context_window: Option<u64>,
    pub thinking: Option<String>,
}

pub(super) fn parse_state_open(
    state_data: &Value,
    expected_id: Option<&str>,
) -> Result<ParsedOpenState> {
    let raw_id = state_data
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("Pi session", "get_state omitted sessionId"))?;
    let session_id = validate_session_id(raw_id)?.to_owned();
    if let Some(expected) = expected_id
        && session_id != expected
    {
        return Err(failure(
            "Pi resume",
            format!("resumed session {session_id:?} differs from saved {expected:?}"),
        ));
    }
    let raw_session_file = state_data
        .get("sessionFile")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let model = state_data
        .get("model")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            auth_failure(
                "Pi model",
                "no model is configured for Pi (missing provider credentials or login)",
            )
        })?;
    let provider = model
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let model_id = model.get("id").and_then(Value::as_str).unwrap_or("unknown");
    if provider.is_empty()
        || model_id.is_empty()
        || provider.eq_ignore_ascii_case("unknown")
        || model_id.eq_ignore_ascii_case("unknown")
    {
        return Err(auth_failure(
            "Pi authentication",
            "Pi started with no configured provider model or API key",
        ));
    }
    let context_window = model
        .get("contextWindow")
        .and_then(Value::as_u64)
        .filter(|&w| w > 0);
    let thinking = state_data
        .get("thinkingLevel")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    Ok(ParsedOpenState {
        session_id,
        session_file: raw_session_file,
        context_window,
        thinking,
    })
}

pub(super) fn parse_replay_messages(data: &Value) -> Result<Vec<CapturedMessage>> {
    let items = data
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| failure("Pi resume", "get_messages omitted messages array"))?;
    let mut out = Vec::new();
    for msg in items {
        let role = match msg.get("role").and_then(Value::as_str) {
            Some("user") => "user",
            Some("assistant") => "assistant",
            _ => continue,
        };
        let text = extract_message_text(msg);
        if !text.trim().is_empty() {
            out.push(CapturedMessage {
                role: role.into(),
                text,
            });
        }
    }
    Ok(out)
}
