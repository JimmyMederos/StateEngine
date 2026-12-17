//! Algebraic state machine and open/resume parsers for `pi --mode rpc`.
use super::{
    auth_failure,
    extension::validate_session_id,
    failure,
    permission::PiPermission,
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
        transcript_path: NativePath,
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
            } => Some(transcript_path.clone()),
            Self::Idle | Self::Opening => None,
        }
    }
}

pub(super) struct ActiveTurn {
    pub turn: PiTurn,
    pub started: std::time::Instant,
    pub permissions: BTreeMap<u64, PiPermission>,
    pub cancelling: Cancellation,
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
}

pub(super) fn ready(state: &State) -> Result<()> {
    state
        .phase
        .failure()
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

fn validate_session_file(sessions_dir: &Path, raw: Option<&str>) -> Result<NativePath> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return NativePath::from_local(sessions_dir.to_path_buf());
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
    let canon_dir =
        std::fs::canonicalize(sessions_dir).unwrap_or_else(|_| sessions_dir.to_path_buf());
    let resolved = if let Ok(canon_file) = std::fs::canonicalize(candidate) {
        canon_file
    } else if let (Some(parent), Some(name)) = (candidate.parent(), candidate.file_name()) {
        std::fs::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or_else(|_| candidate.to_path_buf())
    } else {
        candidate.to_path_buf()
    };
    if !resolved.starts_with(&canon_dir) && !candidate.starts_with(sessions_dir) {
        return Err(failure(
            "Pi session",
            "Pi reported sessionFile outside StateEngine's session directory",
        ));
    }
    NativePath::from_local(resolved)
}

pub(super) fn parse_state_open(
    state_data: &Value,
    expected_id: Option<&str>,
    sessions_dir: &Path,
) -> Result<(String, NativePath, Option<u64>, Option<String>)> {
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
    let transcript_path = validate_session_file(
        sessions_dir,
        state_data.get("sessionFile").and_then(Value::as_str),
    )?;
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
    Ok((session_id, transcript_path, context_window, thinking))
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
