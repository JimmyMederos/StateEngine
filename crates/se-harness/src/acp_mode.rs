//! ACP session mode policy, known mode-mirror verification, and `configOptions` parsing.
use crate::acp::session::{ModePolicy, State, ThoughtLevelOption, valid_id};
use se_types::{Result, SeError};
use serde_json::Value;

pub(crate) const MODE_LAUNCH_RECOVERY: &str = "Select an advertised mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, then retry launch. No input was offered.";
pub(crate) const MODE_RUNTIME_RECOVERY: &str = "The original input remains owned; inspect its captured outcome before stopping normally. Update or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, for the next launch.";

pub(crate) fn mode_err(message: impl Into<String>) -> SeError {
    se_core::scope::unreadable("ACP policy", &message.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ModeMirror {
    /// Hermes Agent's `edit_approval_policy` (`ask`/`workspace_session`/`session`)
    /// mirroring `modes` (`default`/`accept_edits`/`dont_ask`).
    HermesEditApproval,
}

impl ModeMirror {
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::HermesEditApproval => "edit_approval_policy",
        }
    }

    pub(crate) fn expected_for(self, mode: &str) -> Option<&'static str> {
        match (self, mode) {
            (Self::HermesEditApproval, "default") => Some("ask"),
            (Self::HermesEditApproval, "accept_edits") => Some("workspace_session"),
            (Self::HermesEditApproval, "dont_ask") => Some("session"),
            _ => None,
        }
    }

    /// Match a known mode-mirror entry only when its id, current value, choices,
    /// and `modes.availableModes` all match the expected correspondence cleanly.
    pub(crate) fn detect(
        mode: &str,
        available_modes: Option<&[String]>,
        available_modes_complete: bool,
        config_mode: &ConfigModeDetail,
    ) -> Option<Self> {
        let mirror = match config_mode.id.as_str() {
            "edit_approval_policy" => Self::HermesEditApproval,
            _ => return None,
        };
        if !available_modes_complete {
            return None;
        }
        let avail = available_modes?;
        let expected = mirror.expected_for(mode)?;
        if config_mode.current_value.as_deref() != Some(expected) {
            return None;
        }
        let choices = config_mode.choices.as_deref()?;
        if avail.is_empty()
            || !avail.iter().any(|m| m == mode)
            || !avail.iter().all(|m| mirror.expected_for(m).is_some())
            || choices.is_empty()
            || !choices.iter().any(|c| c == expected)
            || !choices
                .iter()
                .all(|c| matches!(c.as_str(), "ask" | "workspace_session" | "session"))
        {
            return None;
        }
        Some(mirror)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ModeOptionPolicy {
    ObserveOnly,
    Enforce,
}

pub(crate) struct ConfigModeDetail {
    pub id: String,
    pub current_value: Option<String>,
    pub choices: Option<Vec<String>>,
}

pub(crate) enum ConfigModeOption {
    Absent,
    Present(ConfigModeDetail),
}

pub(crate) fn parse_option_values(entry: &Value, cap: usize) -> Vec<String> {
    entry
        .get("options")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(cap)
        .filter_map(|opt| opt.get("value").and_then(Value::as_str))
        .filter_map(|v| valid_id(v).ok().map(str::to_owned))
        .collect()
}

fn parse_complete_option_values(entry: &Value) -> Option<Vec<String>> {
    let items = entry.get("options").and_then(Value::as_array)?;
    if items.is_empty() || items.len() > 64 {
        return None;
    }
    items
        .iter()
        .map(|opt| {
            opt.get("value")
                .and_then(Value::as_str)
                .and_then(|v| valid_id(v).ok())
                .map(str::to_owned)
        })
        .collect()
}

fn latch_mismatch(slot: &mut Option<String>, detail: String) {
    if slot.is_none() {
        *slot = Some(detail);
    }
}

pub(crate) fn observe_mode(state: &mut State, mode: Option<&str>) -> Result<()> {
    if let Some(mode) = mode {
        valid_id(mode)?;
    }
    match &mut state.mode_policy {
        ModePolicy::Unconstrained => {}
        ModePolicy::Switching {
            target,
            saw_mismatch,
        } => {
            if mode != Some(target.as_str()) {
                latch_mismatch(saw_mismatch, format!("mode {mode:?}"));
            }
        }
        ModePolicy::Enforced { required } => {
            if mode != Some(required.as_str()) {
                return Err(mode_err(format!(
                    "Configured native mode {:?}, but the agent changed to {:?}. {MODE_RUNTIME_RECOVERY}",
                    Some(required.as_str()),
                    mode
                )));
            }
        }
    }
    state.current_mode = mode.map(str::to_owned);
    Ok(())
}

fn observe_mirror_value(state: &mut State, mirror: ModeMirror, value: Option<&str>) -> Result<()> {
    if let Some(v) = value {
        valid_id(v)?;
    }
    let id = mirror.id();
    match &mut state.mode_policy {
        ModePolicy::Unconstrained => {
            state.mode_mirror_value = value.map(str::to_owned);
        }
        ModePolicy::Switching {
            target,
            saw_mismatch,
        } => {
            let expected = mirror.expected_for(target);
            if value != expected {
                let detail = match value {
                    Some(v) => format!("mode config option {id:?} = {v:?} (expected {expected:?})"),
                    None => format!("cleared or omitted mode config option {id:?}"),
                };
                latch_mismatch(saw_mismatch, detail);
            }
            state.mode_mirror_value = value.map(str::to_owned);
        }
        ModePolicy::Enforced { required } => {
            let expected = mirror.expected_for(required);
            if value != expected {
                let detail = match value {
                    Some(v) => format!(
                        "Configured native mode {required:?}, but mode config option {id:?} reported {v:?} (expected {expected:?}). {MODE_RUNTIME_RECOVERY}"
                    ),
                    None => format!(
                        "Configured native mode {required:?}, but the agent cleared or omitted mode config option {id:?}. {MODE_RUNTIME_RECOVERY}"
                    ),
                };
                return Err(mode_err(detail));
            }
            state.mode_mirror_value = value.map(str::to_owned);
        }
    }
    Ok(())
}

pub(crate) fn update_mode(state: &mut State, update: &Value) -> Result<()> {
    observe_mode(state, update.get("currentModeId").and_then(Value::as_str))
}

pub(crate) fn finish_mode_switch(
    state: &mut State,
    result: &Value,
    required: String,
) -> Result<()> {
    if let Some(got) = result
        .pointer("/modes/currentModeId")
        .and_then(Value::as_str)
        && got != required
    {
        return Err(mode_err(format!(
            "Configured native mode {required:?}, but the agent reported {got:?} after session/set_mode. {MODE_LAUNCH_RECOVERY}"
        )));
    }
    if let ModePolicy::Switching {
        saw_mismatch: Some(detail),
        ..
    } = &state.mode_policy
    {
        return Err(mode_err(format!(
            "Configured native mode {required:?}, but the agent emitted {detail} during session/set_mode. {MODE_LAUNCH_RECOVERY}"
        )));
    }
    state.current_mode = Some(required.clone());
    if let Some(mirror) = state.mode_mirror {
        state.mode_mirror_value = mirror.expected_for(&required).map(str::to_owned);
    }
    state.mode_policy = ModePolicy::Enforced { required };
    if result.get("configOptions").is_some() {
        let _ = update_config_options(state, result, ModeOptionPolicy::Enforce, false)?;
    }
    Ok(())
}

fn mode_policy_active(state: &State) -> bool {
    !matches!(state.mode_policy, ModePolicy::Unconstrained) || state.mode_mirror.is_some()
}

pub(crate) fn update_config_options(
    state: &mut State,
    container: &Value,
    policy: ModeOptionPolicy,
    require_array: bool,
) -> Result<ConfigModeOption> {
    let options = match container.get("configOptions") {
        Some(Value::Array(items)) => items,
        other => {
            let invalid_missing = other.is_some() || require_array;
            if invalid_missing && policy == ModeOptionPolicy::Enforce && mode_policy_active(state) {
                if let Some(mirror) = state.mode_mirror {
                    observe_mirror_value(state, mirror, None)?;
                } else {
                    observe_mode(state, None)?;
                }
            }
            return Ok(ConfigModeOption::Absent);
        }
    };
    let mut found_thought = None;
    let mut found_mode = ConfigModeOption::Absent;
    let mut saw_duplicate_mode = false;
    for (idx, entry) in options.iter().enumerate() {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let category = entry.get("category").and_then(Value::as_str);
        if idx < 64
            && found_thought.is_none()
            && (category == Some("thought_level") || id == "thought_level")
            && let Ok(valid) = valid_id(id)
        {
            let current_value = entry
                .get("currentValue")
                .and_then(Value::as_str)
                .and_then(|v| valid_id(v).ok())
                .map(str::to_owned);
            found_thought = Some(ThoughtLevelOption {
                id: valid.to_owned(),
                current_value,
                choices: parse_option_values(entry, 32),
            });
        }
        if category == Some("mode") || id == "mode" {
            if !matches!(found_mode, ConfigModeOption::Absent) {
                saw_duplicate_mode = true;
            } else {
                found_mode = ConfigModeOption::Present(ConfigModeDetail {
                    id: id.to_owned(),
                    current_value: entry
                        .get("currentValue")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    choices: parse_complete_option_values(entry),
                });
            }
        }
    }
    state.thought_level = found_thought;
    if saw_duplicate_mode {
        state.duplicate_mode_option = true;
        if policy == ModeOptionPolicy::Enforce {
            match &mut state.mode_policy {
                ModePolicy::Unconstrained => {}
                ModePolicy::Switching { saw_mismatch, .. } => {
                    latch_mismatch(saw_mismatch, "duplicate mode config options".into());
                    return Ok(found_mode);
                }
                ModePolicy::Enforced { required } => {
                    return Err(mode_err(format!(
                        "Configured native mode {required:?}, but the agent emitted duplicate mode config options. {MODE_RUNTIME_RECOVERY}"
                    )));
                }
            }
        }
    }
    if policy == ModeOptionPolicy::Enforce {
        if let Some(mirror) = state.mode_mirror {
            let observed = match &found_mode {
                ConfigModeOption::Present(m) if m.id == mirror.id() => m.current_value.as_deref(),
                _ => None,
            };
            observe_mirror_value(state, mirror, observed)?;
        } else if let ConfigModeOption::Present(mode) = &found_mode {
            observe_mode(state, mode.current_value.as_deref())?;
        }
    }
    Ok(found_mode)
}
