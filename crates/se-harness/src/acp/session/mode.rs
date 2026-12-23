//! ACP session mode policy, Hermes mode-mirror verification, and `configOptions` parsing.
use super::*;
use crate::acp::config_options::{SelectOptionSlot, parse_select_options, sync_selected_model};

pub(super) const MODE_LAUNCH_RECOVERY: &str = "Select an advertised mode or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, then retry launch. No input was offered.";
pub(super) const MODE_RUNTIME_RECOVERY: &str = "The original input remains owned; inspect its captured outcome before stopping normally. Update or omit mode in [harnesses.NAME.permissions.PROFILE], or acp.mode for a legacy agent, for the next launch.";

pub(super) fn mode_err(message: impl std::fmt::Display) -> SeError {
    failure("ACP policy", message)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ModeMirror {
    /// Hermes Agent's `edit_approval_policy` (`ask`/`workspace_session`/`session`)
    /// mirroring `modes` (`default`/`accept_edits`/`dont_ask`).
    HermesEditApproval,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ActiveModeMirror {
    pub(super) kind: ModeMirror,
    pub(super) value: Option<String>,
}

impl ModeMirror {
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::HermesEditApproval => "edit_approval_policy",
        }
    }

    pub(super) fn expected_for(self, mode: &str) -> Option<&'static str> {
        match (self, mode) {
            (Self::HermesEditApproval, "default") => Some("ask"),
            (Self::HermesEditApproval, "accept_edits") => Some("workspace_session"),
            (Self::HermesEditApproval, "dont_ask") => Some("session"),
            _ => None,
        }
    }

    /// Match a known mode-mirror entry only for an identified Hermes session
    /// whose id, current value, choices, and `modes.availableModes` all match
    /// the expected correspondence cleanly.
    pub(super) fn detect(
        is_hermes: bool,
        mode: &str,
        available_modes: Option<&[String]>,
        available_modes_complete: bool,
        config_mode: &ConfigModeDetail,
    ) -> Option<Self> {
        if !is_hermes || !available_modes_complete {
            return None;
        }
        let mirror = Self::HermesEditApproval;
        if config_mode.id != mirror.id() {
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
pub(super) enum ModeOptionPolicy {
    ObserveOnly,
    Enforce,
}

pub(super) struct ConfigModeDetail {
    pub(super) id: String,
    pub(super) current_value: Option<String>,
    pub(super) choices: Option<Vec<String>>,
}

pub(super) enum ConfigModeOption {
    Absent,
    Present(ConfigModeDetail),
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

pub(super) fn observe_mode(state: &mut State, mode: Option<&str>) -> Result<()> {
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
    if state.manual_permissions
        == ManualPermissionsPolicy::Enforced(ManualApprovalKind::CopilotAllowAll)
        && mode == Some(crate::acp::config_options::COPILOT_AUTOPILOT_MODE)
    {
        return Err(mode_err(format!(
            "Copilot switched to {:?} under a non-bypass profile. {MODE_RUNTIME_RECOVERY}",
            crate::acp::config_options::COPILOT_AUTOPILOT_MODE
        )));
    }
    if let ManualPermissionsPolicy::Enforced(
        kind @ (ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly),
    ) = state.manual_permissions
        && let Some(m) = mode
        && crate::acp::config_options::is_amp_conflicting_mode(kind, m)
    {
        return Err(mode_err(format!(
            "Amp switched to conflicting mode {m:?}. {MODE_RUNTIME_RECOVERY}"
        )));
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
        ModePolicy::Unconstrained => {}
        ModePolicy::Switching {
            target,
            saw_mismatch,
        } => match mirror.expected_for(target) {
            None => latch_mismatch(
                saw_mismatch,
                format!("mode config option {id:?} has no known mapping for mode {target:?}"),
            ),
            Some(expected) if value != Some(expected) => {
                let detail = match value {
                    Some(v) => format!("mode config option {id:?} = {v:?} (expected {expected:?})"),
                    None => format!("cleared or omitted mode config option {id:?}"),
                };
                latch_mismatch(saw_mismatch, detail);
            }
            Some(_) => {}
        },
        ModePolicy::Enforced { required } => {
            let Some(expected) = mirror.expected_for(required) else {
                return Err(mode_err(format!(
                    "Configured native mode {required:?}, which has no known mapping for mode config option {id:?}. {MODE_RUNTIME_RECOVERY}"
                )));
            };
            if value != Some(expected) {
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
        }
    }
    if let Some(active) = state.mode_mirror.as_mut() {
        active.value = value.map(str::to_owned);
    }
    Ok(())
}

pub(super) fn update_mode(state: &mut State, update: &Value) -> Result<()> {
    let mode = update.get("currentModeId").and_then(Value::as_str);
    if let (
        ManualPermissionsPolicy::Negotiating(
            kind @ (ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly),
        ),
        Some(m),
    ) = (state.manual_permissions, mode)
        && crate::acp::config_options::is_amp_conflicting_mode(kind, m)
    {
        return Err(mode_err(format!(
            "Amp emitted conflicting mode {m:?} during negotiation. {}",
            kind.launch_recovery()
        )));
    }
    observe_mode(state, mode)
}

pub(super) fn finish_mode_switch(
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
    if let Some(active) = state.mode_mirror.as_mut() {
        active.value = active.kind.expected_for(&required).map(str::to_owned);
    }
    state.mode_policy = ModePolicy::Enforced { required };
    Ok(())
}

fn update_manual_approval(
    state: &mut State,
    options: Option<&[Value]>,
    policy: ModeOptionPolicy,
) -> Result<()> {
    let Some(kind) = state.manual_approval_kind() else {
        return Ok(());
    };
    let observed = options.map_or(ManualApprovalSlot::Absent, |items| {
        crate::acp::config_options::parse_manual_approval(kind, items)
    });
    crate::acp::config_options::record_manual_approval(
        state.manual_permissions,
        &mut state.manual_approval,
        observed,
    );
    if policy == ModeOptionPolicy::Enforce {
        crate::acp::config_options::observe_manual_approval(
            state.manual_permissions,
            &state.manual_approval,
        )?;
    }
    Ok(())
}

pub(super) fn update_config_options(
    state: &mut State,
    container: &Value,
    policy: ModeOptionPolicy,
    require_array: bool,
) -> Result<ConfigModeOption> {
    let options = match container.get("configOptions") {
        Some(Value::Array(items)) => items,
        other => {
            if other.is_some() || require_array {
                state.thought_level = SelectOptionSlot::Absent;
                state.model_option = SelectOptionSlot::Absent;
                if let Some(selected) = state.selected_model.as_mut() {
                    selected.observed = None;
                }
                update_manual_approval(state, None, policy)?;
                if policy == ModeOptionPolicy::Enforce
                    && let Some(active) = state.mode_mirror.as_ref()
                {
                    observe_mirror_value(state, active.kind, None)?;
                }
            }
            return Ok(ConfigModeOption::Absent);
        }
    };
    let (found_thought, found_model) = parse_select_options(options);
    update_manual_approval(state, Some(options), policy)?;
    let track_hermes_edit = state.is_hermes_agent() || state.mode_mirror.is_some();
    let hermes_id = ModeMirror::HermesEditApproval.id();
    let mut found_mode = ConfigModeOption::Absent;
    let mut saw_duplicate_mode = false;
    for entry in options {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let category = entry.get("category").and_then(Value::as_str);
        if category == Some("mode") || id == "mode" || (track_hermes_edit && id == hermes_id) {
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
    state.model_option = found_model;
    if let Some(selected) = state.selected_model.as_mut() {
        sync_selected_model(options, selected, &state.model_option);
    }
    if saw_duplicate_mode {
        state.duplicate_mode_option = true;
        if policy == ModeOptionPolicy::Enforce {
            match &mut state.mode_policy {
                ModePolicy::Unconstrained => {
                    if state.manual_permissions
                        == ManualPermissionsPolicy::Enforced(ManualApprovalKind::CopilotAllowAll)
                    {
                        return Err(mode_err(format!(
                            "Copilot emitted duplicate mode config options under a non-bypass profile. {MODE_RUNTIME_RECOVERY}"
                        )));
                    }
                }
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
        if let Some(active) = state.mode_mirror.as_ref() {
            let mirror = active.kind;
            let observed = match &found_mode {
                ConfigModeOption::Present(m) if m.id == mirror.id() => m.current_value.as_deref(),
                _ => None,
            };
            observe_mirror_value(state, mirror, observed)?;
        } else if let ConfigModeOption::Present(mode) = &found_mode {
            if state.is_hermes_agent() && mode.id == hermes_id {
                let value = mode.current_value.as_deref();
                observe_mirror_value(state, ModeMirror::HermesEditApproval, value)?;
                state.mode_mirror = Some(ActiveModeMirror {
                    kind: ModeMirror::HermesEditApproval,
                    value: mode.current_value.clone(),
                });
            } else {
                observe_mode(state, mode.current_value.as_deref())?;
            }
        }
    }
    Ok(found_mode)
}

pub(super) fn apply_open_modes(state: &mut State, result: &Value) -> Result<()> {
    let mode = result
        .pointer("/modes/currentModeId")
        .and_then(Value::as_str);
    if let Some(mode) = mode {
        valid_id(mode)?;
    }
    let raw_modes = result
        .pointer("/modes/availableModes")
        .and_then(Value::as_array);
    state.available_modes = raw_modes.map(|entries| {
        entries
            .iter()
            .take(64)
            .filter_map(|entry| entry.get("id").and_then(Value::as_str))
            .filter_map(|id| valid_id(id).ok().map(str::to_owned))
            .collect()
    });
    let modes_complete = raw_modes.is_some_and(|raw| {
        raw.len() <= 64
            && state
                .available_modes
                .as_ref()
                .is_some_and(|parsed| parsed.len() == raw.len())
    });
    let config_mode = update_config_options(state, result, ModeOptionPolicy::ObserveOnly, false)?;
    state.current_mode = match (mode, config_mode) {
        (Some(m), ConfigModeOption::Absent) => Some(m.to_owned()),
        (None, ConfigModeOption::Absent) => state.current_mode.take(),
        (None, ConfigModeOption::Present(cm)) => {
            if let Some(v) = cm.current_value.as_deref() {
                valid_id(v)?;
            }
            if state.is_hermes_agent() && cm.id == ModeMirror::HermesEditApproval.id() {
                return Err(failure(
                    "ACP session",
                    format!(
                        "Hermes mode config option {:?} arrived without modes.currentModeId ({:?}). Check the harness version or descriptor in config.toml. {MODE_LAUNCH_RECOVERY}",
                        cm.id, cm.current_value
                    ),
                ));
            }
            cm.current_value
        }
        (Some(m), ConfigModeOption::Present(cm)) => {
            if let Some(v) = cm.current_value.as_deref() {
                valid_id(v)?;
            }
            let is_hermes_mirror =
                state.is_hermes_agent() && cm.id == ModeMirror::HermesEditApproval.id();
            if is_hermes_mirror
                && !state.duplicate_mode_option
                && let Some(kind) = ModeMirror::detect(
                    true,
                    m,
                    state.available_modes.as_deref(),
                    modes_complete,
                    &cm,
                )
            {
                state.mode_mirror = Some(ActiveModeMirror {
                    kind,
                    value: cm.current_value,
                });
                Some(m.to_owned())
            } else if !is_hermes_mirror && cm.current_value.as_deref() == Some(m) {
                Some(m.to_owned())
            } else {
                return Err(failure(
                    "ACP session",
                    format!(
                        "response modes and mode config option disagree (modes={m:?}, {}={:?}). Check the harness version or descriptor in config.toml. {MODE_LAUNCH_RECOVERY}",
                        cm.id, cm.current_value
                    ),
                ));
            }
        }
    };
    Ok(())
}

impl State {
    pub(super) fn matches_agent(&self, auth: &[&str], names: &[&str]) -> bool {
        self.auth_methods
            .iter()
            .any(|id| auth.contains(&id.as_str()))
            || self
                .agent_name
                .as_deref()
                .is_some_and(|n| names.iter().any(|want| n.eq_ignore_ascii_case(want)))
    }
    pub(super) fn matches_manual(
        &self,
        is_kind: impl Fn(ManualApprovalKind) -> bool,
        auth: &[&str],
        names: &[&str],
    ) -> bool {
        match self.configured_manual {
            Some(k) => is_kind(k),
            None => self.matches_agent(auth, names),
        }
    }
    fn is_hermes_agent(&self) -> bool {
        self.matches_agent(&["hermes-setup"], &["hermes", "hermes-acp"])
    }
    pub(super) fn is_copilot_agent(&self) -> bool {
        self.matches_manual(
            |k| k == ManualApprovalKind::CopilotAllowAll,
            &["copilot-login"],
            &["copilot"],
        )
    }
    pub(super) fn is_cline_agent(&self) -> bool {
        self.matches_manual(
            |k| k == ManualApprovalKind::ClineAutoApprove,
            &["cline", "cline-pass"],
            &["cline"],
        )
    }
    pub(super) fn is_amp_agent(&self) -> bool {
        self.matches_manual(
            |k| {
                matches!(
                    k,
                    ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly
                )
            },
            &[],
            &["amp-acp"],
        )
    }
    pub(super) fn server_match_mode(&self) -> crate::acp::permission::ServerMatchMode {
        if self.is_copilot_agent() {
            crate::acp::permission::ServerMatchMode::CopilotOpeningOnly
        } else if self.configured_antigravity && self.configured_manual.is_none() {
            crate::acp::permission::ServerMatchMode::AntigravityDispatcherSuffix
        } else {
            crate::acp::permission::ServerMatchMode::Exact
        }
    }
    pub(super) fn manual_approval_kind(&self) -> Option<ManualApprovalKind> {
        let detected = if let Some(kind) = self.configured_manual {
            Some(kind)
        } else if self.is_copilot_agent() {
            Some(ManualApprovalKind::CopilotAllowAll)
        } else if self.is_cline_agent() {
            Some(ManualApprovalKind::ClineAutoApprove)
        } else if self.is_amp_agent() {
            Some(ManualApprovalKind::AmpLocalDefault)
        } else {
            None
        };
        match (self.allow_permission_bypass, detected) {
            (
                true,
                Some(ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly),
            ) => Some(ManualApprovalKind::AmpLocalOnly),
            (true, _) => None,
            (false, kind) => kind,
        }
    }
}
