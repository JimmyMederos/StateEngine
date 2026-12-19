//! Harness-specific ACP manual-approval and execution-environment config-option guards.
use se_types::Result;
use serde_json::Value;

use super::{duplicate_option_ids, failure, parse_select_option_values, valid_id};

pub(in crate::acp) const COPILOT_AUTOPILOT_MODE: &str =
    "https://agentclientprotocol.com/protocol/session-modes#autopilot";
pub(in crate::acp) const COPILOT_ALLOW_ALL_ID: &str = "allow_all";
pub(in crate::acp) const COPILOT_ALLOW_ALL_OFF: &str = "off";
const CLINE_AUTO_APPROVE_ID: &str = "auto_approve";
const CLINE_AUTO_APPROVE_OFF: &str = "false";
const AMP_EXECUTION_ENV_ID: &str = "execution-environment";
const AMP_EXECUTION_ENV_LOCAL: &str = "local";
const AMP_PERMISSION_ID: &str = "permission";
const AMP_PERMISSION_DEFAULT: &str = "default";
const AMP_PERMISSION_BYPASS: &str = "bypass";

const COPILOT_REQUIRED: &[(&str, &str)] = &[(COPILOT_ALLOW_ALL_ID, COPILOT_ALLOW_ALL_OFF)];
const CLINE_REQUIRED: &[(&str, &str)] = &[(CLINE_AUTO_APPROVE_ID, CLINE_AUTO_APPROVE_OFF)];
const AMP_REQUIRED: &[(&str, &str)] = &[
    (AMP_EXECUTION_ENV_ID, AMP_EXECUTION_ENV_LOCAL),
    (AMP_PERMISSION_ID, AMP_PERMISSION_DEFAULT),
];
const AMP_LOCAL_ONLY_REQUIRED: &[(&str, &str)] = &[(AMP_EXECUTION_ENV_ID, AMP_EXECUTION_ENV_LOCAL)];

const COPILOT_LAUNCH_RECOVERY: &str = "Ensure GitHub Copilot CLI allows manual permissions (allow_all = off). In [harnesses.copilot.permissions.PROFILE], set mode to \"https://agentclientprotocol.com/protocol/session-modes#agent\", or select a named bypass profile with approval = \"never\", then retry launch. No input was offered.";
const COPILOT_RUNTIME_RECOVERY: &str = "The original input remains owned; inspect its captured outcome before stopping normally. Check Copilot permission settings before the next launch.";
const CLINE_LAUNCH_RECOVERY: &str = "Ensure Cline allows manual tool approval (auto_approve = false; pass --auto-approve false and avoid --yolo). In [harnesses.cline.permissions.PROFILE], set mode to \"act\", or select a named bypass profile with approval = \"never\", then retry launch. No input was offered.";
const CLINE_RUNTIME_RECOVERY: &str = "The original input remains owned; inspect its captured outcome before stopping normally. Keep --auto-approve false in [harnesses.cline] or select a named bypass profile for the next launch.";
const AMP_LAUNCH_RECOVERY: &str = "Update `amp-acp` so it exposes execution-environment = \"local\" and permission = \"default\" (select `full` or a named bypass profile only if permission = \"default\" is unneeded; local execution is always required), then retry launch. No input was offered.";
const AMP_RUNTIME_RECOVERY: &str = "The original input remains owned; inspect its captured outcome before stopping normally. Update `amp-acp` and keep Amp on local execution and default permissions (bypass profiles still require local execution) for the next launch.";
const AMP_LOCAL_ONLY_LAUNCH_RECOVERY: &str = "Update `amp-acp` so it exposes execution-environment = \"local\" and omit remote modes in `[harnesses.amp.permissions.PROFILE]`, then retry launch. No input was offered.";
const AMP_LOCAL_ONLY_RUNTIME_RECOVERY: &str = "The original input remains owned; inspect its captured outcome before stopping normally. Update `amp-acp` and keep Amp on local execution for the next launch.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::acp) enum ManualApprovalKind {
    CopilotAllowAll,
    ClineAutoApprove,
    AmpLocalDefault,
    AmpLocalOnly,
}

impl ManualApprovalKind {
    pub(in crate::acp) const fn title(self) -> &'static str {
        match self {
            Self::CopilotAllowAll => "Copilot",
            Self::ClineAutoApprove => "Cline",
            Self::AmpLocalDefault | Self::AmpLocalOnly => "Amp",
        }
    }

    pub(in crate::acp) const fn required_settings(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::CopilotAllowAll => COPILOT_REQUIRED,
            Self::ClineAutoApprove => CLINE_REQUIRED,
            Self::AmpLocalDefault => AMP_REQUIRED,
            Self::AmpLocalOnly => AMP_LOCAL_ONLY_REQUIRED,
        }
    }

    pub(in crate::acp) const fn launch_recovery(self) -> &'static str {
        match self {
            Self::CopilotAllowAll => COPILOT_LAUNCH_RECOVERY,
            Self::ClineAutoApprove => CLINE_LAUNCH_RECOVERY,
            Self::AmpLocalDefault => AMP_LAUNCH_RECOVERY,
            Self::AmpLocalOnly => AMP_LOCAL_ONLY_LAUNCH_RECOVERY,
        }
    }

    const fn runtime_recovery(self) -> &'static str {
        match self {
            Self::CopilotAllowAll => COPILOT_RUNTIME_RECOVERY,
            Self::ClineAutoApprove => CLINE_RUNTIME_RECOVERY,
            Self::AmpLocalDefault => AMP_RUNTIME_RECOVERY,
            Self::AmpLocalOnly => AMP_LOCAL_ONLY_RUNTIME_RECOVERY,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(in crate::acp) enum ManualApprovalSlot {
    #[default]
    Absent,
    Ambiguous,
    /// Observed `(config_id, current_value)` pairs for required manual-approval controls.
    Present(Vec<(&'static str, Option<String>)>),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::acp) enum ManualPermissionsPolicy {
    #[default]
    Unconstrained,
    Negotiating(ManualApprovalKind),
    Enforced(ManualApprovalKind),
}

pub(in crate::acp) fn parse_manual_approval(
    kind: ManualApprovalKind,
    options: &[Value],
) -> ManualApprovalSlot {
    match kind {
        ManualApprovalKind::CopilotAllowAll => parse_copilot_allow_all(options),
        ManualApprovalKind::ClineAutoApprove => parse_cline_auto_approve(options),
        ManualApprovalKind::AmpLocalDefault => parse_amp(options, true),
        ManualApprovalKind::AmpLocalOnly => parse_amp(options, false),
    }
}

fn parse_copilot_allow_all(options: &[Value]) -> ManualApprovalSlot {
    let dups = duplicate_option_ids(options);
    let mut found: Option<Option<String>> = None;
    for entry in options {
        let id = entry.get("id").and_then(Value::as_str);
        let category = entry.get("category").and_then(Value::as_str);
        if id == Some(COPILOT_ALLOW_ALL_ID) || category == Some("permissions") {
            let Some(id) = id else {
                return ManualApprovalSlot::Ambiguous;
            };
            if found.is_some() || id != COPILOT_ALLOW_ALL_ID || dups.contains(id) {
                return ManualApprovalSlot::Ambiguous;
            }
            let current = entry
                .get("currentValue")
                .and_then(Value::as_str)
                .and_then(|v| valid_id(v).ok())
                .map(str::to_owned);
            found = Some(current);
        }
    }
    match found {
        None => ManualApprovalSlot::Absent,
        Some(value) => ManualApprovalSlot::Present(vec![(COPILOT_ALLOW_ALL_ID, value)]),
    }
}

fn parse_cline_auto_approve(options: &[Value]) -> ManualApprovalSlot {
    let dups = duplicate_option_ids(options);
    let mut found: Option<String> = None;
    for entry in options {
        let id = entry.get("id").and_then(Value::as_str);
        let category = entry.get("category").and_then(Value::as_str);
        if id == Some(CLINE_AUTO_APPROVE_ID) || category == Some("permissions") {
            let Some(id) = id else {
                return ManualApprovalSlot::Ambiguous;
            };
            if found.is_some()
                || id != CLINE_AUTO_APPROVE_ID
                || dups.contains(id)
                || entry.get("type").and_then(Value::as_str) != Some("boolean")
            {
                return ManualApprovalSlot::Ambiguous;
            }
            let current = match entry.get("currentValue") {
                Some(Value::Bool(false)) => "false".to_owned(),
                Some(Value::Bool(true)) => "true".to_owned(),
                _ => return ManualApprovalSlot::Ambiguous,
            };
            found = Some(current);
        }
    }
    match found {
        None => ManualApprovalSlot::Absent,
        Some(value) => ManualApprovalSlot::Present(vec![(CLINE_AUTO_APPROVE_ID, Some(value))]),
    }
}

fn parse_amp(options: &[Value], require_permission: bool) -> ManualApprovalSlot {
    let dups = duplicate_option_ids(options);
    let mut exec_env: Option<String> = None;
    let mut perm: Option<String> = None;
    for entry in options {
        let id = entry.get("id").and_then(Value::as_str);
        let category = entry.get("category").and_then(Value::as_str);
        if category == Some("permissions") {
            return ManualApprovalSlot::Ambiguous;
        }
        let (id_str, required, target) = match id {
            Some(AMP_EXECUTION_ENV_ID) => {
                (AMP_EXECUTION_ENV_ID, AMP_EXECUTION_ENV_LOCAL, &mut exec_env)
            }
            Some(AMP_PERMISSION_ID) if require_permission => {
                (AMP_PERMISSION_ID, AMP_PERMISSION_DEFAULT, &mut perm)
            }
            Some(AMP_PERMISSION_ID) if category == Some("mode") => continue,
            _ if category == Some("mode") => return ManualApprovalSlot::Ambiguous,
            _ => continue,
        };
        if target.is_some()
            || category != Some("mode")
            || dups.contains(id_str)
            || entry.get("type").and_then(Value::as_str) != Some("select")
        {
            return ManualApprovalSlot::Ambiguous;
        }
        let Some(current) = entry
            .get("currentValue")
            .and_then(Value::as_str)
            .and_then(|v| valid_id(v).ok())
        else {
            return ManualApprovalSlot::Ambiguous;
        };
        let (choices, choices_complete) = parse_select_option_values(entry);
        if !choices_complete
            || !choices.iter().any(|c| c == current)
            || !choices.iter().any(|c| c == required)
        {
            return ManualApprovalSlot::Ambiguous;
        }
        *target = Some(current.to_owned());
    }
    match (require_permission, exec_env, perm) {
        (true, Some(env), Some(mode)) => ManualApprovalSlot::Present(vec![
            (AMP_EXECUTION_ENV_ID, Some(env)),
            (AMP_PERMISSION_ID, Some(mode)),
        ]),
        (false, Some(env), _) => {
            ManualApprovalSlot::Present(vec![(AMP_EXECUTION_ENV_ID, Some(env))])
        }
        _ => ManualApprovalSlot::Absent,
    }
}

/// Merge a new manual-approval observation while preserving sticky ambiguity across
/// open/mode negotiation so a transient duplicate or conflicting permissions
/// option cannot be masked by a subsequent update.
pub(in crate::acp) fn record_manual_approval(
    policy: ManualPermissionsPolicy,
    slot: &mut ManualApprovalSlot,
    observed: ManualApprovalSlot,
) {
    if matches!(policy, ManualPermissionsPolicy::Negotiating(_))
        && *slot == ManualApprovalSlot::Ambiguous
    {
        return;
    }
    *slot = observed;
}

fn lookup_slot_value<'a>(
    values: &'a [(&'static str, Option<String>)],
    id: &str,
) -> Option<&'a str> {
    values
        .iter()
        .find(|(key, _)| *key == id)
        .and_then(|(_, value)| value.as_deref())
}

fn first_mismatch<'a>(
    required: &[(&'static str, &'static str)],
    values: &'a [(&'static str, Option<String>)],
) -> Option<(&'static str, &'static str, Option<&'a str>)> {
    required.iter().find_map(|&(id, expected)| {
        let got = lookup_slot_value(values, id);
        (got != Some(expected)).then_some((id, expected, got))
    })
}

fn format_required_settings(required: &[(&str, &str)]) -> String {
    required
        .iter()
        .map(|(id, expected)| format!("{id:?} = {expected:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(in crate::acp) fn observe_manual_approval(
    policy: ManualPermissionsPolicy,
    slot: &ManualApprovalSlot,
) -> Result<()> {
    let ManualPermissionsPolicy::Enforced(kind) = policy else {
        return Ok(());
    };
    let (title, required, recovery) = (
        kind.title(),
        kind.required_settings(),
        kind.runtime_recovery(),
    );
    let summary = format_required_settings(required);
    match slot {
        ManualApprovalSlot::Absent => Err(failure(
            "ACP policy",
            format!("{title} cleared or omitted required config options ({summary}). {recovery}"),
        )),
        ManualApprovalSlot::Ambiguous => Err(failure(
            "ACP policy",
            format!(
                "{title} emitted ambiguous or duplicate permission config options ({summary}). {recovery}"
            ),
        )),
        ManualApprovalSlot::Present(values) => match first_mismatch(required, values) {
            None => Ok(()),
            Some((id, expected, got)) => Err(failure(
                "ACP policy",
                format!(
                    "{title} permission config option {id:?} changed to {got:?} (expected {expected:?}). {recovery}"
                ),
            )),
        },
    }
}

pub(in crate::acp) fn reject_copilot_autopilot_for_non_bypass(
    required_mode: Option<&str>,
    current_mode: Option<&str>,
) -> Result<()> {
    if required_mode == Some(COPILOT_AUTOPILOT_MODE) || current_mode == Some(COPILOT_AUTOPILOT_MODE)
    {
        return Err(failure(
            "ACP policy",
            format!(
                "Copilot mode {COPILOT_AUTOPILOT_MODE:?} enables Allow-All and cannot be used under a non-bypass profile. {COPILOT_LAUNCH_RECOVERY}"
            ),
        ));
    }
    Ok(())
}

pub(in crate::acp) fn is_amp_conflicting_mode(kind: ManualApprovalKind, mode: &str) -> bool {
    match kind {
        ManualApprovalKind::AmpLocalDefault => {
            !matches!(mode, AMP_PERMISSION_DEFAULT | AMP_EXECUTION_ENV_LOCAL)
        }
        ManualApprovalKind::AmpLocalOnly => !matches!(
            mode,
            AMP_PERMISSION_DEFAULT | AMP_PERMISSION_BYPASS | AMP_EXECUTION_ENV_LOCAL
        ),
        ManualApprovalKind::CopilotAllowAll | ManualApprovalKind::ClineAutoApprove => false,
    }
}

pub(in crate::acp) fn reject_amp_conflicting_mode(
    kind: ManualApprovalKind,
    required_mode: Option<&str>,
    current_mode: Option<&str>,
) -> Result<()> {
    if let Some(mode) = required_mode.filter(|m| is_amp_conflicting_mode(kind, m)) {
        return Err(failure(
            "ACP policy",
            format!(
                "Amp configured mode {mode:?} conflicts with required local/permission policy. {}",
                kind.launch_recovery()
            ),
        ));
    }
    if let Some(mode) = current_mode.filter(|m| is_amp_conflicting_mode(kind, m)) {
        return Err(failure(
            "ACP policy",
            format!(
                "Amp reported conflicting mode {mode:?}. {}",
                kind.launch_recovery()
            ),
        ));
    }
    Ok(())
}

pub(in crate::acp) fn plan_manual_approval_open(
    kind: ManualApprovalKind,
    policy: &mut ManualPermissionsPolicy,
    slot: &ManualApprovalSlot,
) -> Result<Vec<(&'static str, &'static str)>> {
    let (title, required, recovery) = (
        kind.title(),
        kind.required_settings(),
        kind.launch_recovery(),
    );
    let summary = format_required_settings(required);
    match slot {
        ManualApprovalSlot::Present(values) => {
            let switches: Vec<(&'static str, &'static str)> = required
                .iter()
                .filter_map(|&(id, expected)| {
                    let got = lookup_slot_value(values, id);
                    (got != Some(expected)).then_some((id, expected))
                })
                .collect();
            if switches.is_empty() {
                *policy = ManualPermissionsPolicy::Enforced(kind);
            } else {
                *policy = ManualPermissionsPolicy::Negotiating(kind);
            }
            Ok(switches)
        }
        ManualApprovalSlot::Absent => Err(failure(
            "ACP policy",
            format!(
                "{title} did not advertise required permission config options ({summary}). {recovery}"
            ),
        )),
        ManualApprovalSlot::Ambiguous => Err(failure(
            "ACP policy",
            format!(
                "{title} advertised ambiguous or duplicate permission config options ({summary}). {recovery}"
            ),
        )),
    }
}

pub(in crate::acp) fn verify_manual_approval_step(
    kind: ManualApprovalKind,
    config_id: &str,
    expected: &str,
    slot: &ManualApprovalSlot,
) -> Result<()> {
    let (title, recovery) = (kind.title(), kind.launch_recovery());
    match slot {
        ManualApprovalSlot::Ambiguous => Err(failure(
            "ACP policy",
            format!(
                "{title} returned ambiguous permission config options after setting {config_id:?} = {expected:?}. {recovery}"
            ),
        )),
        ManualApprovalSlot::Absent => Err(failure(
            "ACP policy",
            format!(
                "{title} did not return fresh confirmation for {config_id:?} = {expected:?}. {recovery}"
            ),
        )),
        ManualApprovalSlot::Present(values) => {
            let got = lookup_slot_value(values, config_id);
            if got == Some(expected) {
                Ok(())
            } else {
                Err(failure(
                    "ACP policy",
                    format!(
                        "{title} did not confirm {config_id:?} = {expected:?} (reported {got:?}). {recovery}"
                    ),
                ))
            }
        }
    }
}

pub(in crate::acp) fn finish_manual_approval_switch(
    kind: ManualApprovalKind,
    policy: &mut ManualPermissionsPolicy,
    slot: &ManualApprovalSlot,
) -> Result<()> {
    let (title, required, recovery) = (
        kind.title(),
        kind.required_settings(),
        kind.launch_recovery(),
    );
    let summary = format_required_settings(required);
    match slot {
        ManualApprovalSlot::Ambiguous => Err(failure(
            "ACP policy",
            format!(
                "{title} returned ambiguous permission config options after setting {summary}. {recovery}"
            ),
        )),
        ManualApprovalSlot::Absent => Err(failure(
            "ACP policy",
            format!(
                "{title} omitted required permission config options after setting {summary}. {recovery}"
            ),
        )),
        ManualApprovalSlot::Present(values) => match first_mismatch(required, values) {
            None => {
                *policy = ManualPermissionsPolicy::Enforced(kind);
                Ok(())
            }
            Some((id, expected, got)) => Err(failure(
                "ACP policy",
                format!(
                    "{title} reported {id:?} = {got:?} after requesting {expected:?}. {recovery}"
                ),
            )),
        },
    }
}

pub(in crate::acp) fn manual_approval_switch_rejected(
    kind: ManualApprovalKind,
    config_id: &str,
    expected: &str,
    reason: &str,
) -> se_types::SeError {
    failure(
        "ACP policy",
        format!(
            "{} refused setting permission config option {:?} to {:?} ({reason}). {}",
            kind.title(),
            config_id,
            expected,
            kind.launch_recovery()
        ),
    )
}

pub(in crate::acp) fn preflight_manual_approval_mode(
    policy: ManualPermissionsPolicy,
    required_mode: Option<&str>,
) -> Result<()> {
    let kind = match policy {
        ManualPermissionsPolicy::Negotiating(kind) | ManualPermissionsPolicy::Enforced(kind) => {
            kind
        }
        ManualPermissionsPolicy::Unconstrained => return Ok(()),
    };
    match kind {
        ManualApprovalKind::CopilotAllowAll => {
            reject_copilot_autopilot_for_non_bypass(required_mode, None)
        }
        ManualApprovalKind::AmpLocalDefault | ManualApprovalKind::AmpLocalOnly => {
            reject_amp_conflicting_mode(kind, required_mode, None)
        }
        ManualApprovalKind::ClineAutoApprove => Ok(()),
    }
}
