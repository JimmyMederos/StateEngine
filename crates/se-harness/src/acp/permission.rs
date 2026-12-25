//! Permission choices stay attached to their original request. An uncertain
//! response is never retried as another approval.
use super::correlate::{CallFacts, SentRequest, agreed_alias, is_foreign_qualified_mcp};
pub(crate) use super::correlate::{
    CorrelatedTool, FrameLabel, correlate_tool_call, frame_label_claim, inspect_correlated_targets,
};
use super::{failure, turn::Turn};
use crate::harness::binding::ApprovalAnswer;
use crate::tool_capture::{
    approval_request::{ApprovalSummary, Asked, CallNotes},
    coverage, summary as describe,
};
pub(crate) use describe::sanitize_summary;
pub use describe::{describe_refused_tool, describe_tool_call};
use se_core::ops::{ApprovalOption, ApprovalOptionKind};
use se_types::Result;
use serde::Serialize;
use serde_json::{Value, json};

mod options;

/// Refusal reason shared by ACP and Pi RPC when target inspection exceeds
/// `workspace_targets::MAX_CHECK_PATHS`.
pub(crate) const TRUNCATED_TARGETS_REFUSAL: &str =
    "Tool call exceeded the 512-path verification limit; target list truncated and refused.";

/// Why a call the preset allows still waits for the Owner.
const SEVERAL_APPROVALS: &str =
    "The harness offers several one-time approvals for this call; only the Owner can pick one.";

/// Whether the ACP client advertises and answers `fs/write_text_file` inside
/// the session's workspace. Derived from the saved profile's sandbox, never
/// from a protocol suggestion. This bounds only StateEngine's client callbacks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WorkspaceAccess {
    #[default]
    ReadOnly,
    ReadWrite,
}
impl WorkspaceAccess {
    pub fn from_saved_sandbox(sandbox: se_config::config_policy::EffectiveSandbox) -> Self {
        match sandbox {
            se_config::config_policy::EffectiveSandbox::ReadOnly => Self::ReadOnly,
            se_config::config_policy::EffectiveSandbox::WorkspaceWrite
            | se_config::config_policy::EffectiveSandbox::Bypass => Self::ReadWrite,
        }
    }
    pub fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// Result of verifying whether an ACP file-edit tool call's target paths stay
/// inside the bound workspace. Under `Preset::Default`, only `Contained` allows
/// `edit`, `delete`, or `move` without Owner approval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceCheck {
    NotRequired,
    Contained,
    OutsideOrUnverified,
}

/// How an ACP session matches tool calls against its attached per-launch
/// StateEngine MCP server.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ServerMatchMode {
    /// Standard ACP harnesses: exact `stateengine_<8hex>` match across adapter
    /// `_meta`, qualified labels (`kind == "other"`), or `call_mcp_tool`.
    #[default]
    Exact,
    /// GitHub Copilot: correlated opening `tool_call` update (`"<own>-<tool>"`)
    /// only; generic `_meta`, qualified labels, and `call_mcp_tool` are refused.
    CopilotOpeningOnly,
    /// Configured Antigravity harness: exact match everywhere, plus Antigravity's
    /// verified `<own>_<8hex>` suffix on `call_mcp_tool` `rawInput` `ServerName`
    /// only (never in `_meta` or on other harnesses).
    AntigravityDispatcherSuffix,
}

/// Answers permission RPCs; this does not establish a filesystem or network
/// sandbox. Construct this from the saved profile, never a protocol suggestion.
#[derive(Clone, Copy)]
pub enum PermissionPolicy {
    NeverAsk,
    Refuse,
    /// The saved preset decides each tool call and refuses calls outside it.
    Preset(se_config::config_policy::LaunchPermissions),
    /// The saved preset allows in-preset calls and routes out-of-preset calls to Owner approval.
    PresetWithApproval(se_config::config_policy::LaunchPermissions),
}
impl PermissionPolicy {
    pub fn from_saved_approval(approval: se_config::config_policy::Approval) -> Self {
        match approval {
            se_config::config_policy::Approval::Never => Self::NeverAsk,
            _ => Self::Refuse,
        }
    }
    /// Only a named bypass profile that never asks approves every call.
    pub fn from_saved(
        resolved: &se_config::config_policy::ResolvedProfile,
        permissions: se_config::config_policy::LaunchPermissions,
    ) -> Self {
        use se_config::config_policy::{Approval, ApprovalMode, EffectiveSandbox as Sandbox};
        match (resolved.sandbox, resolved.approval, permissions.approval) {
            (Sandbox::Bypass, Approval::Never, _) => Self::NeverAsk,
            (Sandbox::ReadOnly | Sandbox::WorkspaceWrite, Approval::Never, _) => {
                Self::Preset(permissions)
            }
            (
                Sandbox::Bypass | Sandbox::ReadOnly | Sandbox::WorkspaceWrite,
                Approval::OnRequest | Approval::Untrusted,
                ApprovalMode::OwnerQueue,
            ) => Self::PresetWithApproval(permissions),
            (
                Sandbox::Bypass | Sandbox::ReadOnly | Sandbox::WorkspaceWrite,
                Approval::OnRequest | Approval::Untrusted,
                ApprovalMode::NonInteractive,
            ) => Self::Preset(permissions),
        }
    }
    /// Whether deciding `tool` requires verifying that its file targets stay
    /// inside the bound project workspace.
    pub fn needs_workspace_check(self, tool: &Value) -> bool {
        use se_config::config_policy::Preset;
        let permissions = match self {
            Self::Preset(permissions) | Self::PresetWithApproval(permissions) => permissions,
            Self::NeverAsk | Self::Refuse => return false,
        };
        if permissions.preset != Preset::Default {
            return false;
        }
        matches!(
            tool.get("kind").and_then(Value::as_str).unwrap_or("other"),
            "edit" | "delete" | "move"
        )
    }
    /// Whether this policy approves the tool call without a verified workspace
    /// check. Under `Preset::Default`, `edit`/`delete`/`move` fail closed until
    /// `decide_with_workspace` receives `WorkspaceCheck::Contained`.
    pub fn decide(self, tool: &Value) -> std::result::Result<(), &'static str> {
        self.decide_with_workspace(tool, WorkspaceCheck::NotRequired)
    }
    /// Decide a tool call with a precomputed workspace-containment check.
    /// Under `Preset::Default`, `edit`/`delete`/`move` require
    /// `WorkspaceCheck::Contained` and fail closed otherwise. No StateEngine
    /// MCP server is attached here, so no call is approved as one.
    pub fn decide_with_workspace(
        self,
        tool: &Value,
        workspace: WorkspaceCheck,
    ) -> std::result::Result<(), &'static str> {
        self.decide_core(tool, DecisionFlags::default(), workspace, false)
    }
    /// Decide an uncorrelated tool call for a session that attached
    /// StateEngine's MCP server as `attached_server` using `ServerMatchMode::Exact`.
    pub fn decide_for_attached_server(
        self,
        tool: &Value,
        attached_server: &str,
    ) -> std::result::Result<(), &'static str> {
        self.decide_for_attached_server_with_mode(tool, attached_server, ServerMatchMode::Exact)
    }
    /// Decide an uncorrelated tool call for a session that attached
    /// StateEngine's MCP server as `attached_server` under `mode`.
    pub fn decide_for_attached_server_with_mode(
        self,
        tool: &Value,
        attached_server: &str,
        mode: ServerMatchMode,
    ) -> std::result::Result<(), &'static str> {
        let correlated = correlate_tool_call(tool, &[], Some(attached_server));
        let own = is_own_stateengine_mcp(Some(attached_server), mode, &correlated, &[]);
        self.decide_correlated(&correlated, false, WorkspaceCheck::NotRequired, own)
    }
    pub(super) fn decide_correlated(
        self,
        correlated: &CorrelatedTool,
        targets_truncated: bool,
        workspace: WorkspaceCheck,
        stateengine_mcp: bool,
    ) -> std::result::Result<(), &'static str> {
        self.decide_core(
            &correlated.tool,
            DecisionFlags {
                pre_block: if correlated.conflicting_evidence {
                    PolicyPreBlock::ConflictingEvidence
                } else if targets_truncated {
                    PolicyPreBlock::TargetsTruncated
                } else {
                    PolicyPreBlock::None
                },
                has_raw_command_key: correlated.has_raw_command_key,
            },
            workspace,
            stateengine_mcp,
        )
    }
    /// `stateengine_mcp` is true only for a call verified against the
    /// session's own per-launch server by `is_own_stateengine_mcp`.
    fn decide_core(
        self,
        tool: &Value,
        flags: DecisionFlags,
        workspace: WorkspaceCheck,
        stateengine_mcp: bool,
    ) -> std::result::Result<(), &'static str> {
        use se_config::config_policy::Preset;
        let permissions = match self {
            Self::NeverAsk => return Ok(()),
            Self::Refuse => {
                return Err(
                    "The saved profile requires approval; no approval path is available. This tool call was refused.",
                );
            }
            Self::Preset(permissions) | Self::PresetWithApproval(permissions) => permissions,
        };
        match flags.pre_block {
            PolicyPreBlock::None => {}
            PolicyPreBlock::ConflictingEvidence => {
                return Err(
                    "Tool call metadata conflicted across protocol updates; refusing automatic approval.",
                );
            }
            PolicyPreBlock::TargetsTruncated => {
                return Err(TRUNCATED_TARGETS_REFUSAL);
            }
        }
        let kind = tool.get("kind").and_then(Value::as_str).unwrap_or("other");
        if matches!(kind, "other" | "execute")
            && !flags.has_raw_command_key
            && !describe::has_raw_command_key(tool)
            && stateengine_mcp
        {
            return Ok(());
        }
        match (permissions.preset, kind) {
            (Preset::Locked | Preset::Default | Preset::Full, "read" | "search" | "think") => {
                Ok(())
            }
            (Preset::Locked, _) => Err(
                "The locked preset allows reading and searching only; this tool call was refused.",
            ),
            (Preset::Default | Preset::Full, "fetch") if !permissions.network => {
                Err("Network is off for this profile; this tool call was refused.")
            }
            (Preset::Default, "edit" | "delete" | "move")
                if workspace != WorkspaceCheck::Contained =>
            {
                Err(
                    "This file change targets a path outside the project workspace (or omits a verifiable path); the default preset requires Owner approval.",
                )
            }
            (Preset::Default | Preset::Full, "fetch" | "edit" | "delete" | "move" | "execute")
            | (Preset::Full, _) => Ok(()),
            (Preset::Default, _) => {
                Err("The default preset does not allow this kind of tool call; it was refused.")
            }
        }
    }
    /// Surface at launch and in status; protocol permissions are not containment.
    pub fn notice(self) -> &'static str {
        match self {
            Self::NeverAsk => {
                "StateEngine adds no execution sandbox. The selected harness owns permissions and sandboxing. The saved never-ask profile allows its protocol permission requests."
            }
            Self::Refuse => {
                "StateEngine adds no execution sandbox. The selected harness owns permissions and sandboxing. Protocol permission requests are refused because this headless session cannot collect approval."
            }
            Self::Preset(_) | Self::PresetWithApproval(_) => {
                "StateEngine adds no execution sandbox or shell network firewall. When the harness asks permission under default, file edits/deletes/moves are checked against the project workspace (outside paths pause for Owner approval); harnesses that do not ask and shell commands are not OS-confined."
            }
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct PermissionRefusal {
    pub request: u64,
    pub reason: String,
}
#[derive(Clone, Serialize)]
pub struct PermissionView {
    pub request: u64,
    pub tool: Value,
    pub options: Vec<ApprovalOption>,
    pub response_uncertain: bool,
}
#[derive(Clone, Copy, Default)]
enum PolicyPreBlock {
    #[default]
    None,
    ConflictingEvidence,
    TargetsTruncated,
}

#[derive(Clone, Copy, Default)]
struct DecisionFlags {
    pre_block: PolicyPreBlock,
    has_raw_command_key: bool,
}

pub(super) struct Permission {
    pub id: Value,
    pub view: PermissionView,
    pub correlated: CorrelatedTool,
    pub targets_truncated: bool,
    pub prioritized_targets: Vec<String>,
    pub tool_call_id: Option<String>,
    /// Verified against the session's own per-launch StateEngine MCP server.
    pub stateengine_mcp: bool,
    pub policy_reason: Option<&'static str>,
    pub requested_at_us: i64,
    sent: SentRequest,
    /// The call as this request and the updates before it describe it.
    facts: CallFacts,
    /// What the Owner sees, built once when the request parks.
    owner_view: Option<ApprovalSummary>,
}
impl Permission {
    pub fn parse(number: u64, id: Value, params: &Value) -> Result<Self> {
        // Omit only explicit large edit-body text strings; every target, patch,
        // command, _meta, extra parameter, and unknown field stays whole so
        // oversized permission evidence fails closed at the 64 KiB bound.
        let sent = params
            .get("toolCall")
            .filter(|v| v.is_object())
            .ok_or_else(|| failure("ACP permission", "original tool call is absent"))?;
        let tool = super::turn::bounded_permission_tool(sent);
        let facts = CallFacts::of(sent);
        let sent = SentRequest::new(params, sent, &tool);
        let mut checked = params.clone();
        if let Some(obj) = checked.as_object_mut() {
            obj.insert("toolCall".into(), tool.clone());
        }
        let encoded = serde_json::to_vec(&checked)
            .map_err(|_| failure("ACP permission", "invalid request"))?;
        if encoded.len() > 64 * 1024 {
            return Err(failure(
                "ACP permission",
                "request exceeds 64 KiB; no truncated choice accepted",
            ));
        }
        let options = options::parse(params)?;
        let requested_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0);
        Ok(Self {
            id,
            correlated: CorrelatedTool::from_uncorrelated(tool.clone()),
            targets_truncated: false,
            prioritized_targets: Vec::new(),
            view: PermissionView {
                request: number,
                tool,
                options,
                response_uncertain: false,
            },
            tool_call_id: None,
            stateengine_mcp: false,
            policy_reason: None,
            requested_at_us,
            sent,
            facts,
            owner_view: None,
        })
    }
    /// Read this request together with what `turn` knows about its call.
    pub(super) fn correlate(&mut self, turn: &Turn, own: Option<&str>, mode: ServerMatchMode) {
        let tool = &self.view.tool;
        let id = tool.get("toolCallId").and_then(Value::as_str);
        let mut known = id.map(|id| turn.known_call(id)).unwrap_or_default();
        self.correlated = correlate_tool_call(tool, &turn.tools, own);
        self.correlated.dispute(&self.facts, &known, &turn.tools);
        self.stateengine_mcp = is_own_stateengine_mcp(own, mode, &self.correlated, &turn.tools);
        known.learn(&self.facts);
        self.facts = known;
    }
    /// Places in the shown request that `update` for the same call changes.
    pub(super) fn changed_by(&self, update: &CallFacts) -> Vec<&'static str> {
        self.facts.changed_by(update)
    }
    fn only(&self, kind: ApprovalOptionKind) -> Option<&ApprovalOption> {
        options::only(&self.view.options, kind)
    }
    fn offers(&self, kind: ApprovalOptionKind) -> bool {
        self.view.options.iter().any(|option| option.kind == kind)
    }
    pub fn should_park_for_owner(
        &mut self,
        policy: PermissionPolicy,
        workspace: WorkspaceCheck,
    ) -> bool {
        if self.targets_truncated
            || !matches!(policy, PermissionPolicy::PresetWithApproval(_))
            || !self.offers(ApprovalOptionKind::AllowOnce)
        {
            return false;
        }
        let reason = match policy.decide_correlated(
            &self.correlated,
            self.targets_truncated,
            workspace,
            self.stateengine_mcp,
        ) {
            Ok(()) if self.only(ApprovalOptionKind::AllowOnce).is_some() => return false,
            Ok(()) => SEVERAL_APPROVALS,
            Err(reason) => reason,
        };
        self.policy_reason = Some(reason);
        self.owner_view = Some(self.present(workspace));
        self.sent.release();
        true
    }
    pub fn automatic_with_workspace(
        &self,
        policy: PermissionPolicy,
        workspace: WorkspaceCheck,
    ) -> (Value, Option<&'static str>) {
        // The answer covers this one call. A persistent one would change the
        // harness's own future policy, so it is not chosen either way.
        let (option, reason) = match policy.decide_correlated(
            &self.correlated,
            self.targets_truncated,
            workspace,
            self.stateengine_mcp,
        ) {
            Ok(()) => {
                let option = self.only(ApprovalOptionKind::AllowOnce);
                (option, option.is_none().then(|| self.why_not_allowed()))
            }
            Err(reason) => (self.only(ApprovalOptionKind::RejectOnce), Some(reason)),
        };
        (
            option.map_or_else(cancelled, |option| selected(&option.id)),
            reason,
        )
    }
    fn why_not_allowed(&self) -> &'static str {
        if self.offers(ApprovalOptionKind::AllowOnce) {
            "The harness offered several one-time approvals and this profile asks no Owner to pick one; this tool call was refused."
        } else if self.offers(ApprovalOptionKind::AllowAlways) {
            "The harness offered only a persistent allow, which would change its own future policy; this tool call was refused. Set the harness's native permission level instead."
        } else {
            "The harness offered no allow option; this tool call was refused."
        }
    }
    pub fn select(&mut self, option: Option<&str>) -> Result<Value> {
        if self.view.response_uncertain {
            return Err(failure(
                "ACP permission",
                "original response remains uncertain; do not replay",
            ));
        }
        let response = match option {
            Some(option) if self.view.options.iter().any(|v| v.id == option) => selected(option),
            Some(_) => {
                return Err(failure(
                    "ACP permission",
                    "choice is not an original offered option",
                ));
            }
            None => cancelled(),
        };
        self.view.response_uncertain = true;
        Ok(response)
    }
    /// The offered option that carries the Owner's decision; `None` cancels.
    pub(super) fn answer(&self, answer: &ApprovalAnswer<'_>) -> Result<Option<&ApprovalOption>> {
        let shown = self.owner_view.as_ref();
        options::answer(
            &self.view.options,
            shown.map_or(&[][..], |view| view.request.options.as_slice()),
            answer.decision,
            answer.option_id,
        )
    }
    pub fn tool_label(&self) -> String {
        describe::tool_label(&self.correlated.tool)
    }
    pub fn summary(&self) -> ApprovalSummary {
        self.owner_view
            .clone()
            .unwrap_or_else(|| self.present(WorkspaceCheck::NotRequired))
    }
    fn present(&self, workspace: WorkspaceCheck) -> ApprovalSummary {
        let sent = self.sent.whole_tool(&self.correlated);
        Asked {
            tool: &sent,
            policy_reason: self.policy_reason,
            prioritized: &self.prioritized_targets,
            // Without a workspace check these only order the summary.
            flagged: match workspace {
                WorkspaceCheck::OutsideOrUnverified => &self.prioritized_targets,
                WorkspaceCheck::NotRequired | WorkspaceCheck::Contained => &[],
            },
            unsent: missing_action(&sent),
            call: CallNotes {
                options: &self.view.options,
                disputed: &self.correlated.disputed,
                borrowed: &self.correlated.borrowed,
            },
        }
        .describe(&self.correlated.tool)
    }
    /// Combine the policy reason with a sanitized, bounded summary of the
    /// refused command or tool so operators see what was refused.
    pub fn describe_refusal(&self, reason: &str) -> String {
        match describe::describe_refused_tool_prioritized(
            &self.correlated.tool,
            &self.prioritized_targets,
        ) {
            Some(detail) => format!("{reason} {detail}"),
            None => reason.to_owned(),
        }
    }
    /// Sanitized, bounded audit summary of an Owner-approved tool call.
    pub fn describe_approval(&self, option: &ApprovalOption) -> String {
        let approved = describe::describe_approved_tool_prioritized(
            &self.correlated.tool,
            &self.prioritized_targets,
        );
        if self.only(ApprovalOptionKind::AllowOnce).is_some() {
            return approved;
        }
        let name = sanitize_summary(&option.name);
        format!("{approved} Picked option: {name}")
    }
}
/// Pointer to the tool's input when nothing in the request says what the call
/// would do: IDs, a kind, `_meta` and the harness's own labels alone do not.
fn missing_action(tool: &Value) -> Option<&'static str> {
    ["rawInput", "locations", "content"]
        .iter()
        .all(|key| tool.get(key).is_none_or(coverage::says_nothing))
        .then_some("/raw_input")
}
fn bounded(value: &Value, field: &str, cap: usize) -> Result<String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && v.len() <= cap)
        .map(str::to_owned)
        .ok_or_else(|| failure("ACP permission", "bounded option fields required"))
}
fn selected(id: &str) -> Value {
    json!({"outcome":{"outcome":"selected","optionId":id}})
}
fn cancelled() -> Value {
    json!({"outcome":{"outcome":"cancelled"}})
}

// StateEngine authorizes its own MCP tools inside `se-core`, so they pass every
// preset. Each launch attaches that server as a fresh `stateengine_<8hex>`; only
// adapter-written evidence naming it counts, never a decoy `stateengine` server,
// and model-supplied `rawInput` is read only for `call_mcp_tool`.
const SERVER_PREFIX: &str = "stateengine_";
pub(super) const QUALIFIERS: [(&str, &str); 5] = [
    ("mcp__", "__"),
    ("mcp_", "_"),
    ("", "/"),
    ("", ":"),
    ("", "."),
];

pub(crate) fn per_launch_server_name() -> String {
    let suffix = uuid::Uuid::new_v4().as_u128() as u32;
    format!("{SERVER_PREFIX}{suffix:08x}")
}

/// The per-launch server StateEngine attached in `session/new` or `session/load`.
pub(super) fn attached_stateengine_server(mcp_servers: &[Value]) -> Option<String> {
    mcp_servers
        .iter()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .find(|name| is_per_launch(name))
        .map(str::to_owned)
}

/// Whether a correlated request calls this session's own StateEngine MCP
/// server; false whenever no per-launch server is attached or any signal disagrees.
pub(super) fn is_own_stateengine_mcp(
    own: Option<&str>,
    mode: ServerMatchMode,
    correlated: &CorrelatedTool,
    prior_tools: &[Value],
) -> bool {
    let Some(own) = own.filter(|own| {
        is_per_launch(own)
            && !correlated.prior_non_stateengine_mcp
            && !correlated.conflicting_evidence
            && !correlated.has_raw_command_key
    }) else {
        return false;
    };
    let tool = &correlated.tool;
    let Some(obj) = tool.as_object() else {
        return false;
    };
    let kind_other = tool.get("kind").and_then(Value::as_str).unwrap_or("other") == "other";
    let meta_verdict = meta_mcp_verdict(obj, Some(own));
    let frame_claim = frame_label_claim(obj, Some(own));
    let label_verdict = match frame_claim {
        Some(FrameLabel::Conflict) | Some(FrameLabel::Agreed(LabelClaim::ForeignMcp)) => {
            Some(false)
        }
        Some(FrameLabel::Agreed(LabelClaim::OwnServer)) => Some(kind_other),
        Some(FrameLabel::Agreed(LabelClaim::Dispatcher | LabelClaim::Other)) | None => None,
    };
    let dispatcher_verdict = if matches!(
        frame_claim,
        Some(FrameLabel::Agreed(LabelClaim::Dispatcher))
    ) {
        Some(
            match tool
                .get("rawInput")
                .and_then(Value::as_object)
                .map(call_mcp_tool_target)
            {
                Some(DispatcherTarget::Target(server, name)) => {
                    names_own_dispatcher_server(server, own, mode) && is_bare_stateengine_tool(name)
                }
                Some(DispatcherTarget::Absent | DispatcherTarget::Conflict) | None => false,
            },
        )
    } else {
        None
    };
    if meta_verdict == Some(false)
        || label_verdict == Some(false)
        || dispatcher_verdict == Some(false)
    {
        return false;
    }
    match mode {
        ServerMatchMode::CopilotOpeningOnly => {
            kind_other && opening_update_names_own_server(own, tool, prior_tools)
        }
        ServerMatchMode::Exact | ServerMatchMode::AntigravityDispatcherSuffix => {
            meta_verdict == Some(true)
                || label_verdict == Some(true)
                || dispatcher_verdict == Some(true)
                || (kind_other && opening_update_names_own_server(own, tool, prior_tools))
        }
    }
}

/// What a single tool `title` or `name` claims about MCP identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LabelClaim {
    /// Qualified by this session's own per-launch server name.
    OwnServer,
    /// The `call_mcp_tool` dispatcher; target server comes from `rawInput`.
    Dispatcher,
    /// Decoy `"stateengine"` or any foreign qualified MCP server.
    ForeignMcp,
    Other,
}

pub(crate) fn label_claim(raw: &str, own: Option<&str>) -> LabelClaim {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("call_mcp_tool") {
        LabelClaim::Dispatcher
    } else if own.is_some_and(|own| is_qualified_by(raw, own)) {
        LabelClaim::OwnServer
    } else if is_qualified_by(raw, "stateengine") || is_foreign_qualified_mcp(raw) {
        LabelClaim::ForeignMcp
    } else {
        LabelClaim::Other
    }
}

/// Adapter-written `_meta` identity: `Some(true)` names exact `own`, `Some(false)`
/// names any other server (or mixed `_meta` entries disagree), and `None` carries
/// no MCP metadata.
pub(crate) fn meta_mcp_verdict(
    obj: &serde_json::Map<String, Value>,
    own: Option<&str>,
) -> Option<bool> {
    let meta = obj.get("_meta").and_then(Value::as_object)?;
    let verdict = |mcp: Option<&Value>| {
        mcp?.as_object()
            .and_then(|mcp| meta_server_verdict(mcp, own))
    };
    let verdicts = [
        verdict(meta.get("mcp")),
        verdict(meta.get("gemini-cli").and_then(|g| g.get("mcp"))),
        meta.get("claudeCode")
            .and_then(|cc| cc.get("toolName"))
            .and_then(Value::as_str)
            .map(|tool_name| own.is_some_and(|own| is_qualified_by(tool_name, own))),
    ];
    if verdicts.into_iter().any(|v| v == Some(false)) {
        return Some(false);
    }
    verdicts
        .into_iter()
        .any(|v| v == Some(true))
        .then_some(true)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DispatcherTarget<'a> {
    Absent,
    Target(&'a str, &'a str),
    Conflict,
}

pub(crate) fn call_mcp_tool_target(raw: &serde_json::Map<String, Value>) -> DispatcherTarget<'_> {
    match (
        agreed_alias(raw, "ServerName", "server_name"),
        agreed_alias(raw, "ToolName", "tool_name"),
    ) {
        (None, None) => DispatcherTarget::Absent,
        (Some(Some(server)), Some(Some(tool))) => DispatcherTarget::Target(server, tool),
        (Some(None), _) | (_, Some(None)) | (Some(Some(_)), None) | (None, Some(Some(_))) => {
            DispatcherTarget::Conflict
        }
    }
}

fn meta_server_verdict(obj: &serde_json::Map<String, Value>, own: Option<&str>) -> Option<bool> {
    let server = agreed_alias(obj, "server", "server_name")?;
    let Some(own) = own.filter(|own| server == Some(*own)) else {
        return Some(false);
    };
    Some(agreed_alias(obj, "tool", "tool_name").is_none_or(|tool| {
        tool.is_some_and(|s| is_bare_stateengine_tool(s) || is_qualified_by(s, own))
    }))
}

/// Copilot titles the opening `tool_call` update `"<server>-<tool>"` and its
/// permission request with only the tool's display name.
fn opening_update_names_own_server(own: &str, tool: &Value, prior_tools: &[Value]) -> bool {
    let id = tool
        .get("toolCallId")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty());
    prior_tools.iter().any(|entry| {
        id.is_some()
            && entry.get("toolCallId").and_then(Value::as_str) == id
            && entry.get("sessionUpdate").and_then(Value::as_str) == Some("tool_call")
            && entry.get("kind").and_then(Value::as_str).unwrap_or("other") == "other"
            && !describe::has_raw_command_key(entry)
            && entry
                .get("title")
                .and_then(Value::as_str)
                .and_then(|title| title.trim().strip_prefix(own)?.strip_prefix('-'))
                .is_some_and(is_bare_stateengine_tool)
    })
}

/// `mcp__S__tool`, `mcp_S_tool`, `S/tool`, `S:tool` or `S.tool` for server `S`.
fn is_qualified_by(raw: &str, server: &str) -> bool {
    let raw = raw.trim();
    QUALIFIERS
        .into_iter()
        .filter_map(|(lead, sep)| {
            raw.strip_prefix(lead)?
                .strip_prefix(server)?
                .strip_prefix(sep)
        })
        .any(|rest| is_bare_stateengine_tool(rest.trim_start()))
}

/// Exact attached server match, plus Antigravity's verified `_<8hex>` suffix
/// only for configured Antigravity `call_mcp_tool` dispatches.
fn names_own_dispatcher_server(raw: &str, own: &str, mode: ServerMatchMode) -> bool {
    match mode {
        ServerMatchMode::Exact | ServerMatchMode::CopilotOpeningOnly => raw == own,
        ServerMatchMode::AntigravityDispatcherSuffix => raw
            .strip_prefix(own)
            .is_some_and(|rest| rest.is_empty() || rest.strip_prefix('_').is_some_and(is_hex8)),
    }
}

fn is_per_launch(name: &str) -> bool {
    name.strip_prefix(SERVER_PREFIX).is_some_and(is_hex8)
}

fn is_hex8(raw: &str) -> bool {
    raw.len() == 8 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn is_bare_stateengine_tool(raw: &str) -> bool {
    let candidate = raw.trim();
    candidate.len() > SERVER_PREFIX.len()
        && candidate.starts_with(SERVER_PREFIX)
        && candidate
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
