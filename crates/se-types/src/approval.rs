//! What waits for the Owner, and how the Owner answers it, in the one shape
//! the local queue and a paired machine's queue share.
use crate::{Result, SeError, terminal};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

/// What a form's fields were answered with.
pub type FormResponse = Map<String, Value>;

/// Serialized size limit of one `form_response`.
const MAX_FORM_RESPONSE_BYTES: usize = 32 * 1024;
/// An option ID as listed: 512 bytes, each perhaps written as an escape.
const MAX_OPTION_ID_BYTES: usize = 4096;
const MAX_REASON_BYTES: usize = 512;

/// Whether `target` has the one form an approval ID takes: `apr_` and 16
/// lowercase hexadecimal digits.
pub fn is_exact_approval_id(target: &str) -> bool {
    target
        .strip_prefix("apr_")
        .is_some_and(|digits| digits.len() == 16 && crate::is_lower_hex(digits))
}

/// Bounds shared by every way an answer arrives.
pub fn validate_approval_answer(
    reason: Option<&str>,
    option_id: Option<&str>,
    form_response: Option<&FormResponse>,
) -> Result<()> {
    if reason.is_some_and(|reason| {
        reason.len() > MAX_REASON_BYTES || reason.chars().any(char::is_control)
    }) {
        return Err(SeError::invalid(
            "approval reason",
            "at most 512 bytes without control characters",
        ));
    }
    if option_id.is_some_and(|option| {
        option.is_empty()
            || option.len() > MAX_OPTION_ID_BYTES
            || option.chars().any(char::is_control)
    }) {
        return Err(SeError::invalid(
            "approval option",
            "the `id` of one of the request's `options`, exactly as listed",
        ));
    }
    let Some(response) = form_response else {
        return Ok(());
    };
    let bytes = serde_json::to_vec(response)
        .map_err(|_| SeError::invalid("form_response", "a JSON object"))?;
    if bytes.len() > MAX_FORM_RESPONSE_BYTES {
        return Err(SeError::invalid(
            "form_response",
            "a JSON object of at most 32 KiB",
        ));
    }
    Ok(())
}

/// A tool request as its harness sent it, with credentials replaced by
/// `[REDACTED]` and terminal controls escaped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RedactedToolRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The working folder the request names; absent when it names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Why the saved permission profile paused this call for the Owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_reason: Option<String>,
    /// Paths the workspace check flagged as outside the workspace or not verifiable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prioritized_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locations: Option<Value>,
    /// The tool's complete input object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_input: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Value>,
    /// The answers the harness offers; empty for one that takes only a yes or a no.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<ApprovalOption>,
    /// Every other field of the request, under its original name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
    /// Whether any credential-shaped value was replaced.
    #[serde(default)]
    pub redacted: bool,
    /// JSON pointers into this request to every value or name with a replaced
    /// part, sorted. A parent stands for all it holds when they are too many.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_paths: Vec<String>,
    /// Whether any value or name held terminal controls, now escaped as visible
    /// text. The same text sent literally leaves this false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminal_escaped: bool,
    /// JSON pointers to the fields the request itself left empty, shown here
    /// from the harness's latest update for the same call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from_earlier_update: Vec<String>,
    /// Everything shortened, left out or disputed; empty when the request is complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted: Vec<RequestOmission>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestOmission {
    /// JSON pointer into the request, or `*` for the omissions past the list's own limit.
    pub field: String,
    /// Bytes left out; absent when the harness itself did not send the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Set when nothing was cut and the field is unreliable for another reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<OmissionReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OmissionReason {
    /// An earlier update for the same call says something else. The request's
    /// own value is shown; the other one is in `metadata` as `earlier.<field>`.
    EarlierUpdateDiffers,
}

/// One answer a harness offers for its request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalOption {
    /// Names this answer in a decision.
    pub id: String,
    pub name: String,
    pub kind: ApprovalOptionKind,
}

/// What an offered answer does, and for how long.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOptionKind {
    AllowOnce,
    /// Also changes what the harness asks about from then on.
    AllowAlways,
    RejectOnce,
    /// Also changes what the harness asks about from then on.
    RejectAlways,
}

/// How long a yes lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantScope {
    /// This one request.
    Once,
    /// Every call until the agent's current turn ends.
    Turn,
}

/// What a yes hands over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantKind {
    ToolCall,
    Permissions,
    /// Nothing is granted: the agent asks for answers to a form.
    ElicitationForm,
}

/// What approving a request grants, and for how long.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalGrant {
    pub kind: ApprovalGrantKind,
    pub scope: ApprovalGrantScope,
}

impl ApprovalGrant {
    pub const ONE_CALL: Self = Self {
        kind: ApprovalGrantKind::ToolCall,
        scope: ApprovalGrantScope::Once,
    };
    pub const PERMISSIONS_FOR_TURN: Self = Self {
        kind: ApprovalGrantKind::Permissions,
        scope: ApprovalGrantScope::Turn,
    };
    pub const FORM: Self = Self {
        kind: ApprovalGrantKind::ElicitationForm,
        scope: ApprovalGrantScope::Once,
    };
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PendingApprovalView {
    pub approval_id: String,
    pub project_id: crate::ProjectId,
    pub agent_id: crate::AgentId,
    pub agent_name: String,
    pub provider: crate::Provider,
    pub tool: String,
    pub summary: String,
    /// True only when `summary` shows every non-empty field of the request whole.
    #[serde(default)]
    pub summary_complete: bool,
    /// The full redacted request. Only the approval list carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RedactedToolRequest>,
    /// True only when `request` is present and nothing in it was shortened.
    #[serde(default)]
    pub request_complete: bool,
    /// What a yes grants and for how long; absent only from hosts that predate it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<ApprovalGrant>,
    pub requested_at: String,
    pub requested_at_us: i64,
}

impl PendingApprovalView {
    /// This approval without its request, for replies that carry many rows.
    pub fn compact(&self) -> Self {
        Self {
            approval_id: self.approval_id.clone(),
            project_id: self.project_id.clone(),
            agent_id: self.agent_id.clone(),
            agent_name: self.agent_name.clone(),
            provider: self.provider,
            tool: self.tool.clone(),
            summary: self.summary.clone(),
            summary_complete: self.summary_complete,
            request: None,
            request_complete: false,
            grant: self.grant,
            requested_at: self.requested_at.clone(),
            requested_at_us: self.requested_at_us,
        }
    }

    /// Escape terminal controls in everything another machine wrote. Text that
    /// machine escaped itself does not change.
    pub fn escape_untrusted(&mut self) {
        for text in [
            &mut self.agent_name,
            &mut self.tool,
            &mut self.summary,
            &mut self.requested_at,
        ] {
            *text = terminal::line(text).into_owned();
        }
        if let Some(request) = &mut self.request {
            request.escape_untrusted();
        }
    }
}

impl RedactedToolRequest {
    /// Labels, names and pointers are read as one line, so a line break or a
    /// joiner in one is escaped too. Prose and values keep theirs. Every field
    /// is named here, so a new one cannot go unescaped unnoticed.
    fn escape_untrusted(&mut self) {
        let Self {
            title,
            kind,
            name,
            cwd,
            policy_reason,
            prioritized_targets,
            locations,
            raw_input,
            content,
            options,
            metadata,
            redacted: _,
            redacted_paths,
            terminal_escaped: changed,
            from_earlier_update,
            omitted,
        } = self;
        let offered = options.iter_mut().flat_map(|option| {
            let ApprovalOption { id, name, kind: _ } = option;
            [id, name]
        });
        let gaps = omitted.iter_mut().map(|gap| {
            let RequestOmission {
                field,
                bytes: _,
                reason: _,
            } = gap;
            field
        });
        let lines = [title, kind, name, cwd]
            .into_iter()
            .flatten()
            .chain(offered)
            .chain(redacted_paths)
            .chain(from_earlier_update)
            .chain(gaps);
        for text in lines {
            escape(text, terminal::line, changed);
        }
        for text in policy_reason.iter_mut().chain(prioritized_targets) {
            escape(text, terminal::text, changed);
        }
        for value in [locations, raw_input, content].into_iter().flatten() {
            escape_value(value, changed);
        }
        *metadata = escape_fields(std::mem::take(metadata), changed);
    }
}

fn escape(text: &mut String, shown: fn(&str) -> Cow<'_, str>, changed: &mut bool) {
    let clean = shown(text);
    if clean != text.as_str() {
        *text = clean.into_owned();
        *changed = true;
    }
}

fn escape_value(value: &mut Value, changed: &mut bool) {
    match value {
        Value::String(text) => escape(text, terminal::text, changed),
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| escape_value(item, changed)),
        Value::Object(fields) => *fields = escape_fields(std::mem::take(fields), changed),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Names need it too: a form's fields and a tool's arguments are shown by name.
fn escape_fields<M>(fields: M, changed: &mut bool) -> M
where
    M: IntoIterator<Item = (String, Value)> + FromIterator<(String, Value)>,
{
    let mut taken = BTreeSet::new();
    let escaped = fields.into_iter().map(|(mut name, mut value)| {
        escape(&mut name, terminal::line, changed);
        escape_value(&mut value, changed);
        // Two names can read the same once escaped; both stay.
        while taken.contains(&name) {
            name.push('+');
        }
        taken.insert(name.clone());
        (name, value)
    });
    escaped.collect()
}
