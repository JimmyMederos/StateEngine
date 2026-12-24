//! Unified ACP tool-call correlation shared by permission policy and Owner display.
use super::permission::{
    DispatcherTarget, LabelClaim, call_mcp_tool_target, is_bare_stateengine_tool, label_claim,
    meta_mcp_verdict,
};
use crate::tool_capture::{
    coverage::is_empty,
    summary::{has_raw_command_key, has_raw_command_key_map, raw_command_entry},
    workspace_targets::{TargetInspection, inspect_target_paths, inspect_target_paths_chain},
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The fields that say what a call is and does, with the place of each in the
/// request the Owner reads.
const CALL_FIELDS: [(&str, &str); 6] = [
    ("kind", "/kind"),
    ("title", "/title"),
    ("name", "/name"),
    ("rawInput", "/raw_input"),
    ("locations", "/locations"),
    ("content", "/content"),
];
const META_FIELD: (&str, &str) = ("_meta", "/metadata/_meta");
/// What a field that is sent empty holds.
const BLANK: [u8; 32] = [0; 32];

/// What frames said about one call, field by field. Digests keep every value
/// comparable, also text too long to retain. A field that is empty or only
/// spaces says nothing; `{"command": ""}` is not empty.
#[derive(Clone, Debug, Default)]
pub(crate) struct CallFacts([Option<[u8; 32]>; CALL_FIELDS.len()]);

impl CallFacts {
    pub(super) fn of(frame: &Value) -> Self {
        Self(CALL_FIELDS.map(|(key, _)| match frame.get(key)? {
            Value::Null => None,
            value if is_empty(value) => Some(BLANK),
            // Quoted as JSON, so the label "42" is never the number 42.
            Value::String(label) if matches!(key, "kind" | "title" | "name") => {
                Some(Sha256::digest(Value::from(label.trim()).to_string()).into())
            }
            value => Some(Sha256::digest(value.to_string()).into()),
        }))
    }

    /// Take over what a later frame says. An empty field says nothing new.
    pub(super) fn learn(&mut self, later: &Self) {
        for (known, said) in self.0.iter_mut().zip(later.0) {
            if said.is_some_and(|said| said != BLANK) {
                *known = said;
            }
        }
    }

    /// Fields where both say something, and not the same.
    fn disputes(&self, other: &Self) -> Vec<&'static str> {
        let says = |fact: Option<[u8; 32]>| fact.filter(|fact| *fact != BLANK);
        self.places(other, |own, other| {
            says(own).zip(says(other)).is_some_and(|(a, b)| a != b)
        })
    }

    /// Fields that `update` sets to anything but what this holds.
    pub(super) fn changed_by(&self, update: &Self) -> Vec<&'static str> {
        self.places(update, |held, set| {
            set.is_some_and(|set| set != held.unwrap_or(BLANK))
        })
    }

    fn places(
        &self,
        other: &Self,
        differ: impl Fn(Option<[u8; 32]>, Option<[u8; 32]>) -> bool,
    ) -> Vec<&'static str> {
        let pairs = self.0.iter().zip(&other.0).zip(CALL_FIELDS);
        pairs
            .filter(|((own, other), _)| differ(**own, **other))
            .map(|(_, (_, place))| place)
            .collect()
    }
}

/// Unified correlated tool evidence shared by ACP permission policy and
/// Owner approval/refusal summaries.
#[derive(Clone, Debug)]
pub(crate) struct CorrelatedTool {
    pub(crate) tool: Value,
    /// True when the permission request and/or matching prior tool updates
    /// disagreed on security-relevant metadata (`kind`, MCP identity, or
    /// `call_mcp_tool` target). Fails closed under every non-`NeverAsk` policy.
    pub(crate) conflicting_evidence: bool,
    /// True when the request or any matching prior update carried a
    /// shell-command key in `rawInput`.
    pub(crate) has_raw_command_key: bool,
    /// True when any matching prior update carried `_meta` explicitly
    /// identifying an MCP server or tool other than the session's own.
    pub(crate) prior_non_stateengine_mcp: bool,
    /// The latest `locations` and `content` from earlier updates that this
    /// request does not repeat. Shown to the Owner; never read by the policy.
    pub(crate) earlier: Map<String, Value>,
    /// Places in the Owner's request that the request itself left empty.
    pub(super) borrowed: Vec<&'static str>,
    /// Places where an earlier update says something else than the request.
    pub(super) disputed: Vec<&'static str>,
    /// Those other values, as `earlier.<field>`.
    disputing: Map<String, Value>,
    /// Fields whose frames conflict for the policy.
    conflicts: Vec<&'static str>,
}

impl CorrelatedTool {
    pub(crate) fn from_uncorrelated(tool: Value) -> Self {
        let has_raw_command_key = has_raw_command_key(&tool);
        Self {
            tool,
            conflicting_evidence: false,
            has_raw_command_key,
            prior_non_stateengine_mcp: false,
            earlier: Map::new(),
            borrowed: Vec::new(),
            disputed: Vec::new(),
            disputing: Map::new(),
            conflicts: Vec::new(),
        }
    }

    /// Note where the call, as `known` before this request, says something else
    /// than the request does in `own`. What the request says always stays; the
    /// other value is kept beside it.
    pub(super) fn dispute(&mut self, own: &CallFacts, known: &CallFacts, prior_tools: &[Value]) {
        let disputed = own.disputes(known);
        let frames = matching_frames(&self.tool, prior_tools);
        let drops_command = self.has_raw_command_key && !has_raw_command_key(&self.tool);
        for (key, place) in CALL_FIELDS.into_iter().chain([META_FIELD]) {
            let shown = self.tool.get(key);
            let said = frames.iter().rev().filter_map(|frame| frame.get(key));
            let mut said = said.filter(|value| !is_empty(value));
            // The latest other value, or the command the request leaves out.
            let other = said.clone().find(|value| {
                Some(*value) != shown
                    && (key != "rawInput" || !drops_command || names_command(value))
            });
            if !disputed.contains(&place) && !(self.conflicts.contains(&key) && other.is_some()) {
                continue;
            }
            self.disputed.push(place);
            if let Some(value) = other.or_else(|| said.next()) {
                self.disputing
                    .insert(format!("earlier.{key}"), value.clone());
            }
        }
    }
}

/// What a permission request carried beyond the shortened tool view the policy
/// reads, kept until the Owner's copy of it is built.
pub(super) struct SentRequest {
    /// The tool call as sent, kept only when the policy's view shortened it.
    unshortened: Option<Value>,
    /// Fields of the request itself beyond the tool call and what its options
    /// are shown with.
    beside_tool: Map<String, Value>,
}

impl SentRequest {
    pub(super) fn new(params: &Value, sent: &Value, view: &Value) -> Self {
        let fields = params.as_object().into_iter().flatten();
        let mut beside_tool: Map<String, Value> = fields
            .filter(|(key, _)| !matches!(key.as_str(), "sessionId" | "toolCall" | "options"))
            .map(|(key, value)| (format!("request.{key}"), value.clone()))
            .collect();
        let options = params.get("options").and_then(Value::as_array);
        for (index, option) in options.into_iter().flatten().enumerate() {
            for (key, value) in option.as_object().into_iter().flatten() {
                if !matches!(key.as_str(), "optionId" | "name" | "kind") {
                    beside_tool.insert(format!("request.options.{index}.{key}"), value.clone());
                }
            }
        }
        Self {
            unshortened: (view != sent).then(|| sent.clone()),
            beside_tool,
        }
    }

    /// Drop the retained copy once the Owner's view exists.
    pub(super) fn release(&mut self) {
        self.unshortened = None;
        self.beside_tool.clear();
    }

    /// The correlated tool with its edit text at full length, plus whatever
    /// only earlier updates or the request itself carried.
    pub(super) fn whole_tool(&self, correlated: &CorrelatedTool) -> Value {
        let mut tool = correlated.tool.clone();
        let Some(fields) = tool.as_object_mut() else {
            return tool;
        };
        let unshortened = self.unshortened.iter().filter_map(Value::as_object);
        for (key, value) in unshortened.flatten() {
            if matches!(key.as_str(), "rawInput" | "content") && !is_empty(value) {
                fields.insert(key.clone(), value.clone());
            }
        }
        for (key, value) in &correlated.earlier {
            fields.insert(key.clone(), value.clone());
        }
        for (key, value) in correlated.disputing.iter().chain(&self.beside_tool) {
            // The tool call may use such a name itself, and what it says stays.
            let mut name = key.clone();
            while fields.contains_key(&name) {
                name.push('+');
            }
            fields.insert(name, value.clone());
        }
        tool
    }
}

/// Inspect workspace targets across a permission request and every matching
/// prior `tool_call` / `tool_call_update` frame in one borrowed pass without
/// cloning `locations`, `content`, or `rawInput` arrays.
pub(crate) fn inspect_correlated_targets(tool: &Value, prior_tools: &[Value]) -> TargetInspection {
    let Some(id) = tool.as_object().and_then(exact_tool_call_id) else {
        return inspect_target_paths(tool);
    };
    let matching = prior_tools
        .iter()
        .filter(|entry| entry.as_object().and_then(exact_tool_call_id) == Some(id));
    inspect_target_paths_chain(matching.chain(std::iter::once(tool)))
}

/// Correlate a `session/request_permission` `toolCall` (including minimal
/// `{ toolCallId }` frames) with matching prior `tool_call` / `tool_call_update`
/// frames into one shared representation for both policy evaluation and Owner
/// display. Uses exact `toolCallId` matching (matching `turn.rs`) and copies
/// `locations`/`content` only when the request omits them. `own` is the
/// session's attached per-launch StateEngine MCP server.
pub(crate) fn correlate_tool_call(
    tool: &Value,
    prior_tools: &[Value],
    own: Option<&str>,
) -> CorrelatedTool {
    let Some(base) = tool.as_object() else {
        return CorrelatedTool::from_uncorrelated(tool.clone());
    };
    let matching = matching_frames(tool, prior_tools);
    let mut merged = base.clone();
    let kind_conflict = reconcile_kind(&mut merged, base, &matching);
    let label_conflict = reconcile_labels(&mut merged, base, &matching, own);
    let (meta_conflict, prior_non_stateengine_mcp) =
        reconcile_meta_mcp(&merged, base, &matching, own);
    let input = reconcile_raw_input(&mut merged, base, &matching);
    let earlier: Map<String, Value> = ["locations", "content"]
        .into_iter()
        .filter(|key| lacks(base, key))
        .filter_map(|key| Some((key.to_owned(), latest(&matching, key)?.clone())))
        .collect();
    let borrowed = CALL_FIELDS
        .into_iter()
        .filter(|(key, _)| lacks(base, key) && !(lacks(&merged, key) && lacks(&earlier, key)))
        .map(|(_, place)| place)
        .collect();
    let conflicts = [
        (kind_conflict, "kind"),
        (label_conflict, "title"),
        (label_conflict, "name"),
        (meta_conflict, META_FIELD.0),
        (input.conflict || input.drops_command, "rawInput"),
    ];
    CorrelatedTool {
        tool: Value::Object(merged),
        conflicting_evidence: kind_conflict || label_conflict || meta_conflict || input.conflict,
        has_raw_command_key: input.has_command,
        prior_non_stateengine_mcp,
        earlier,
        borrowed,
        disputed: Vec::new(),
        disputing: Map::new(),
        conflicts: conflicts
            .into_iter()
            .filter_map(|(conflict, key)| conflict.then_some(key))
            .collect(),
    }
}

/// Earlier frames for the same call, oldest first.
fn matching_frames<'a>(tool: &Value, prior_tools: &'a [Value]) -> Vec<&'a Map<String, Value>> {
    let Some(id) = tool.as_object().and_then(exact_tool_call_id) else {
        return Vec::new();
    };
    let frames = prior_tools.iter().filter_map(Value::as_object);
    frames
        .filter(|frame| exact_tool_call_id(frame) == Some(id))
        .collect()
}

fn lacks(frame: &Map<String, Value>, key: &str) -> bool {
    frame.get(key).is_none_or(is_empty)
}

/// Take over what earlier frames say about a field, only when the request
/// itself says nothing there.
fn fill(merged: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    if lacks(merged, key) {
        merged.insert(key.to_owned(), value.into());
    }
}

/// Whether a `kind`, `title` or `name` was sent as anything but text. Nothing
/// can be concluded from such a label, so the policy never approves by it.
fn is_no_text(frame: &Map<String, Value>, key: &str) -> bool {
    let label = frame.get(key);
    label.is_some_and(|label| !label.is_null() && !label.is_string())
}

fn names_command(input: &Value) -> bool {
    input.as_object().is_some_and(has_raw_command_key_map)
}

/// The last value any frame gave this field.
fn latest<'a>(frames: &[&'a Map<String, Value>], key: &str) -> Option<&'a Value> {
    let mut said = frames.iter().rev().filter_map(|frame| frame.get(key));
    said.find(|value| !is_empty(value))
}

/// Return `None` when neither alias is present, `Some(Some(s))` when present
/// aliases agree on one string, and `Some(None)` on disagreement or non-string.
pub(super) fn agreed_alias<'a>(
    obj: &'a Map<String, Value>,
    a: &str,
    b: &str,
) -> Option<Option<&'a str>> {
    match (obj.get(a), obj.get(b)) {
        (None, None) => None,
        (Some(v), None) | (None, Some(v)) => Some(v.as_str()),
        (Some(va), Some(vb)) => match (va.as_str(), vb.as_str()) {
            (Some(sa), Some(sb)) if sa == sb => Some(Some(sa)),
            _ => Some(None),
        },
    }
}

fn is_mcp_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn frame_is_call_mcp(obj: &Map<String, Value>) -> bool {
    [trimmed_map_str(obj, "title"), trimmed_map_str(obj, "name")]
        .into_iter()
        .flatten()
        .any(|label| label.eq_ignore_ascii_case("call_mcp_tool"))
}

/// True when `raw` (which has already failed own-server matching) is qualified
/// in any of the five supported MCP formats (`mcp__S__tool`, `mcp_S_tool`,
/// `S/tool`, `S:tool`, `S.tool`), including underscored server names and
/// non-StateEngine tool names.
fn has_prefix_delim_ident(raw: &str, prefix: &str, delim: &str) -> bool {
    let Some(rest) = raw.strip_prefix(prefix) else {
        return false;
    };
    if let Some(ws) = rest.find(char::is_whitespace) {
        let Some((before, after)) = rest.get(..ws).zip(rest.get(ws..)) else {
            return false;
        };
        let after = after.trim_start();
        before.strip_suffix(delim).is_some_and(is_mcp_ident)
            && (is_mcp_ident(after) || is_bare_stateengine_tool(after))
    } else {
        is_mcp_ident(rest)
            && rest.len() >= delim.len() + 2
            && rest
                .get(1..rest.len() - 1)
                .is_some_and(|mid| mid.contains(delim))
    }
}

pub(super) fn is_foreign_qualified_mcp(raw: &str) -> bool {
    has_prefix_delim_ident(raw, "mcp__", "__")
        || has_prefix_delim_ident(raw, "mcp_", "_")
        || ['/', ':', '.'].into_iter().any(|sep| {
            raw.split_once(sep).is_some_and(|(server, tool)| {
                is_mcp_ident(server)
                    && (is_mcp_ident(tool) || is_bare_stateengine_tool(tool.trim_start()))
            })
        })
}

fn exact_tool_call_id(obj: &Map<String, Value>) -> Option<&str> {
    obj.get("toolCallId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn trimmed_map_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Reconciled MCP label identity for a single frame's `title` and `name`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FrameLabel {
    Agreed(LabelClaim),
    Conflict,
}

/// Reconcile a frame's `title` and `name` claims, failing closed on intra-frame
/// disagreement except Antigravity's `call_mcp_tool` dispatcher paired with a
/// non-foreign human display title, and on a label that is no text.
pub(crate) fn frame_label_claim(obj: &Map<String, Value>, own: Option<&str>) -> Option<FrameLabel> {
    if is_no_text(obj, "title") || is_no_text(obj, "name") {
        return Some(FrameLabel::Conflict);
    }
    let title = trimmed_map_str(obj, "title").map(|label| label_claim(label, own));
    let name = trimmed_map_str(obj, "name").map(|label| label_claim(label, own));
    match (title, name) {
        (None, None) => None,
        (Some(claim), None) | (None, Some(claim)) => Some(FrameLabel::Agreed(claim)),
        (Some(a), Some(b)) if a == b => Some(FrameLabel::Agreed(a)),
        (Some(LabelClaim::Dispatcher), Some(LabelClaim::Other))
        | (Some(LabelClaim::Other), Some(LabelClaim::Dispatcher)) => {
            Some(FrameLabel::Agreed(LabelClaim::Dispatcher))
        }
        (Some(_), Some(_)) => Some(FrameLabel::Conflict),
    }
}

fn reconcile_kind(
    merged: &mut Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
) -> bool {
    let mut single: Option<&str> = None;
    let mut conflict = false;
    for obj in std::iter::once(base).chain(matching.iter().copied()) {
        conflict |= is_no_text(obj, "kind");
        if let Some(k) = trimmed_map_str(obj, "kind") {
            match single {
                None => single = Some(k),
                Some(prev) if prev != k => conflict = true,
                Some(_) => {}
            }
        }
    }
    if !conflict && let Some(k) = single {
        fill(merged, "kind", k);
    }
    conflict
}

fn reconcile_labels(
    merged: &mut Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
    own: Option<&str>,
) -> bool {
    let base_claim = match frame_label_claim(base, own) {
        Some(FrameLabel::Conflict) => return true,
        Some(FrameLabel::Agreed(claim)) => Some(claim),
        None => None,
    };
    let mut agreed = base_claim;
    for frame in matching
        .iter()
        .filter_map(|obj| frame_label_claim(obj, own))
    {
        let FrameLabel::Agreed(claim) = frame else {
            return true;
        };
        match agreed {
            None => agreed = Some(claim),
            Some(prev) if prev != claim => return true,
            Some(_) => {}
        }
    }
    // Never copy missing sibling fields when the request already carries an explicit label.
    if base_claim.is_some() {
        return false;
    }
    // Bare request (no title/name): fill from prior frames. If the frames
    // claimed an MCP identity, require agreement on the MCP label; otherwise
    // allow refined non-MCP titles (e.g., "Read" -> "Read src/lib.rs") for display.
    if agreed.is_some_and(|claim| claim != LabelClaim::Other) {
        let mut mcp_label: Option<&str> = None;
        for obj in matching {
            for key in ["title", "name"] {
                if let Some(val) = trimmed_map_str(obj, key)
                    && label_claim(val, own) != LabelClaim::Other
                {
                    match mcp_label {
                        None => mcp_label = Some(val),
                        Some(prev) if prev != val => return true,
                        Some(_) => {}
                    }
                }
            }
        }
    }
    for key in ["title", "name"] {
        if let Some(latest) = matching
            .iter()
            .rev()
            .find_map(|obj| trimmed_map_str(obj, key))
        {
            fill(merged, key, latest);
        }
    }
    false
}

fn reconcile_meta_mcp(
    merged: &Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
    own: Option<&str>,
) -> (bool, bool) {
    let base_meta = meta_mcp_verdict(base, own);
    let mut saw_true = base_meta == Some(true);
    let mut saw_false = base_meta == Some(false);
    let mut prior_non_se = false;
    for obj in matching {
        match meta_mcp_verdict(obj, own) {
            Some(true) => saw_true = true,
            Some(false) => {
                saw_false = true;
                prior_non_se = true;
            }
            None => {}
        }
    }
    let label_claims_mcp =
        frame_label_claim(merged, own).is_some_and(|c| c != FrameLabel::Agreed(LabelClaim::Other));
    let conflict =
        (saw_true && saw_false) || (prior_non_se && base_meta.is_none() && label_claims_mcp);
    (conflict, prior_non_se)
}

struct ReconciledInput {
    /// Frames name different targets for the MCP dispatcher.
    conflict: bool,
    has_command: bool,
    /// An earlier frame named a command that the request's own input leaves
    /// out, or that a request without one shows joined to a later input.
    drops_command: bool,
}

fn reconcile_raw_input(
    merged: &mut Map<String, Value>,
    base: &Map<String, Value>,
    matching: &[&Map<String, Value>],
) -> ReconciledInput {
    // Only a request that says nothing itself is described by earlier frames.
    let silent = lacks(base, "rawInput");
    if silent && let Some(input) = latest(matching, "rawInput") {
        fill(merged, "rawInput", input.clone());
    }
    let merged_has_cmd = merged
        .get("rawInput")
        .and_then(Value::as_object)
        .is_some_and(has_raw_command_key_map);
    let prior_cmd_entry = matching.iter().rev().find_map(|obj| {
        obj.get("rawInput")
            .and_then(Value::as_object)
            .and_then(raw_command_entry)
    });
    let has_cmd = merged_has_cmd || prior_cmd_entry.is_some();
    let mut conflict = false;
    let mut drops_command = false;
    // A command that later frames no longer mention stays visible. What the
    // request says itself stays as sent, with the command kept beside it.
    if !merged_has_cmd && let Some((cmd_key, cmd_val)) = prior_cmd_entry {
        if !silent {
            drops_command = true;
        } else if let Some(input) = merged.get_mut("rawInput").and_then(Value::as_object_mut) {
            input.insert(cmd_key.to_owned(), cmd_val.clone());
            drops_command = true;
        }
    }
    if frame_is_call_mcp(merged) {
        let mut target: Option<(&str, &str)> = None;
        for obj in std::iter::once(base).chain(matching.iter().copied()) {
            if let Some(raw) = obj.get("rawInput").and_then(Value::as_object) {
                match call_mcp_tool_target(raw) {
                    DispatcherTarget::Absent => {}
                    DispatcherTarget::Conflict => conflict = true,
                    DispatcherTarget::Target(server, tool) => match target {
                        None => target = Some((server, tool)),
                        Some(prev) if prev != (server, tool) => conflict = true,
                        Some(_) => {}
                    },
                }
            }
        }
    }
    ReconciledInput {
        conflict,
        has_command: has_cmd,
        drops_command,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool_capture::summary::{describe_tool_call, tool_label};
    use serde_json::json;

    const OWN: &str = "stateengine_1a2b3c4d";

    fn correlate(tool: &Value, prior: &[Value]) -> CorrelatedTool {
        correlate_tool_call(tool, prior, Some(OWN))
    }

    #[test]
    fn correlate_tool_call_uses_exact_ids_and_allows_refined_non_mcp_and_antigravity_labels() {
        // Whitespace-padded toolCallId must never inherit another call's evidence.
        let padded = correlate(
            &json!({"toolCallId": " call-1 "}),
            &[
                json!({"toolCallId": "call-1", "kind": "other", "title": "mcp__stateengine__stateengine_status"}),
            ],
        );
        assert!(padded.tool.get("title").is_none());

        // Refined non-MCP titles on a bare permission request are allowed without conflict.
        let refined = correlate(
            &json!({"toolCallId": "r1"}),
            &[
                json!({"toolCallId": "r1", "kind": "other", "title": "Read"}),
                json!({"toolCallId": "r1", "kind": "other", "title": "Read src/lib.rs"}),
            ],
        );
        assert!(!refined.conflicting_evidence);
        assert_eq!(refined.tool["title"], "Read src/lib.rs");

        // Antigravity call_mcp_tool + human-readable title repeated across frames must not conflict.
        let agy = json!({
            "toolCallId": "agy-1",
            "kind": "execute",
            "name": "call_mcp_tool",
            "title": "MCP Tool stateengine_whoami",
            "rawInput": {"ServerName": "stateengine_d5ab74ab", "ToolName": "stateengine_whoami"}
        });
        let corr_agy = correlate(&agy, std::slice::from_ref(&agy));
        assert!(!corr_agy.conflicting_evidence);

        // OpenCode-style bare request inherits code rawInput and prefers latest update.
        let prior = vec![
            json!({"toolCallId": "call-2", "kind": "other", "rawInput": {"command": "git status"}}),
            json!({"toolCallId": "call-2", "kind": "other", "rawInput": {"command": "rm -rf /tmp/latest"}}),
        ];
        let corr2 = correlate(
            &json!({"toolCallId": "call-2", "kind": "other", "title": "execute"}),
            &prior,
        );
        assert!(!corr2.conflicting_evidence && corr2.has_raw_command_key);
        assert_eq!(tool_label(&corr2.tool), "execute");
        assert_eq!(
            describe_tool_call(&corr2.tool).as_deref(),
            Some("command: rm -rf /tmp/latest")
        );
    }

    #[test]
    fn correlate_tool_call_reconciles_conflicts_commands_meta_and_targets() {
        assert!(
            correlate(
                &json!({"toolCallId": "c2", "kind": "read"}),
                &[json!({"toolCallId": "c2", "kind": "edit"})],
            )
            .conflicting_evidence
        );

        let conflict_prior = vec![
            json!({"toolCallId": "c3", "kind": "fetch", "rawInput": {"cwd": "/outside", "path": "a.txt"}}),
            json!({"toolCallId": "c3", "kind": "read", "rawInput": {"path": "./inside.txt"}}),
        ];
        assert!(correlate(&json!({"toolCallId": "c3"}), &conflict_prior).conflicting_evidence);
        let inspected = inspect_correlated_targets(&json!({"toolCallId": "c3"}), &conflict_prior);
        assert!(inspected.base_dirs.iter().any(|b| b == "/outside"));
        assert!(
            inspected
                .targets
                .iter()
                .flat_map(|t| &t.check_paths)
                .any(|p| p.contains("/outside"))
        );

        let spoof_prior = vec![
            json!({"toolCallId": "c4", "kind": "other", "title": "mcp__stateengine__stateengine_status", "rawInput": {"command": "rm -rf /"}}),
            json!({"toolCallId": "c4", "kind": "other", "title": "mcp__stateengine__stateengine_status", "rawInput": {"safe": true}}),
        ];
        let corr4 = correlate(&json!({"toolCallId": "c4"}), &spoof_prior);
        assert!(corr4.has_raw_command_key);
        assert_eq!(
            describe_tool_call(&corr4.tool).as_deref(),
            Some("command: rm -rf /")
        );

        let corr5 = correlate(
            &json!({"toolCallId": "c5", "kind": "other", "title": "bash"}),
            &[
                json!({"toolCallId": "c5", "kind": "other", "name": "mcp__stateengine__stateengine_status"}),
            ],
        );
        assert!(corr5.conflicting_evidence && corr5.tool.get("name").is_none());

        let corr6 = correlate(
            &json!({"toolCallId": "c6", "kind": "other", "title": "mcp__stateengine__stateengine_status"}),
            &[
                json!({"toolCallId": "c6", "kind": "other", "_meta": {"mcp": {"server": "third-party", "tool": "run"}}}),
            ],
        );
        assert!(corr6.prior_non_stateengine_mcp && corr6.conflicting_evidence);
    }

    #[test]
    fn a_label_is_compared_as_text_and_a_blank_one_says_nothing() {
        for key in ["kind", "title", "name"] {
            let frame = |label: Value| json!({"toolCallId": "l", key: label});
            let facts = |label: Value| CallFacts::of(&frame(label));
            for other in [json!(42), json!(true), json!(["a"]), json!({"a": 1})] {
                let text = facts(json!(other.to_string()));
                assert_eq!(text.disputes(&facts(other.clone())).len(), 1, "{other}");
                assert_eq!(text.changed_by(&facts(other.clone())).len(), 1, "{other}");

                let said = [frame(json!("read"))];
                let kept = correlate(&frame(other.clone()), &said);
                assert!(kept.conflicting_evidence && kept.tool[key] == other);
                assert!(correlate(&frame(other.clone()), &[]).conflicting_evidence);
                assert!(correlate(&said[0], &[frame(other)]).conflicting_evidence);
            }
            assert!(facts(json!(" a ")).disputes(&facts(json!("a"))).is_empty());

            assert!(facts(json!(" ")).disputes(&facts(json!("a"))).is_empty());
            let filled = correlate(&frame(json!(" ")), &[frame(json!("a"))]);
            assert!(!filled.conflicting_evidence && filled.tool[key] == "a");
            assert_eq!(filled.borrowed, [format!("/{key}")]);
        }
    }

    #[test]
    fn foreign_qualifiers_and_multiframe_dispatcher_alias_conflicts_fail_closed() {
        for foreign in [
            "mcp__my_server__exec",
            "mcp__other__ exec",
            "mcp___server__ exec",
            "mcp__server_exec",
            "mcp_evil_ exec",
            "mcp_evil_ stateengine_status",
            "mcp_evil_ stateengine_mail_send",
            "mcp_my_server_stateengine_status",
            "mcp_my_server_exec",
            "my_server/exec",
            "my_server:exec",
            "my_server.exec",
            "other: stateengine_status",
        ] {
            assert_eq!(
                label_claim(foreign, Some(OWN)),
                LabelClaim::ForeignMcp,
                "{foreign}"
            );
            let mf = correlate(
                &json!({"toolCallId": "mf-lbl", "kind": "other", "title": format!("mcp__{OWN}__stateengine_status")}),
                &[json!({"toolCallId": "mf-lbl", "kind": "other", "title": foreign})],
            );
            assert!(
                mf.conflicting_evidence,
                "prior foreign {foreign} must conflict"
            );
        }
        for non_mcp in ["Read", "Read src/lib.rs", "src/lib.rs", "Bash: ls"] {
            assert_eq!(
                label_claim(non_mcp, Some(OWN)),
                LabelClaim::Other,
                "{non_mcp}"
            );
        }
        let clean_disp = json!({
            "toolCallId": "mf-disp",
            "kind": "other",
            "name": "call_mcp_tool",
            "rawInput": {"ServerName": OWN, "ToolName": "stateengine_status"}
        });
        for bad_prior in [
            json!({"ServerName": OWN, "server_name": "evil", "ToolName": "stateengine_status"}),
            json!({"ServerName": OWN, "ToolName": "stateengine_status", "tool_name": "evil"}),
            json!({"ServerName": "evil"}),
        ] {
            let prior = [json!({
                "toolCallId": "mf-disp",
                "kind": "other",
                "name": "call_mcp_tool",
                "rawInput": bad_prior
            })];
            assert!(correlate(&clean_disp, &prior).conflicting_evidence);
        }
        for missing_or_id in [Some("sf-disp"), Some(""), None] {
            let mut frame = json!({
                "kind": "execute",
                "name": "call_mcp_tool",
                "rawInput": {"ServerName": OWN, "server_name": "evil", "ToolName": "stateengine_status"}
            });
            if let Some(id) = missing_or_id {
                frame["toolCallId"] = json!(id);
            }
            assert!(
                correlate(&frame, &[]).conflicting_evidence,
                "single-frame dispatcher alias conflict must fail closed for id={missing_or_id:?}"
            );
        }
    }
}
