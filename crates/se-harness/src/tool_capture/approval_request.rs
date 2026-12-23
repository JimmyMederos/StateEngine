//! The full request behind an approval: every field the harness sent, with
//! credentials replaced, terminal controls escaped and a byte bound that
//! reports whatever it cuts.
use super::{
    coverage, redact, summary,
    workspace_targets::{is_base_dir_key, matches_any_norm},
};
use se_core::ops::{RedactedToolRequest, RequestOmission};
use serde_json::{Map, Value};
use std::{io, sync::Arc};

/// Serialized size limit of one approval's request.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Nesting kept inside a request, so the whole reply stays under the wire's own depth limit.
const MAX_DEPTH: usize = 32;
const MAX_OMISSIONS: usize = 32;
const MAX_POINTER_BYTES: usize = 256;
const SMALLEST_CAP: usize = 64;
const MARK: &str = "[REDACTED]";

/// The one-line summary of an approval together with the request it describes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalSummary {
    pub text: String,
    /// True only when `text` shows every non-empty field of the request whole.
    pub complete: bool,
    pub request: Arc<RedactedToolRequest>,
}

impl ApprovalSummary {
    pub fn request_complete(&self) -> bool {
        self.request.omitted.is_empty()
    }
}

/// One tool request in the shape every harness adapter reports it: `title`,
/// `kind`, `name`, `rawInput`, `locations`, `content` and any other field.
pub(crate) struct Asked<'a> {
    pub(crate) tool: &'a Value,
    pub(crate) policy_reason: Option<&'a str>,
    /// Paths the summary names first, so its own cap cannot drop them.
    pub(crate) prioritized: &'a [String],
    /// Paths the workspace check flagged; empty when the policy ran none.
    pub(crate) flagged: &'a [String],
    /// Pointer to a value the harness itself could not send.
    pub(crate) unsent: Option<&'static str>,
}

impl Asked<'_> {
    /// Summarize `labelled`, the tool as the policy saw it, and judge the
    /// summary against everything in `self.tool`.
    pub(crate) fn describe(&self, labelled: &Value) -> ApprovalSummary {
        let described = summary::describe_for_approval(labelled, self.prioritized);
        let complete = described.as_ref().is_some_and(|described| {
            coverage::shows_everything(self.tool, described, &summary::tool_label(labelled))
        });
        let text = described.map_or_else(|| "tool call".to_owned(), |described| described.text);
        // The text is escaped already; a second pass changes nothing it escaped.
        let line = se_types::terminal::line(&text);
        self.present(redact::cap_utf8(&line, redact::MAX_DETAIL_BYTES), complete)
    }

    pub(crate) fn present(&self, text: String, summary_complete: bool) -> ApprovalSummary {
        ApprovalSummary {
            text,
            complete: summary_complete && self.unsent.is_none(),
            request: Arc::new(self.request()),
        }
    }

    fn request(&self) -> RedactedToolRequest {
        let mut scrub = Scrub::default();
        let mut full = scrub.fields(self.tool);
        if let Some(cwd) = named_folder(self.tool) {
            full.insert("cwd".into(), Value::String(scrub.text(cwd)));
        }
        if let Some(reason) = self.policy_reason {
            full.insert("policy_reason".into(), Value::String(scrub.text(reason)));
        }
        let targets: Vec<Value> = self
            .flagged
            .iter()
            .map(|path| Value::String(scrub.text(path)))
            .collect();
        if !targets.is_empty() {
            full.insert("prioritized_targets".into(), Value::Array(targets));
        }
        bound(&Value::Object(full), self.unsent, &scrub)
    }
}

/// The folder a request names for itself, at its top level or in its input.
fn named_folder(tool: &Value) -> Option<&str> {
    [Some(tool), tool.get("rawInput")]
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .flatten()
        .filter(|(key, _)| is_base_dir_key(key))
        .find_map(|(_, value)| value.as_str().filter(|path| !path.trim().is_empty()))
}

#[derive(Default)]
struct Scrub {
    redacted: bool,
    escaped: bool,
}

impl Scrub {
    fn text(&mut self, raw: &str) -> String {
        let clean = redact::scrub_text(raw);
        self.redacted |= clean != raw;
        let shown = se_types::terminal::text(&clean);
        self.escaped |= shown != clean;
        shown.into_owned()
    }

    fn key(&mut self, raw: &str) -> String {
        let clean = self.text(raw);
        let shown = se_types::terminal::line(&clean);
        self.escaped |= shown != clean;
        shown.into_owned()
    }

    /// Sort the harness's top-level fields into the typed request fields.
    /// A field of an unexpected type stays visible under `metadata`.
    fn fields(&mut self, tool: &Value) -> Map<String, Value> {
        let mut out = Map::new();
        let mut metadata = Map::new();
        for (key, value) in tool.as_object().into_iter().flatten() {
            if value.is_null() {
                continue;
            }
            let field = match (key.as_str(), value) {
                ("title" | "kind" | "name", Value::String(_)) => Some(key.as_str()),
                ("rawInput", _) => Some("raw_input"),
                ("locations" | "content", _) => Some(key.as_str()),
                _ => None,
            };
            match field {
                Some(field) => {
                    out.insert(field.to_owned(), self.value(value));
                }
                None => self.insert(&mut metadata, key, value, false),
            }
        }
        if !metadata.is_empty() {
            out.insert("metadata".into(), Value::Object(metadata));
        }
        out
    }

    fn value(&mut self, value: &Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.text(text)),
            Value::Array(items) => Value::Array(self.array(items)),
            Value::Object(fields) => {
                let named_secret = names_a_secret(fields);
                let mut out = Map::new();
                for (key, field) in fields {
                    let hide = named_secret && matches_any_norm(key, &["value", "values"]);
                    self.insert(&mut out, key, field, hide);
                }
                Value::Object(out)
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        }
    }

    /// Argument lists split a flag from its value, so a secret flag hides the next item.
    fn array(&mut self, items: &[Value]) -> Vec<Value> {
        let mut hide = false;
        items
            .iter()
            .map(|item| {
                let hidden = std::mem::take(&mut hide);
                let flag = item.as_str().is_some_and(redact::is_secret_flag);
                if hidden && !flag {
                    return self.hidden(item);
                }
                hide = flag;
                self.value(item)
            })
            .collect()
    }

    fn insert(&mut self, out: &mut Map<String, Value>, key: &str, value: &Value, hide: bool) {
        let clean = self.key(key);
        // Two names can read the same once redacted; neither may replace the other.
        let mut name = clean.clone();
        let mut copy = 2;
        while out.contains_key(&name) {
            name = format!("{clean} ({copy})");
            copy += 1;
        }
        let value = if hide || redact::is_sensitive_key(key) {
            self.hidden(value)
        } else {
            self.value(value)
        };
        out.insert(name, value);
    }

    fn hidden(&mut self, value: &Value) -> Value {
        match value {
            Value::Null | Value::Bool(_) => value.clone(),
            Value::String(text) if text.is_empty() => value.clone(),
            Value::String(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                self.redacted = true;
                Value::String(MARK.into())
            }
        }
    }
}

/// `{"name": "API_TOKEN", "value": "..."}`, as environment and header lists spell a secret.
fn names_a_secret(fields: &Map<String, Value>) -> bool {
    fields.iter().any(|(key, value)| {
        matches_any_norm(key, &["name", "key", "header", "variable"])
            && value.as_str().is_some_and(redact::is_sensitive_key)
    })
}

/// Fit the request under its byte bound by shortening the longest strings and
/// lists first, so one huge value never pushes a small one out.
fn bound(full: &Value, unsent: Option<&'static str>, scrub: &Scrub) -> RedactedToolRequest {
    let mut cap = usize::MAX;
    while cap >= SMALLEST_CAP {
        let mut cut = Cut::new(cap, unsent);
        let kept = cut.value(full, "", 0);
        let request = typed(kept, cut.finish(), scrub);
        if encoded_len(&request) <= MAX_REQUEST_BYTES {
            return request;
        }
        cap = if cap == usize::MAX {
            MAX_REQUEST_BYTES
        } else {
            cap / 4 * 3
        };
    }
    // Wide nested structures can outgrow any per-value cap. Keep the labels
    // and name every field that had to go.
    let mut cut = Cut::new(SMALLEST_CAP, unsent);
    let mut kept = Map::new();
    for (key, value) in full.as_object().into_iter().flatten() {
        let at = format!("/{key}");
        if value.is_string() {
            kept.insert(key.clone(), cut.value(value, &at, 1));
        } else {
            cut.omit(&at, Some(encoded_len(value)));
        }
    }
    typed(Value::Object(kept), cut.finish(), scrub)
}

struct Cut {
    cap: usize,
    items: usize,
    omitted: Vec<RequestOmission>,
    beyond: Option<u64>,
}

impl Cut {
    fn new(cap: usize, unsent: Option<&'static str>) -> Self {
        let mut cut = Self {
            cap,
            items: (cap / 16).max(16),
            omitted: Vec::new(),
            beyond: None,
        };
        if let Some(field) = unsent {
            cut.omit(field, None);
        }
        cut
    }

    fn omit(&mut self, at: &str, bytes: Option<usize>) {
        let bytes = bytes.map(|count| count as u64);
        if self.omitted.len() < MAX_OMISSIONS {
            self.omitted.push(RequestOmission {
                field: se_types::terminal::preview_line(at, MAX_POINTER_BYTES, "..."),
                bytes,
            });
        } else {
            let more = self.beyond.unwrap_or(0);
            self.beyond = Some(more.saturating_add(bytes.unwrap_or(0)));
        }
    }

    fn finish(mut self) -> Vec<RequestOmission> {
        if let Some(bytes) = self.beyond {
            self.omitted.push(RequestOmission {
                field: "*".into(),
                bytes: Some(bytes),
            });
        }
        self.omitted
    }

    fn text(&mut self, text: &str, at: &str) -> String {
        if text.len() <= self.cap {
            return text.to_owned();
        }
        let mut end = self.cap;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.omit(at, Some(text.len() - end));
        text.get(..end).unwrap_or_default().to_owned()
    }

    fn value(&mut self, value: &Value, at: &str, depth: usize) -> Value {
        if let Some(bytes) = dropped_edit_text(value) {
            self.omit(at, Some(bytes));
            return Value::String(String::new());
        }
        if depth > MAX_DEPTH && (value.is_array() || value.is_object()) {
            self.omit(at, Some(encoded_len(value)));
            return Value::Null;
        }
        match value {
            Value::String(text) => Value::String(self.text(text, at)),
            Value::Array(items) => {
                let mut out = Vec::new();
                for (index, item) in items.iter().take(self.items).enumerate() {
                    out.push(self.value(item, &format!("{at}/{index}"), depth + 1));
                }
                if let Some(rest) = items.get(self.items..).filter(|rest| !rest.is_empty()) {
                    let bytes = rest.iter().map(encoded_len).sum();
                    self.omit(&format!("{at}/{}..", self.items), Some(bytes));
                }
                Value::Array(out)
            }
            Value::Object(fields) => {
                let mut out = Map::new();
                for (key, field) in fields {
                    let at = format!("{at}/{}", key.replace('~', "~0").replace('/', "~1"));
                    if out.len() >= self.items || key.len() > self.cap || out.contains_key(key) {
                        self.omit(&at, Some(key.len() + encoded_len(field)));
                        continue;
                    }
                    out.insert(key.clone(), self.value(field, &at, depth + 1));
                }
                Value::Object(out)
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        }
    }
}

/// The marker the turn recorder leaves where it dropped a long edit body.
fn dropped_edit_text(value: &Value) -> Option<usize> {
    let fields = value.as_object().filter(|fields| fields.len() == 2)?;
    if fields.get("omitted").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    usize::try_from(fields.get("bytes")?.as_u64()?).ok()
}

fn typed(kept: Value, omitted: Vec<RequestOmission>, scrub: &Scrub) -> RedactedToolRequest {
    let Value::Object(mut kept) = kept else {
        return RedactedToolRequest::default();
    };
    let mut text = |key: &str| match kept.remove(key) {
        Some(Value::String(text)) => Some(text),
        _ => None,
    };
    let (title, kind, name) = (text("title"), text("kind"), text("name"));
    let (cwd, policy_reason) = (text("cwd"), text("policy_reason"));
    let prioritized_targets = match kept.remove("prioritized_targets") {
        Some(Value::Array(paths)) => paths
            .into_iter()
            .filter_map(|path| match path {
                Value::String(path) => Some(path),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    let metadata = match kept.remove("metadata") {
        Some(Value::Object(fields)) => fields.into_iter().collect(),
        _ => Default::default(),
    };
    RedactedToolRequest {
        title,
        kind,
        name,
        cwd,
        policy_reason,
        prioritized_targets,
        locations: kept.remove("locations"),
        raw_input: kept.remove("raw_input"),
        content: kept.remove("content"),
        metadata,
        redacted: scrub.redacted,
        terminal_escaped: scrub.escaped,
        omitted,
    }
}

/// Bytes of the value as compact JSON, counted without building it.
fn encoded_len(value: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        // An unmeasurable value never counts as fitting.
        Err(_) => usize::MAX / 2,
    }
}
