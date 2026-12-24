//! The full request behind an approval: every field the harness sent, with
//! credentials replaced, terminal controls escaped and a byte bound that
//! reports whatever it cuts.
use super::{
    coverage,
    redact::{self, Invocation},
    summary,
    workspace_targets::{is_base_dir_key, matches_any_norm},
};
use se_core::ops::{ApprovalOption, OmissionReason, RedactedToolRequest, RequestOmission};
use serde_json::{Map, Value, json};
use std::{collections::BTreeSet, io, sync::Arc};

/// Serialized size limit of one approval's request.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Nesting kept inside a request, so the whole reply stays under the wire's own depth limit.
const MAX_DEPTH: usize = 32;
const MAX_OMISSIONS: usize = 32;
const MAX_REDACTED_PATHS: usize = 32;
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
    pub(crate) call: CallNotes<'a>,
}

/// What only a harness that updates its calls and offers answers has to add.
#[derive(Clone, Copy, Default)]
pub(crate) struct CallNotes<'a> {
    pub(crate) options: &'a [ApprovalOption],
    /// Pointers to fields that an earlier update for the same call contradicts.
    pub(crate) disputed: &'a [&'static str],
    /// Pointers to fields that only such an update filled.
    pub(crate) borrowed: &'a [&'static str],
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
            complete: summary_complete && self.gaps().is_empty(),
            request: Arc::new(self.request()),
        }
    }

    fn request(&self) -> RedactedToolRequest {
        let mut scrub = Scrub::default();
        let mut full = scrub.fields(self.tool);
        for (field, text) in [
            ("cwd", named_folder(self.tool)),
            ("policy_reason", self.policy_reason),
        ] {
            if let Some(text) = text {
                full.insert(field.into(), scrub.under(field, |scrub| scrub.text(text)));
            }
        }
        let targets = scrub.list("prioritized_targets", self.flagged, |scrub, path| {
            scrub.text(path)
        });
        let options = scrub.list("options", self.call.options, |scrub, option| {
            json!({
                "id": scrub.under("id", |scrub| scrub.label(&option.id)),
                "name": scrub.under("name", |scrub| scrub.label(&option.name)),
                "kind": option.kind,
            })
        });
        for (field, items) in [("prioritized_targets", targets), ("options", options)] {
            if !items.is_empty() {
                full.insert(field.into(), Value::Array(items));
            }
        }
        let marks = RedactedToolRequest {
            from_earlier_update: self.call.borrowed.iter().map(|at| (*at).into()).collect(),
            ..scrub.marks()
        };
        bound(&Value::Object(full), &self.gaps(), &marks)
    }

    /// What makes the request incomplete before anything is cut to fit.
    fn gaps(&self) -> Vec<RequestOmission> {
        let gap = |field: &str, reason| RequestOmission {
            field: field.into(),
            bytes: None,
            reason,
        };
        let disputed = self.call.disputed;
        let unsent = self.unsent.filter(|field| !disputed.contains(field));
        disputed
            .iter()
            .map(|field| gap(field, Some(OmissionReason::EarlierUpdateDiffers)))
            .chain(unsent.map(|field| gap(field, None)))
            .collect()
    }
}

/// A form the agent asks the Owner to fill in. `summary` is its message, which
/// never holds the fields, so it is never complete.
pub(crate) fn present_form(
    message: &str,
    schema: &Map<String, Value>,
    tool_call: Option<&Value>,
) -> ApprovalSummary {
    let mut scrub = Scrub::default();
    let mut full = Map::new();
    full.insert("kind".into(), "elicitation_form".into());
    let input = scrub.under("raw_input", |scrub| {
        json!({
            "message": scrub.under("message", |scrub| scrub.text(message)),
            "requestedSchema": scrub.under("requestedSchema", |scrub| scrub.schema(schema)),
        })
    });
    full.insert("raw_input".into(), input);
    if let Some(id) = tool_call.filter(|id| !id.is_null()) {
        let shown = scrub.under("metadata", |scrub| {
            scrub.under("toolCallId", |scrub| scrub.value(id))
        });
        full.insert("metadata".into(), json!({"toolCallId": shown}));
    }
    ApprovalSummary {
        text: redact::sanitize_detail(message),
        complete: false,
        request: Arc::new(bound(&Value::Object(full), &[], &scrub.marks())),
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

struct Scrub {
    escaped: bool,
    /// Pointer to the value being read, in the request as the Owner gets it.
    at: String,
    /// Where something was replaced, no deeper than `depth`.
    paths: BTreeSet<String>,
    depth: usize,
}

impl Default for Scrub {
    fn default() -> Self {
        Self {
            escaped: false,
            at: String::new(),
            paths: BTreeSet::new(),
            depth: usize::MAX,
        }
    }
}

impl Scrub {
    /// What the finished request says about everything replaced in it.
    fn marks(self) -> RedactedToolRequest {
        RedactedToolRequest {
            redacted: !self.paths.is_empty(),
            redacted_paths: self.paths.into_iter().collect(),
            terminal_escaped: self.escaped,
            ..RedactedToolRequest::default()
        }
    }

    fn under<T>(&mut self, name: &str, read: impl FnOnce(&mut Self) -> T) -> T {
        let parent = self.at.len();
        self.at.push('/');
        self.at.push_str(&pointer_part(name));
        let out = read(self);
        self.at.truncate(parent);
        out
    }

    /// Record that something here was replaced. Too many places are named by
    /// their parents, so none goes unmentioned.
    fn mark(&mut self) {
        self.paths.insert(ancestor(&self.at, self.depth).to_owned());
        while self.paths.len() > MAX_REDACTED_PATHS && self.depth > 1 {
            let deepest = self
                .paths
                .iter()
                .map(|path| path.matches('/').count())
                .max();
            self.depth = deepest.unwrap_or(1).saturating_sub(1).max(1);
            let paths = std::mem::take(&mut self.paths);
            let shorter = paths
                .iter()
                .map(|path| ancestor(path, self.depth).to_owned());
            self.paths = shorter.collect();
        }
    }

    fn text(&mut self, raw: &str) -> Value {
        self.argument_text(raw, &Invocation::default())
    }

    /// Text that continues the command in `run`.
    fn argument_text(&mut self, raw: &str, run: &Invocation) -> Value {
        let clean = redact::scrub_text_within(raw, run);
        if clean != raw {
            self.mark();
        }
        let shown = se_types::terminal::text(&clean);
        self.escaped |= shown != clean;
        Value::String(shown.into_owned())
    }

    /// A name on one line, and whether part of it was replaced.
    fn line(&mut self, raw: &str) -> (String, bool) {
        let clean = redact::scrub_text(raw);
        let shown = se_types::terminal::line(&clean);
        self.escaped |= shown != clean;
        (shown.into_owned(), clean != raw)
    }

    fn label(&mut self, raw: &str) -> Value {
        let (shown, replaced) = self.line(raw);
        if replaced {
            self.mark();
        }
        Value::String(shown)
    }

    fn list<T>(
        &mut self,
        name: &str,
        items: &[T],
        mut show: impl FnMut(&mut Self, &T) -> Value,
    ) -> Vec<Value> {
        self.under(name, |scrub| {
            let items = items.iter().enumerate();
            items
                .map(|(index, item)| scrub.under(&index.to_string(), |scrub| show(scrub, item)))
                .collect()
        })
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
                    let value = self.under(field, |scrub| scrub.value(value));
                    out.insert(field.to_owned(), value);
                }
                None => self.under("metadata", |scrub| {
                    let hide = redact::is_secret_under(key, value);
                    scrub.insert(&mut metadata, key, value, hide, &Invocation::default());
                }),
            }
        }
        if !metadata.is_empty() {
            out.insert("metadata".into(), Value::Object(metadata));
        }
        out
    }

    /// A form's fields are descriptions, not values, so one named like a
    /// credential stays readable and loses only what the agent filled in for it.
    fn schema(&mut self, schema: &Map<String, Value>) -> Value {
        let mut out = Map::new();
        for (key, value) in schema {
            match value.as_object().filter(|_| key == "properties") {
                Some(fields) => {
                    let fields = self.under(key, |scrub| {
                        let shown = fields.iter().map(|(name, field)| {
                            let hidden = redact::is_sensitive_key(name);
                            let shown = scrub.under(name, |scrub| scrub.field(field, hidden));
                            (name.clone(), shown)
                        });
                        shown.collect()
                    });
                    out.insert(key.clone(), Value::Object(fields));
                }
                None => self.insert(&mut out, key, value, false, &Invocation::default()),
            }
        }
        Value::Object(out)
    }

    fn field(&mut self, field: &Value, hidden: bool) -> Value {
        let Value::Object(parts) = field else {
            return self.value(field);
        };
        let mut out = Map::new();
        for (key, part) in parts {
            let hide = hidden && key == "default";
            self.insert(&mut out, key, part, hide, &Invocation::default());
        }
        Value::Object(out)
    }

    fn value(&mut self, value: &Value) -> Value {
        self.argument(value, &Invocation::default())
    }

    /// A value that continues the command in `run`.
    fn argument(&mut self, value: &Value, run: &Invocation) -> Value {
        match value {
            Value::String(text) => self.argument_text(text, run),
            Value::Array(items) => Value::Array(self.array(items, run.clone())),
            Value::Object(fields) => {
                let program = summary::raw_command_entry(fields)
                    .and_then(|(_, command)| command.as_str())
                    .map(Invocation::after)
                    .unwrap_or_default();
                let mut out = Map::new();
                for (key, field) in fields {
                    let hide = redact::is_secret_field(fields, key, field);
                    let run = if matches_any_norm(key, &["args", "arguments", "argv"]) {
                        program.clone()
                    } else {
                        Invocation::default()
                    };
                    self.insert(&mut out, key, field, hide, &run);
                }
                Value::Object(out)
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        }
    }

    /// Argument lists split a flag from its value, so a secret flag hides the
    /// next item. Each item is one word, whatever characters it holds.
    fn array(&mut self, items: &[Value], mut run: Invocation) -> Vec<Value> {
        let mut hide = false;
        let mut show = |scrub: &mut Self, item: &Value| {
            let hidden = std::mem::take(&mut hide);
            hide = item.as_str().is_some_and(redact::is_secret_flag);
            if hidden && !hide {
                return scrub.hidden(item);
            }
            let Value::String(word) = item else {
                return scrub.value(item);
            };
            let Some(secret) = run.read(word) else {
                return scrub.argument_text(word, &run.quoted());
            };
            scrub.mark();
            let flag = word.get(..secret).unwrap_or_default();
            Value::String(format!("{flag}{MARK}"))
        };
        let items = items.iter().enumerate();
        items
            .map(|(index, item)| self.under(&index.to_string(), |scrub| show(scrub, item)))
            .collect()
    }

    fn insert(
        &mut self,
        out: &mut Map<String, Value>,
        key: &str,
        value: &Value,
        hide: bool,
        run: &Invocation,
    ) {
        let (clean, replaced) = self.line(key);
        // Two names can read the same once redacted; neither may replace the other.
        let mut name = clean.clone();
        let mut copy = 2;
        while out.contains_key(&name) {
            name = format!("{clean} ({copy})");
            copy += 1;
        }
        let value = self.under(&name, |scrub| {
            if replaced {
                scrub.mark();
            }
            if hide {
                scrub.hidden(value)
            } else {
                scrub.argument(value, run)
            }
        });
        out.insert(name, value);
    }

    fn hidden(&mut self, value: &Value) -> Value {
        match value {
            Value::Null | Value::Bool(_) => value.clone(),
            Value::String(text) if text.is_empty() => value.clone(),
            Value::String(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                self.mark();
                Value::String(MARK.into())
            }
        }
    }
}

fn pointer_part(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// `path`, or the nearest parent at most `depth` names deep and within the
/// pointer bound. The first name is always one of the request's own fields.
fn ancestor(path: &str, depth: usize) -> &str {
    let mut end = 0;
    for (nth, name) in path.split('/').skip(1).enumerate() {
        let next = end + 1 + name.len();
        if nth > 0 && (nth >= depth || next > MAX_POINTER_BYTES) {
            break;
        }
        end = next;
    }
    path.get(..end).unwrap_or(path)
}

/// Fit the request under its byte bound by shortening the longest strings and
/// lists first, so one huge value never pushes a small one out.
fn bound(
    full: &Value,
    gaps: &[RequestOmission],
    marks: &RedactedToolRequest,
) -> RedactedToolRequest {
    let mut cap = usize::MAX;
    while cap >= SMALLEST_CAP {
        let mut cut = Cut::new(cap, gaps);
        let kept = cut.value(full, "", 0);
        let request = typed(kept, cut.finish(), marks);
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
    let mut cut = Cut::new(SMALLEST_CAP, gaps);
    let mut kept = Map::new();
    for (key, value) in full.as_object().into_iter().flatten() {
        let at = format!("/{key}");
        if value.is_string() {
            kept.insert(key.clone(), cut.value(value, &at, 1));
        } else {
            cut.omit(&at, encoded_len(value));
        }
    }
    typed(Value::Object(kept), cut.finish(), marks)
}

struct Cut {
    cap: usize,
    items: usize,
    omitted: Vec<RequestOmission>,
    beyond: Option<u64>,
}

impl Cut {
    fn new(cap: usize, gaps: &[RequestOmission]) -> Self {
        Self {
            cap,
            items: (cap / 16).max(16),
            omitted: gaps.to_vec(),
            beyond: None,
        }
    }

    fn omit(&mut self, at: &str, bytes: usize) {
        let bytes = bytes as u64;
        if self.omitted.len() < MAX_OMISSIONS {
            self.omitted.push(RequestOmission {
                field: se_types::terminal::preview_line(at, MAX_POINTER_BYTES, "..."),
                bytes: Some(bytes),
                reason: None,
            });
        } else {
            self.beyond = Some(self.beyond.unwrap_or(0).saturating_add(bytes));
        }
    }

    fn finish(mut self) -> Vec<RequestOmission> {
        if let Some(bytes) = self.beyond {
            self.omitted.push(RequestOmission {
                field: "*".into(),
                bytes: Some(bytes),
                reason: None,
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
        self.omit(at, text.len() - end);
        text.get(..end).unwrap_or_default().to_owned()
    }

    fn value(&mut self, value: &Value, at: &str, depth: usize) -> Value {
        if let Some(bytes) = dropped_edit_text(value) {
            self.omit(at, bytes);
            return Value::String(String::new());
        }
        if depth > MAX_DEPTH && (value.is_array() || value.is_object()) {
            self.omit(at, encoded_len(value));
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
                    self.omit(&format!("{at}/{}..", self.items), bytes);
                }
                Value::Array(out)
            }
            Value::Object(fields) => {
                let mut out = Map::new();
                for (key, field) in fields {
                    let at = format!("{at}/{}", pointer_part(key));
                    if out.len() >= self.items || key.len() > self.cap || out.contains_key(key) {
                        self.omit(&at, key.len() + encoded_len(field));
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

fn typed(
    kept: Value,
    mut omitted: Vec<RequestOmission>,
    marks: &RedactedToolRequest,
) -> RedactedToolRequest {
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
    let options = kept.remove("options").map(serde_json::from_value);
    let options = options.unwrap_or(Ok(Vec::new())).unwrap_or_else(|_| {
        omitted.push(RequestOmission {
            field: "/options".into(),
            bytes: None,
            reason: None,
        });
        Vec::new()
    });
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
        options,
        metadata,
        omitted,
        ..marks.clone()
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
