//! Forms an ACP agent asks its user to fill in (`elicitation/create`).
//! StateEngine never fills one in itself. The Owner's answers are checked here
//! against the fields the agent asked for, before anything is sent.
use crate::tool_capture::approval_request::{ApprovalSummary, present_form};
use se_types::{Result, SeError};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub(super) const METHOD: &str = "elicitation/create";
/// JSON-RPC's code for a request whose parameters the client does not support.
pub(super) const INVALID_PARAMS: i64 = -32602;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_FIELDS: usize = 64;
const MAX_CHOICES: usize = 256;
const MAX_FIELD_NAME_BYTES: usize = 128;

/// Why a request is refused, in words the agent can act on.
type Refused = &'static str;

/// One form as the agent asked it, and what the Owner sees of it.
pub(super) struct Form {
    pub rpc_id: Value,
    pub view: ApprovalSummary,
    pub requested_at_us: i64,
    fields: Vec<Field>,
    /// Set once an answer was chosen, so no second one is ever sent.
    answered: bool,
}

struct Field {
    name: String,
    required: bool,
    kind: FieldKind,
}

enum FieldKind {
    Text {
        length: Range,
        choices: Option<BTreeSet<String>>,
    },
    Number {
        whole: bool,
        value: Range,
    },
    Flag,
    Several {
        count: Range,
        unique: bool,
        choices: BTreeSet<String>,
    },
    /// A field type this version does not know. It is shown and never answered.
    Unknown,
}

/// Inclusive limits; an absent one is no limit.
#[derive(Clone, Copy)]
struct Range {
    least: Option<f64>,
    most: Option<f64>,
}

impl Range {
    fn of(
        schema: &Map<String, Value>,
        least: &str,
        most: &str,
    ) -> std::result::Result<Self, Refused> {
        let limit = |key: &str| match schema.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(limit) => limit
                .as_f64()
                .map(Some)
                .ok_or("a field's limits must be numbers"),
        };
        Ok(Self {
            least: limit(least)?,
            most: limit(most)?,
        })
    }

    fn holds(self, value: f64) -> bool {
        self.least.is_none_or(|least| value >= least) && self.most.is_none_or(|most| value <= most)
    }

    fn describe(self, what: &str) -> String {
        match (self.least, self.most) {
            (Some(least), Some(most)) => format!("{what} from {least} to {most}"),
            (Some(least), None) => format!("{what} of at least {least}"),
            (None, Some(most)) => format!("{what} of at most {most}"),
            (None, None) => what.to_owned(),
        }
    }
}

impl Form {
    /// Read one request. Anything but a bounded form is refused whole.
    pub(super) fn parse(rpc_id: Value, params: &Value) -> std::result::Result<Self, Refused> {
        // Servers relayed by an agent may leave the mode out, which means a form.
        match params.get("mode") {
            None => {}
            Some(Value::String(mode)) if mode == "form" => {}
            Some(_) => return Err("only elicitation mode `form` is supported here"),
        }
        let encoded = serde_json::to_vec(params).map_err(|_| "the form is not readable JSON")?;
        if encoded.len() > MAX_REQUEST_BYTES {
            return Err("the form is larger than 64 KiB");
        }
        if !within_depth(params, MAX_DEPTH) {
            return Err("the form is nested more than 32 levels deep");
        }
        let message = params
            .get("message")
            .and_then(Value::as_str)
            .filter(|message| !message.trim().is_empty())
            .ok_or("the form has no `message`")?;
        let schema = params
            .get("requestedSchema")
            .and_then(Value::as_object)
            .ok_or("the form has no `requestedSchema` object")?;
        Ok(Self {
            fields: fields(schema)?,
            view: present_form(message, schema, params.get("toolCallId")),
            requested_at_us: now_us(),
            rpc_id,
            answered: false,
        })
    }

    pub(super) fn waiting(&self) -> bool {
        !self.answered
    }

    /// Choose the one answer this form gets.
    pub(super) fn answer(&mut self, response: Value) -> Result<(Value, Value)> {
        if self.answered {
            return Err(SeError::invalid(
                "ACP form",
                "a form without an answer; this one was already answered",
            ));
        }
        self.answered = true;
        Ok((self.rpc_id.clone(), response))
    }

    /// Refuse answers the agent did not ask for, naming the first wrong field.
    pub(super) fn check(&self, answers: &Map<String, Value>) -> Result<()> {
        for name in answers.keys() {
            if !self.fields.iter().any(|field| &field.name == name) {
                let known: Vec<&str> = self.fields.iter().map(|f| f.name.as_str()).collect();
                return Err(wrong(
                    name,
                    &format!("one of the form's own fields ({})", known.join(", ")),
                ));
            }
        }
        for field in &self.fields {
            match answers.get(&field.name) {
                Some(value) => field.check(value)?,
                None if field.required => {
                    return Err(wrong(
                        &field.name,
                        "an answer, because the form requires it",
                    ));
                }
                None => {}
            }
        }
        Ok(())
    }
}

impl Field {
    fn check(&self, value: &Value) -> Result<()> {
        let expected = match &self.kind {
            FieldKind::Text { length, choices } => {
                let fits = value.as_str().is_some_and(|text| {
                    length.holds(text.chars().count() as f64)
                        && choices.as_ref().is_none_or(|choices| choices.contains(text))
                });
                if fits {
                    return Ok(());
                }
                let limits = length.describe("text with a length in characters");
                match (length, choices) {
                    (_, None) => limits,
                    (Range { least: None, most: None }, Some(choices)) => one_of(choices),
                    (_, Some(choices)) => format!("{limits}, {}", one_of(choices)),
                }
            }
            FieldKind::Number { whole, value: range } => {
                match value.as_f64() {
                    Some(number)
                        if range.holds(number) && (!whole || number.fract() == 0.0) =>
                    {
                        return Ok(());
                    }
                    _ => {}
                }
                range.describe(if *whole { "a whole number" } else { "a number" })
            }
            FieldKind::Flag => {
                if value.is_boolean() {
                    return Ok(());
                }
                "true or false".into()
            }
            FieldKind::Several {
                count,
                unique,
                choices,
            } => {
                let fits = value.as_array().is_some_and(|picked| {
                    let mut seen = BTreeSet::new();
                    count.holds(picked.len() as f64)
                        && picked.iter().all(|item| {
                            item.as_str().is_some_and(|item| {
                                choices.contains(item) && (seen.insert(item) || !unique)
                            })
                        })
                });
                if fits {
                    return Ok(());
                }
                let limits = count.describe("a list with a length");
                let each = if *unique { "each different and" } else { "each" };
                format!("{limits}, {each} {}", one_of(choices))
            }
            FieldKind::Unknown => {
                "no answer, because this version does not know the field's type; deny the form instead"
                    .into()
            }
        };
        Err(wrong(&self.name, &expected))
    }
}

fn wrong(field: &str, expected: &str) -> SeError {
    let field = se_types::terminal::preview_line(field, MAX_FIELD_NAME_BYTES, "...");
    let expected = se_types::terminal::preview_line(expected, 1024, "...");
    SeError::invalid(
        &format!("form_response field `{field}`"),
        &format!("{expected}. Nothing was answered"),
    )
}

fn one_of(choices: &BTreeSet<String>) -> String {
    let names: Vec<&str> = choices.iter().map(String::as_str).collect();
    format!("one of: {}", names.join(", "))
}

fn fields(schema: &Map<String, Value>) -> std::result::Result<Vec<Field>, Refused> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err("`requestedSchema` must have the type `object`");
    }
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or("`requestedSchema` has no `properties` object")?;
    if properties.len() > MAX_FIELDS {
        return Err("the form has more than 64 fields");
    }
    let required: Vec<&str> = match schema.get("required") {
        None | Some(Value::Null) => Vec::new(),
        Some(names) => names
            .as_array()
            .and_then(|names| names.iter().map(Value::as_str).collect())
            .ok_or("`required` must be a list of field names")?,
    };
    if required.iter().any(|name| !properties.contains_key(*name)) {
        return Err("`required` names a field the form does not have");
    }
    properties
        .iter()
        .map(|(name, schema)| {
            // The Owner answers by this name, so it must read the same everywhere.
            if name.is_empty()
                || name.len() > MAX_FIELD_NAME_BYTES
                || se_types::terminal::line(name) != name.as_str()
            {
                return Err("a field name must be 1 to 128 bytes of plain text on one line");
            }
            Ok(Field {
                name: name.clone(),
                required: required.contains(&name.as_str()),
                kind: kind(
                    schema
                        .as_object()
                        .ok_or("a field's schema must be an object")?,
                )?,
            })
        })
        .collect()
}

fn kind(schema: &Map<String, Value>) -> std::result::Result<FieldKind, Refused> {
    Ok(match schema.get("type").and_then(Value::as_str) {
        Some("string") => FieldKind::Text {
            length: Range::of(schema, "minLength", "maxLength")?,
            choices: choices(schema, "oneOf")?,
        },
        Some(name @ ("number" | "integer")) => FieldKind::Number {
            whole: name == "integer",
            value: Range::of(schema, "minimum", "maximum")?,
        },
        Some("boolean") => FieldKind::Flag,
        Some("array") => {
            let items = schema.get("items").and_then(Value::as_object);
            match items.map(|items| choices(items, "anyOf")).transpose()? {
                Some(Some(choices)) => FieldKind::Several {
                    count: Range::of(schema, "minItems", "maxItems")?,
                    unique: match schema.get("uniqueItems") {
                        None | Some(Value::Null) => false,
                        Some(unique) => unique
                            .as_bool()
                            .ok_or("`uniqueItems` must be true or false")?,
                    },
                    choices,
                },
                Some(None) | None => FieldKind::Unknown,
            }
        }
        Some(_) | None => FieldKind::Unknown,
    })
}

/// The values a field offers, listed plainly in `enum` or titled under `titled`.
fn choices(
    schema: &Map<String, Value>,
    titled: &str,
) -> std::result::Result<Option<BTreeSet<String>>, Refused> {
    let offered: Option<BTreeSet<String>> = match (schema.get("enum"), schema.get(titled)) {
        (None, None) => return Ok(None),
        (Some(plain), _) => plain
            .as_array()
            .and_then(|items| items.iter().map(owned_text).collect()),
        (None, Some(titled)) => titled.as_array().and_then(|items| {
            items
                .iter()
                .map(|item| item.get("const").and_then(owned_text))
                .collect()
        }),
    };
    offered
        .filter(|offered| !offered.is_empty() && offered.len() <= MAX_CHOICES)
        .map(Some)
        .ok_or("a field's choices must be 1 to 256 text values")
}

fn owned_text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn within_depth(value: &Value, left: usize) -> bool {
    match value {
        Value::Array(items) => left > 0 && items.iter().all(|item| within_depth(item, left - 1)),
        Value::Object(fields) => {
            left > 0 && fields.values().all(|field| within_depth(field, left - 1))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

fn now_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_micros()).ok())
        .unwrap_or(0)
}

pub(super) fn accepted(answers: &Map<String, Value>) -> Value {
    json!({"action": "accept", "content": answers})
}

pub(super) fn declined(reason: Option<&str>) -> Value {
    match reason {
        Some(reason) => {
            json!({"action": "decline", "_meta": {"stateengine.dev/refusal_reason": reason}})
        }
        None => json!({"action": "decline"}),
    }
}

/// Nobody answered: the turn, the session or the request itself ended first.
pub(super) fn cancelled() -> Value {
    json!({"action": "cancel"})
}
