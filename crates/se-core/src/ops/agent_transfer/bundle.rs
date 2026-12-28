//! The file one saved agent travels in between two data homes: one JSON
//! object that says what it is, holds only what its Owner may carry away, and
//! never outgrows what the importing side reads.
use se_types::{Result, SeError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const BUNDLE_SCHEMA: &str = "se.agent-bundle/v1";
/// Every version of the bundle format starts with this.
const BUNDLE_FAMILY: &str = "se.agent-bundle/";
/// Largest bundle file, for the writer and the reader alike. A bundle within
/// it, with its request around it, still fits one message to a running host.
pub const MAX_BUNDLE_BYTES: usize = 960 * 1024;
/// Most turns and conversations one bundle holds.
pub const MAX_BUNDLE_TURNS: usize = 2000;
pub const MAX_BUNDLE_SESSIONS: usize = 200;
/// Deepest nesting an importer accepts; the format itself needs far less.
const MAX_BUNDLE_DEPTH: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bundle {
    pub schema: String,
    pub source: Source,
    pub agent: Settings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_note: Option<Note>,
    #[serde(default)]
    pub history: History,
}

/// Where the agent came from. Labels only: nothing here admits anything.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Source {
    pub project_id: String,
    pub project: String,
    pub agent_id: String,
    pub exported_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settings {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Overrides::is_empty")]
    pub provider_settings: Overrides,
    /// The named permission profile, and what it allowed where it came from.
    pub profile: String,
    pub permission: String,
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub can_create: bool,
}

/// The agent's non-secret provider overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_api: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
}
impl Overrides {
    fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}
impl From<Overrides> for se_types::ProviderSettings {
    fn from(settings: Overrides) -> Self {
        Self {
            model_provider: settings.model_provider,
            base_url: settings.base_url,
            wire_api: settings.wire_api,
            reasoning_effort: settings.reasoning_effort,
            context_window: settings.context_window,
        }
    }
}
impl From<se_types::ProviderSettings> for Overrides {
    fn from(settings: se_types::ProviderSettings) -> Self {
        Self {
            model_provider: settings.model_provider,
            base_url: settings.base_url,
            wire_api: settings.wire_api,
            reasoning_effort: settings.reasoning_effort,
            context_window: settings.context_window,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Note {
    pub text: String,
    pub saved_at_us: i64,
}

/// Conversations and their turns, oldest first. `omitted` counts every turn
/// the source home holds that is not here, by why.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct History {
    #[serde(default)]
    pub sessions: Vec<Conversation>,
    #[serde(default)]
    pub turns: Vec<Turn>,
    #[serde(default)]
    pub omitted: super::OmittedTurns,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Conversation {
    /// The conversation's ID where it was recorded.
    pub id: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub started_at_us: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_us: Option<i64>,
}

/// One turn. `session` is its place in `sessions`. A turn StateEngine
/// captured has `text`; one a harness published has `published` instead.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Turn {
    pub session: usize,
    pub at_us: i64,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<Box<Published>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Published {
    pub conversation: String,
    pub harness: String,
    pub model_provider: String,
    pub model: String,
    pub turn: String,
    pub occurred_at_us: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prose: Option<PublishedProse>,
    #[serde(default)]
    pub omitted_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<se_store::published_turn::TurnUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<se_store::published_turn::DiffCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested: Option<Nested>,
}

/// The chat text, decision and changed paths a harness sent with a turn.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PublishedProse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<ProseDecision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProseDecision {
    pub title: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub scope: String,
}
impl From<ProseDecision> for crate::ops::publish_turn::PublishedDecision {
    fn from(decision: ProseDecision) -> Self {
        Self {
            title: decision.title,
            rationale: decision.rationale,
            scope: decision.scope,
        }
    }
}

/// The conversation a nested turn ran under, by its place in `sessions`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Nested {
    pub parent: usize,
    pub agent: String,
    pub depth: u32,
}

/// The exact bytes of a bundle file: one line, safe to print, because every
/// character a terminal could act on is spelled as a JSON escape.
pub fn encode(bundle: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    se_types::terminal::write_json_line(&mut bytes, bundle)
        .map_err(|error| crate::scope::unreadable("agent bundle", &error.to_string()))?;
    Ok(bytes)
}

/// Decode bundle file bytes, before anything is known about them but length.
pub fn decode(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(SeError::too_large(
            "agent bundle",
            MAX_BUNDLE_BYTES,
            bytes.len(),
        ));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        SeError::invalid(
            "agent bundle",
            &format!("one JSON object written by `se agent export`; this is not JSON: {error}"),
        )
    })?;
    parse(&value)?;
    Ok(value)
}

/// Bounds and version, for bundles from a file and from a request alike.
fn check(value: &Value) -> Result<()> {
    let size = encode(value)?.len();
    if size > MAX_BUNDLE_BYTES {
        return Err(SeError::too_large("agent bundle", MAX_BUNDLE_BYTES, size));
    }
    if !within_depth(value, MAX_BUNDLE_DEPTH) {
        return Err(SeError::invalid(
            "agent bundle",
            "JSON nested at most 32 levels deep",
        ));
    }
    match value.get("schema").and_then(Value::as_str) {
        Some(BUNDLE_SCHEMA) => Ok(()),
        Some(other) if other.starts_with(BUNDLE_FAMILY) => Err(SeError::new(
            se_types::Detail::FeatureUnavailable(se_types::details::FeatureUnavailable {
                subject: "agent bundle version".into(),
                reason: format!(
                    "this bundle is `{}`, and this StateEngine reads `{BUNDLE_SCHEMA}`",
                    se_types::terminal::line(other)
                ),
                next_step: "Update StateEngine in this home, then import the same file again; or export the agent again with this version.".into(),
            }),
        )
        .with_committed(se_types::ErrorCommitted::No)),
        _ => Err(SeError::invalid(
            "agent bundle",
            "a file written by `se agent export`, whose `schema` is `se.agent-bundle/v1`",
        )),
    }
}

fn within_depth(value: &Value, left: usize) -> bool {
    let Some(left) = left.checked_sub(1) else {
        return false;
    };
    match value {
        Value::Array(items) => items.iter().all(|item| within_depth(item, left)),
        Value::Object(fields) => fields.values().all(|item| within_depth(item, left)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
    }
}

/// Fields the bundle holds that this version does not know, each by its path
/// with list positions left out, and how often it appears.
pub type Unread = BTreeMap<String, u64>;

/// The one reading of a bundle that anything decides on: its bounds and
/// version hold, every object in it is spelled as one, and each field the
/// typed bundle could not hold is counted.
pub fn parse(value: &Value) -> Result<(Bundle, Unread)> {
    check(value)?;
    let bundle = Bundle::deserialize(value).map_err(|error| {
        SeError::invalid(
            "agent bundle",
            &format!("the fields of `{BUNDLE_SCHEMA}`; {error}"),
        )
    })?;
    let kept = serde_json::to_value(&bundle)
        .map_err(|error| crate::scope::unreadable("agent bundle", &error.to_string()))?;
    let mut unread = Unread::new();
    unheld(value, &kept, "", &mut unread)?;
    Ok((bundle, unread))
}

/// Collects what `given` says that `kept` does not. A field spelled out as
/// null or empty says nothing, so leaving it out loses nothing. A list where
/// the format has named fields is refused: its values have no names to go by.
fn unheld(given: &Value, kept: &Value, path: &str, unread: &mut Unread) -> Result<()> {
    match (given, kept) {
        (Value::Object(given), Value::Object(kept)) => {
            for (name, value) in given {
                let path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                match kept.get(name) {
                    Some(kept) => unheld(value, kept, &path, unread)?,
                    None if says_nothing(value) => {}
                    None => *unread.entry(path).or_default() += 1,
                }
            }
        }
        (Value::Array(given), Value::Array(kept)) => {
            let path = format!("{path}[]");
            for (given, kept) in given.iter().zip(kept) {
                unheld(given, kept, &path, unread)?;
            }
        }
        (Value::Array(_), Value::Object(_)) => {
            return Err(SeError::invalid(
                &format!(
                    "agent bundle {}",
                    se_types::terminal::preview_line(path, 256, "…")
                ),
                "an object with named fields, not a list",
            ));
        }
        // Both sides hold the same scalar: the typed bundle was read from it.
        _ => {}
    }
    Ok(())
}

fn says_nothing(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}
