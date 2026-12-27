//! Provider metadata is durable capture evidence, separate from chat prose.
pub mod tool;
use crate::{commit::Cx, scope, store_error::store_error};
use schemars::JsonSchema;
use se_store::{EventBody, Snapshot, StoredEvent, StoredText};
use se_types::{AgentId, Body, EventId, Read, Result, SeError, SessionId};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub offset: u64,
    pub length: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: String,
    pub kind: String,
    pub subtype: Option<String>,
    /// Canonical provider system text, including execution failures, and the
    /// summary that came with a compaction. A [`View`] leaves that one out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub position: Position,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_position: Option<Position>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_position: Option<Position>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued_input: Option<super::queued_input::QueuedInput>,
    /// Native tool evidence; its provider-specific JSON is not a new input door.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<serde_json::Value>")]
    pub captured_tool: Option<tool::Observation>,
    pub kind_truncated: bool,
    pub subtype_truncated: bool,
}
impl Record {
    pub fn new(kind: &str, subtype: Option<&str>) -> Self {
        let label = |v: &str| v.chars().take(128).collect::<String>();
        let k = label(kind);
        let sub = subtype.map(label);
        Self {
            schema: "se.transcript-event/v1".into(),
            kind_truncated: k.len() != kind.len(),
            subtype_truncated: subtype
                .zip(sub.as_deref())
                .is_some_and(|(a, b)| a.len() != b.len()),
            kind: k,
            subtype: sub,
            message: None,
            queued_input: None,
            captured_tool: None,
            count: None,
            first_position: None,
            last_position: None,
            position: Position {
                offset: 0,
                length: 0,
            },
        }
    }
    pub fn validate_evidence(&self, evidence: &se_store::SourceEvidence) -> Result<()> {
        let end = evidence.offset.checked_add(evidence.length);
        let bounded = |p: &Position| {
            p.length > 0
                && p.offset >= evidence.offset
                && p.offset
                    .checked_add(p.length)
                    .zip(end)
                    .is_some_and(|(a, b)| a <= b)
        };
        let valid = match (self.count, &self.first_position, &self.last_position) {
            (None, None, None) if self.captured_tool.is_some() => bounded(&self.position),
            (None, None, None) => {
                bounded(&self.position)
                    && self.position.offset.checked_add(self.position.length) == end
            }
            (Some(count), Some(first), Some(last)) => {
                count > 0
                    && count <= evidence.length
                    && bounded(first)
                    && bounded(last)
                    && first.offset <= last.offset
                    && self.position == *last
            }
            _ => false,
        };
        if let Some(queued) = &self.queued_input {
            queued.validate()?;
            if self.count.is_some() {
                return Err(SeError::invalid(
                    "queued input",
                    "individual provenance, never a counted aggregate",
                ));
            }
        }
        if let Some(tool) = &self.captured_tool {
            if self.kind != "captured-tool"
                || self.count.is_some()
                || self.queued_input.is_some()
                || self.position != tool.position
            {
                return Err(SeError::invalid(
                    "captured tool",
                    "individual exact tool provenance",
                ));
            }
            tool.validate_binding(
                &tool.session,
                &tool.agent,
                tool.provider,
                tool.source,
                evidence,
            )?;
        }
        if !valid {
            return Err(scope::unreadable(
                "transcript metadata",
                "the recorded positions/count differ from native source evidence",
            ));
        }
        Ok(())
    }
    pub fn is_compaction(&self) -> bool {
        matches!(self.kind.as_str(), "compact_boundary" | "compacted")
            || self.kind == "system" && self.subtype.as_deref() == Some("compact_boundary")
    }
    pub fn body(&self) -> Result<Body> {
        Body::new(
            serde_json::to_string(self)
                .map_err(|e| scope::unreadable("transcript metadata", &e.to_string()))?,
        )
    }
    pub fn decode(text: &str) -> Result<Self> {
        let value: Self = serde_json::from_str(text)
            .map_err(|e| scope::unreadable("transcript metadata", &e.to_string()))?;
        if value.schema != "se.transcript-event/v1"
            || value.kind.len() > 512
            || value.subtype.as_ref().is_some_and(|s| s.len() > 512)
        {
            return Err(SeError::invalid(
                "transcript metadata",
                "the bounded v1 record schema",
            ));
        }
        Ok(value)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TranscriptEvent {
    pub event_id: EventId,
    pub session_id: SessionId,
    #[serde(flatten)]
    pub record: Record,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct View {
    pub transcript_events: Read<Vec<TranscriptEvent>>,
    /// Exact count omitted from the newest twenty records.
    pub transcript_events_omitted: Read<u64>,
    pub last_compaction: Read<TranscriptEvent>,
    #[serde(skip)]
    #[schemars(skip)]
    pub(super) compacted: Option<Compacted>,
}
/// Where the store holds the last compaction. What the provider wrote about it
/// came with it, or else follows it as a turn.
#[derive(Clone, Debug)]
pub(super) struct Compacted {
    pub at: se_store::StorePosition,
    pub header: se_store::EventHeader,
    pub session: SessionId,
    /// The transcript it was read from, when the provider keeps one.
    pub path: Option<se_types::NativePath>,
    pub summary: Option<String>,
}
impl View {
    /// Whether the last compaction's summary came in its record. It is no turn
    /// then, so no count of turns left out covers it.
    pub(super) fn summary_apart(&self) -> bool {
        let last = self.compacted.as_ref();
        last.is_some_and(|last| last.summary.is_some())
    }
}
impl Default for View {
    fn default() -> Self {
        Self {
            transcript_events: Read::Unknown {
                what: "Transcript metadata has not been read".into(),
            },
            transcript_events_omitted: Read::Unknown {
                what: "Transcript metadata has not been counted".into(),
            },
            last_compaction: Read::Unknown {
                what: "Compaction metadata has not been read".into(),
            },
            compacted: None,
        }
    }
}
pub(super) fn event(value: StoredEvent) -> Result<TranscriptEvent> {
    let EventBody::SessionTurn {
        session,
        agent,
        provider,
        role: se_store::Role::System,
        text: StoredText::Present(text),
        vendor_ref,
        evidence,
        ..
    } = value.body
    else {
        return Err(scope::unreadable(
            "transcript metadata",
            "the stored metadata body is unavailable",
        ));
    };
    if !vendor_ref.starts_with(se_store::TRANSCRIPT_EVENT_PREFIX) {
        return Err(scope::unreadable(
            "transcript metadata",
            "the stored identity is not a provider metadata record",
        ));
    }
    let record = Record::decode(text.as_str())?;
    record.validate_evidence(&evidence)?;
    if let Some(tool) = &record.captured_tool {
        tool.validate_binding(&session, &agent, provider, tool.source, &evidence)?;
    }
    Ok(TranscriptEvent {
        event_id: value.header.event,
        session_id: session,
        record,
    })
}
/// A compaction's summary is a person's to erase, and its record goes with it.
fn erased(value: &StoredEvent) -> bool {
    let EventBody::SessionTurn { text, .. } = &value.body else {
        return false;
    };
    matches!(text, StoredText::Erased { .. })
}
fn without_summary(mut event: TranscriptEvent) -> (TranscriptEvent, Option<String>) {
    let compaction = event.record.is_compaction();
    let summary = event.record.message.take_if(|_| compaction);
    (event, summary)
}
pub(super) fn read<R: Snapshot>(
    agent: &AgentId,
    session: Option<SessionId>,
    cx: &mut Cx<'_, R>,
) -> View {
    let result = (|| {
        let value = cx
            .read
            .transcript_events(
                agent.clone(),
                session,
                super::continuity::metadata_budget()?,
            )
            .map_err(|e| store_error(&e))?;
        let (gone, events): (Vec<_>, Vec<_>) = value.events.into_iter().partition(erased);
        let events = events
            .into_iter()
            .map(|value| event(value).map(|event| without_summary(event).0))
            .collect::<Result<Vec<_>>>()?;
        let mut compacted = None;
        let last = match value.last_compaction.into_present() {
            Ok(value) if erased(&value) => Read::Absent {
                checked: format!(
                    "recorded provider compaction; the last one ({}) was erased",
                    value.header.event
                ),
            },
            Ok(value) => {
                let (at, header) = (value.position.clone(), value.header.clone());
                let path = match &value.body {
                    EventBody::SessionTurn { evidence, .. } => evidence.path.clone(),
                    _ => None,
                };
                let (value, summary) = without_summary(event(value)?);
                compacted = Some(Compacted {
                    at,
                    header,
                    session: value.session_id.clone(),
                    path,
                    summary,
                });
                Read::Present { value }
            }
            Err(other) => other,
        };
        Ok::<_, SeError>(View {
            transcript_events: Read::Present { value: events },
            transcript_events_omitted: Read::Present {
                value: value.omitted.saturating_add(gone.len() as u64),
            },
            last_compaction: last,
            compacted,
        })
    })();
    result.unwrap_or_else(|error| View {
        transcript_events: Read::Unreadable {
            source: "transcript metadata".into(),
            reason: error.to_string(),
            error: Some(Box::new(error.body.clone())),
        },
        transcript_events_omitted: Read::Unreadable {
            source: "transcript metadata count".into(),
            reason: error.to_string(),
            error: Some(Box::new(error.body.clone())),
        },
        last_compaction: Read::Unreadable {
            source: "compaction metadata".into(),
            reason: error.to_string(),
            error: Some(Box::new(error.body)),
        },
        compacted: None,
    })
}
