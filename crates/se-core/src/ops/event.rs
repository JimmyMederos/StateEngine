//! Exact public history reads. Snapshot enforces project/privacy and excludes
//! runtime-private facts before any public payload is constructed.
use super::{ActorRef, Named, Writer, inputs::Validate, receipt};
use crate::{commit::Cx, scope, store_error::store_error};
use schemars::JsonSchema;
use se_store::{EventBody, PositionPurpose, Scope, Snapshot, StoredEvent, WriterModeValue};
use se_types::{Cursor, EventId, ProjectId, Read, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventRead {
    pub event_id: String,
    /// Optional UTF-8 byte offset into a large text payload (`text`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// Optional JSON-serialized byte ceiling for a large text payload slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
}
impl Validate for EventRead {
    fn validate(&self) -> Result<()> {
        super::inputs::bounded("event_id", &self.event_id, 512, false)?;
        if self.max_bytes == Some(0) {
            return Err(se_types::SeError::invalid(
                "max_bytes",
                "a positive byte budget",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HistoryEvent {
    pub event_id: EventId,
    pub position: Cursor,
    pub kind: String,
    pub recorded_at: String,
    pub project: Named<ProjectId>,
    pub actor: ActorRef,
    pub writer: Writer,
    pub read_at: Cursor,
    pub payload: serde_json::Value,
}
/// Present events retain Appendix A.14's flat family. Other states preserve the
/// canonical Read shape rather than manufacturing a payload or not-found error.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum EventOutput {
    Present(HistoryEvent),
    Other(Read<HistoryEvent>),
}
pub fn read<R: Snapshot>(input: EventRead, cx: &mut Cx<'_, R>) -> Result<EventOutput> {
    input.validate()?;
    scope::project(cx.admission)?;
    let registry = cx.read.legacy_registry().map_err(|e| store_error(&e))?;
    let id = EventId::from_legacy(input.event_id.clone())
        .or_else(|_| EventId::from_registered_legacy_input(input.event_id, &registry))?;
    drop(registry);
    let event = match cx.read.event(id).map_err(|e| store_error(&e))? {
        Read::Present { value } => value,
        Read::Absent { checked } => return Ok(EventOutput::Other(Read::Absent { checked })),
        Read::Unreadable {
            source,
            reason,
            error,
        } => {
            return Ok(EventOutput::Other(Read::Unreadable {
                source,
                reason,
                error,
            }));
        }
        Read::Unknown { what } => return Ok(EventOutput::Other(Read::Unknown { what })),
    };
    let mut projected = project_event(event, cx)?;
    if input.offset.is_some() || input.max_bytes.is_some() {
        slice_event_text(&mut projected.payload, input.offset, input.max_bytes)?;
    }
    Ok(EventOutput::Present(projected))
}

const DEFAULT_EVENT_TEXT_SLICE_BYTES: usize = 256 * 1024;

pub(super) fn terminal_json_len(value: &str) -> Result<usize> {
    let mut buf = Vec::new();
    se_types::terminal::write_json(&mut buf, &value)
        .map_err(|e| scope::unreadable("event text encoding", &e.to_string()))?;
    Ok(buf.len())
}

fn text_container_mut(
    payload: &mut serde_json::Value,
) -> Option<&mut serde_json::Map<String, serde_json::Value>> {
    let root = payload.as_object_mut()?;
    for key in ["body", "prose"] {
        if root
            .get(key)
            .and_then(serde_json::Value::as_object)
            .is_some_and(|obj| {
                obj.get("text")
                    .and_then(serde_json::Value::as_str)
                    .is_some()
            })
        {
            return root.get_mut(key).and_then(serde_json::Value::as_object_mut);
        }
    }
    None
}

pub(super) fn sliceable_text(payload: &serde_json::Value) -> Option<&str> {
    let root = payload.as_object()?;
    for key in ["body", "prose"] {
        if let Some(text) = root
            .get(key)
            .and_then(serde_json::Value::as_object)
            .and_then(|obj| obj.get("text"))
            .and_then(serde_json::Value::as_str)
        {
            return Some(text);
        }
    }
    None
}

pub(super) fn slice_event_text(
    payload: &mut serde_json::Value,
    offset: Option<u64>,
    max_bytes: Option<u32>,
) -> Result<()> {
    let Some(obj) = text_container_mut(payload) else {
        if offset.is_some_and(|n| n > 0) {
            return Err(se_types::SeError::invalid(
                "offset",
                "an event with a text body",
            ));
        }
        return Ok(());
    };
    let Some(full) = obj.get("text").and_then(serde_json::Value::as_str) else {
        return Ok(());
    };
    let start = usize::try_from(offset.unwrap_or(0))
        .map_err(|_| se_types::SeError::invalid("offset", "within the event text length"))?;
    if start > full.len() || !full.is_char_boundary(start) {
        return Err(se_types::SeError::invalid(
            "offset",
            "a UTF-8 character boundary within the event text",
        ));
    }
    let limit = max_bytes.map_or(DEFAULT_EVENT_TEXT_SLICE_BYTES, |n| n as usize);
    let tail = &full[start..];
    let slice_len = if terminal_json_len(tail)? <= limit {
        tail.len()
    } else {
        let mut lo = 0usize;
        let mut hi = tail.len().min(limit);
        while hi > 0 && !tail.is_char_boundary(hi) {
            hi -= 1;
        }
        while lo < hi {
            let mut mid = lo + (hi - lo).div_ceil(2);
            while mid > lo && !tail.is_char_boundary(mid) {
                mid -= 1;
            }
            if mid == lo {
                let step = tail[lo..].chars().next().map_or(0, char::len_utf8);
                if step == 0 || lo + step > hi {
                    break;
                }
                mid = lo + step;
            }
            if terminal_json_len(&tail[..mid])? <= limit {
                lo = mid;
            } else {
                hi = mid - 1;
                while hi > lo && !tail.is_char_boundary(hi) {
                    hi -= 1;
                }
            }
        }
        if lo == 0 && !tail.is_empty() {
            let first = tail.chars().next().map_or(0, char::len_utf8);
            let needed = terminal_json_len(&tail[..first])?;
            return Err(se_types::SeError::too_large("event text", limit, needed));
        }
        lo
    };
    let end = start + slice_len;
    let total = if obj.get("complete") == Some(&serde_json::Value::Bool(false)) {
        obj.get("bytes")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(full.len())
    } else {
        full.len()
    };
    if start == 0 && end == full.len() && total == full.len() {
        return Ok(());
    }
    let chunk = full[start..end].to_owned();
    obj.insert("text".into(), serde_json::Value::String(chunk));
    obj.insert("bytes".into(), serde_json::json!(total));
    obj.insert("offset".into(), serde_json::json!(start));
    obj.insert("complete".into(), serde_json::json!(false));
    if end < total {
        obj.insert("next_offset".into(), serde_json::json!(end));
    } else {
        obj.remove("next_offset");
    }
    Ok(())
}

/// Shared complete public projection for exact reads and paged history. The
/// input must come from this same admitted snapshot; scope is checked again.
pub fn project_event<R: Snapshot>(event: StoredEvent, cx: &mut Cx<'_, R>) -> Result<HistoryEvent> {
    let project = scope::project(cx.admission)?.clone();
    if event.header.scope != Scope::Project(project.clone()) {
        return Err(scope::unreadable(
            "event scope",
            "exact event returned outside the authorized project",
        ));
    }
    let project_record = scope::require_present(
        cx.read
            .project(project.clone())
            .map_err(|e| store_error(&e))?,
        "event project metadata",
        "Read the event's project metadata in the same data home, then retry this exact event ID.",
    )?;
    let metadata = if let EventBody::ProjectRemoved {
        project: removed, ..
    } = &project_record.current.body
    {
        if removed != &project {
            return Err(scope::unreadable(
                "event project",
                "tombstone identity differs from the admitted project",
            ));
        }
        &project_record
            .original
            .as_deref()
            .ok_or_else(|| {
                scope::unreadable("event project", "retained registration is unavailable")
            })?
            .body
    } else {
        &project_record.current.body
    };
    let name = match metadata {
        EventBody::ProjectRegistered {
            project: registered,
            name,
            ..
        }
        | EventBody::ProjectUpdated {
            project: registered,
            name,
            ..
        }
        | EventBody::ProjectMoved {
            project: registered,
            name,
            ..
        }
        | EventBody::CoordinationHomeCreated {
            home: registered,
            name,
            ..
        } if registered == &project => name.clone(),
        _ => {
            return Err(scope::unreadable(
                "event project",
                "matching project registration metadata is unavailable",
            ));
        }
    };
    let actor = receipt::actor_ref(cx.read, &event.header.actor)?;
    let position = cx
        .read
        .position_cursor(&event.position, PositionPurpose::History)
        .map_err(|e| store_error(&e))?;
    // The checked source is this exact visible event, not a private/global head.
    let read_at = cx
        .read
        .position_cursor(&event.position, PositionPurpose::Checked)
        .map_err(|e| store_error(&e))?;
    let (kind, mut payload) = payload::public(&event, cx.read)?;
    if event.header.door == se_store::Door::Import {
        say_when(&event, &mut payload)?;
    }
    let writer = match event.writer.kind() {
        se_store::WriterKind::Direct => Writer::Direct,
        se_store::WriterKind::Host { generation } => Writer::Host {
            host_generation: generation.to_string(),
        },
    };
    Ok(HistoryEvent {
        event_id: event.header.event,
        position,
        kind: kind.into(),
        recorded_at: receipt::timestamp(event.recorded_at_us)?,
        project: Named { id: project, name },
        actor,
        writer,
        read_at,
        payload,
    })
}

/// Imported history tells its source time, unless its payload already does: a
/// published turn says when its harness reported it.
fn say_when(event: &StoredEvent, payload: &mut serde_json::Value) -> Result<()> {
    let fields = payload
        .as_object_mut()
        .ok_or_else(|| scope::unreadable("imported history", "public payload is not an object"))?;
    if !fields.contains_key("occurred_at") {
        fields.insert(
            "occurred_at".into(),
            serde_json::to_value(receipt::timestamp(event.header.occurred_at_us)?)
                .map_err(|e| scope::unreadable("historical source time", &e.to_string()))?,
        );
    }
    Ok(())
}

#[path = "event/payload.rs"]
mod payload;
