//! Stored facts for the coordination home and its Owner-granted attachments.
use super::*;
use EventBody::*;

pub fn metadata<T>(body: &EventBody<T>) -> StoreResult<(&'static str, Value)> {
    Ok(match body {
        CoordinationHomeCreated {
            home,
            name,
            owner,
            expected,
        } => (
            "coordination.home_created",
            json!({"home":home,"name":name,"owner":owner,"expected":expected}),
        ),
        ChiefDesignated {
            home,
            chief,
            expected,
        } => (
            "chief.designated",
            json!({"home":home,"chief":chief,"expected":expected}),
        ),
        ProjectAttached {
            project,
            home,
            expected,
        } => (
            "project.attached",
            json!({"project":project,"home":home,"expected":expected}),
        ),
        ProjectAttachmentRevoked {
            project,
            home,
            expected,
        } => (
            "project.attachment_revoked",
            json!({"project":project,"home":home,"expected":expected}),
        ),
        ChiefDirectiveRouted {
            message_event,
            chief,
            captain,
        } => (
            "chief.directive_routed",
            json!({"message_event":message_event,"chief":chief,"captain":captain}),
        ),
        _ => return Err(invalid("coordination metadata dispatch")),
    })
}

/// Decode one coordination kind from its stored facts, or `None` for any
/// other kind.
pub fn decode<T>(
    kind: &str,
    v: &Value,
    project: impl Fn(String) -> StoreResult<se_types::ProjectId>,
) -> StoreResult<Option<EventBody<T>>> {
    Ok(Some(match kind {
        "coordination.home_created" => CoordinationHomeCreated {
            home: project(field(v, "home")?)?,
            name: field(v, "name")?,
            owner: field(v, "owner")?,
            expected: field(v, "expected")?,
        },
        "chief.designated" => ChiefDesignated {
            home: project(field(v, "home")?)?,
            chief: field(v, "chief")?,
            expected: field(v, "expected")?,
        },
        "project.attached" => ProjectAttached {
            project: project(field(v, "project")?)?,
            home: project(field(v, "home")?)?,
            expected: field(v, "expected")?,
        },
        "project.attachment_revoked" => ProjectAttachmentRevoked {
            project: project(field(v, "project")?)?,
            home: project(field(v, "home")?)?,
            expected: field(v, "expected")?,
        },
        "chief.directive_routed" => ChiefDirectiveRouted {
            message_event: field(v, "message_event")?,
            chief: field(v, "chief")?,
            captain: field(v, "captain")?,
        },
        _ => return Ok(None),
    }))
}
