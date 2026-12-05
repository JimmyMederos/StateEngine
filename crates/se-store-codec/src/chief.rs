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
        _ => return Err(invalid("coordination metadata dispatch")),
    })
}

/// Decode one coordination kind from its stored facts, or `None` for any
/// other kind.
pub fn decode<T>(kind: &str, v: &Value) -> StoreResult<Option<EventBody<T>>> {
    Ok(Some(match kind {
        "coordination.home_created" => CoordinationHomeCreated {
            home: field(v, "home")?,
            name: field(v, "name")?,
            owner: field(v, "owner")?,
            expected: field(v, "expected")?,
        },
        "chief.designated" => ChiefDesignated {
            home: field(v, "home")?,
            chief: field(v, "chief")?,
            expected: field(v, "expected")?,
        },
        "project.attached" => ProjectAttached {
            project: field(v, "project")?,
            home: field(v, "home")?,
            expected: field(v, "expected")?,
        },
        "project.attachment_revoked" => ProjectAttachmentRevoked {
            project: field(v, "project")?,
            home: field(v, "home")?,
            expected: field(v, "expected")?,
        },
        _ => return Ok(None),
    }))
}
