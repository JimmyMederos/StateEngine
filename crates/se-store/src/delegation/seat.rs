//! The calling session behind an agent's creation or launch write.
use crate::{error::*, identity::key, *};
use rusqlite::{Connection, OptionalExtension, params};

/// Refuse in the write transaction when the session this call was admitted
/// under has ended or been revoked since: a caller that is gone would never
/// stop the child, and its own ending has already looked for children to stop.
/// An admission that names no session has no seat to lose.
pub(super) fn require_live(
    c: &Connection,
    (project, scope): (&[u8], &[u8]),
    caller: &[u8],
    admission: &Admission,
) -> StoreResult<()> {
    let Some(session) = &admission.session else {
        return Ok(());
    };
    let session = key(c, "session", session.as_str(), scope, false)?;
    let state: Option<String> = c
        .query_row(
            "SELECT state FROM sessions WHERE project_id=? AND agent_id=? AND session_id=?",
            params![project, caller, session],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    if matches!(state.as_deref(), Some("prepared" | "active")) {
        return Ok(());
    }
    let mut error = fail(
        StoreErrorCode::InvalidTransition,
        "the calling session has ended or was revoked, so it can no longer start agents",
    );
    error.remedy.text =
        "Reconnect or relaunch the calling agent, then start the work again with a new key.".into();
    Err(error)
}
