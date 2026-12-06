//! How a running external bridge's previous seat ended, read from the store as
//! the Owner. Only an ending the store proves came from the host stopping lets
//! the bridge approve its own fresh claim; an Owner revoke, an expiry, a
//! disconnect or anything unreadable keeps the new claim waiting.
use se_store::{EventBody, ReadStore as _, Scope, Snapshot as _, StoredText};
use se_types::{ProjectId, Read, SessionId};

/// The previous seat's ending, as far as the store shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PriorEnding {
    /// The host stopped: the seat is still recorded active from an older host
    /// generation, or it was revoked for a host shutdown or restart.
    HostStopped,
    /// The store proves another ending: an Owner revoke, an expiry, a
    /// disconnect, or an ordinary session end.
    Other,
    /// The record is absent or unreadable, so nothing is proven.
    Unknown,
}

/// Read `session`'s record in `project` from `state_home` as the Owner.
/// `old_generation` is the host generation the bridge last bound on.
pub(super) fn prior_ending(
    state_home: &std::path::Path,
    project: &ProjectId,
    session: &SessionId,
    old_generation: u64,
) -> PriorEnding {
    let Ok((reader, mut admission)) = crate::route::select::owner_registry(state_home) else {
        return PriorEnding::Unknown;
    };
    admission.scope = Scope::Project(project.clone());
    let Ok(mut snapshot) = reader.snapshot(se_core::admission::read_scope(&admission)) else {
        return PriorEnding::Unknown;
    };
    let ending = match snapshot.session(session.clone()) {
        Ok(Read::Present { value }) => classify(&value, old_generation),
        _ => PriorEnding::Unknown,
    };
    match snapshot.close() {
        Ok(()) => ending,
        Err(_) => PriorEnding::Unknown,
    }
}

fn classify(record: &se_store::ProjectionRecord, old_generation: u64) -> PriorEnding {
    let original = record.original.as_deref().unwrap_or(&record.current);
    match &record.current.body {
        EventBody::SessionActivated { .. } => match &original.body {
            EventBody::SessionPrepared {
                surface: Some(se_store::SessionSurface::External),
                generation,
                ..
            } if *generation <= old_generation => PriorEnding::HostStopped,
            _ => PriorEnding::Unknown,
        },
        EventBody::SessionRevoked {
            reason: StoredText::Present(reason),
            ..
        } if reason == se_host::external::HOST_SHUTDOWN_REASON
            || reason == se_host::external::HOST_GENERATION_EXITED_REASON =>
        {
            PriorEnding::HostStopped
        }
        EventBody::SessionRevoked { .. } | EventBody::SessionEnded { .. } => PriorEnding::Other,
        _ => PriorEnding::Unknown,
    }
}
