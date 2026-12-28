//! Queue-resident bytes and materialized transaction bytes are distinct limits.
use super::*;
use std::cell::Cell;
pub(crate) fn natural_kind<T>(body: &EventBody<T>) -> bool {
    matches!(
        body,
        EventBody::SessionTurn { .. }
            | EventBody::CaptureSource { .. }
            | EventBody::CaptureProgress { .. }
            | EventBody::CaptureFailed { .. }
            | EventBody::CaptureVerified { .. }
            | EventBody::CaptureSuppressed { .. }
            | EventBody::MessageRead { .. }
            | EventBody::MessageDelivered { .. }
            | EventBody::MessageDismissed { .. }
    )
}
/// Facts only exclusive maintenance may append. Every variant is listed, so a new
/// one cannot compile until its author decides who may write it.
pub(super) fn maintenance_only<T>(body: &EventBody<T>) -> bool {
    use EventBody::*;
    match body {
        RuntimeOwnerEstablished { .. }
        | RuntimeHandoverRecorded { .. }
        | RecoveryRecorded { .. }
        | ErasureRequested { .. }
        | TurnErased { .. }
        | MessageErased { .. }
        | ErasureCompleted { .. } => true,
        ChannelRecorded { .. }
        | RemoteSecurity { .. }
        | RemoteMessageAttributed { .. }
        | RemoteLaunchAttributed { .. }
        | RemoteDelegateAttributed { .. }
        | RemoteMailboxRecorded { .. }
        | ProjectCaptainChanged { .. }
        | CaptainMessageRouted { .. }
        | CoordinationHomeCreated { .. }
        | ChiefDesignated { .. }
        | ProjectAttached { .. }
        | ProjectAttachmentRevoked { .. }
        | ChiefDirectiveRouted { .. }
        | AssignmentOpened { .. }
        | AssignmentTransitioned { .. }
        | ProjectRegistered { .. }
        | ProjectUpdated { .. }
        | ProjectMoved { .. }
        | ProjectRemoved { .. }
        | PrincipalRegistered { .. }
        | PrincipalRenamed { .. }
        | PrincipalRoleUpdated { .. }
        | AgentRetired { .. }
        | AgentMoved { .. }
        | AliasImported { .. }
        | ProfileSaved { .. }
        | GrantRecorded { .. }
        | SessionPrepared { .. }
        | SessionActivated { .. }
        | SessionEnded { .. }
        | SessionRevoked { .. }
        | CredentialIssued { .. }
        | CredentialActivated { .. }
        | CredentialRotated { .. }
        | CredentialRevoked { .. }
        | MessageSent { .. }
        | WorkMessageSent { .. }
        | MessageDelivered { .. }
        | MessageRead { .. }
        | MessageDismissed { .. }
        | MessageSuperseded { .. }
        | DecisionProposed { .. }
        | DecisionRatified { .. }
        | DecisionRejected { .. }
        | DecisionRetracted { .. }
        | DecisionSuperseded { .. }
        | SessionTurn { .. }
        | SessionTurnPublished { .. }
        | CaptureSource { .. }
        | CaptureProgress { .. }
        | CaptureVerified { .. }
        | CaptureFailed { .. }
        | CaptureSuppressed { .. }
        | ProcessRegistered { .. }
        | ProcessTransition { .. }
        | WorkingStateSet { .. }
        | CursorRecorded { .. }
        | CursorAcknowledged { .. }
        | EffectRequested { .. }
        | EffectOffered { .. }
        | EffectSettled { .. }
        | IntegrationRecorded { .. }
        | BackupRecorded { .. }
        | ImportStarted { .. }
        | ImportProgress { .. }
        | ImportFinished { .. }
        | ImportUnreadable { .. }
        | LegacyRetained { .. } => false,
    }
}
/// Most events an ordinary operation commits.
pub(super) const BATCH_MAX_EVENTS: usize = 64;
/// Most events and materialized bytes this batch may hold. Only an agent
/// import, whose whole history must commit together, has the larger ones.
pub(super) fn batch_limits(batch: &AtomicBatch) -> (usize, usize) {
    use crate::import::{AGENT_IMPORT_MAX_BYTES, AGENT_IMPORT_MAX_EVENTS, is_transfer};
    if is_transfer(batch) {
        (AGENT_IMPORT_MAX_EVENTS, AGENT_IMPORT_MAX_BYTES)
    } else {
        (BATCH_MAX_EVENTS, 2 * 1024 * 1024)
    }
}
pub(crate) fn batch_sizes(batch: &AtomicBatch) -> StoreResult<(usize, usize)> {
    let mut resident = 0usize;
    let mut materialized = 0usize;
    for event in &batch.events {
        let inline = Cell::new(0usize);
        let staged = Cell::new(0usize);
        let metadata = descriptor(&event.body, |text| {
            match text {
                InputText::Inline(text) => inline.set(inline.get().saturating_add(text.len())),
                InputText::Staged(text) => {
                    staged.set(staged.get().saturating_add(text.byte_length() as usize))
                }
            }
            Ok(String::new())
        })?
        .len()
            + 512;
        resident = resident
            .saturating_add(metadata)
            .saturating_add(inline.get());
        materialized = materialized
            .saturating_add(metadata)
            .saturating_add(inline.get())
            .saturating_add(staged.get());
    }
    let (events, bytes) = batch_limits(batch);
    if batch.events.is_empty() || batch.events.len() > events || materialized > bytes {
        return Err(fail(
            StoreErrorCode::BodyTooLarge,
            format!("batch exceeds {events} events or {bytes} materialized bytes"),
        ));
    }
    Ok((resident, materialized))
}
