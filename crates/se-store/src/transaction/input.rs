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
    if batch.events.is_empty() || batch.events.len() > 64 || materialized > 2 * 1024 * 1024 {
        return Err(fail(
            StoreErrorCode::BodyTooLarge,
            "batch exceeds 64 events or 2 MiB materialized bytes",
        ));
    }
    Ok((resident, materialized))
}
