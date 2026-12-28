//! The one event that closes an agent because it now lives in another home.
use super::EventBody;
use se_types::AgentId;

impl<T> EventBody<T> {
    /// The agent this event moved away, where to, and the newest change its
    /// copy holds. A new event kind has to say here that it is not a move.
    pub fn agent_moved(&self) -> Option<(&AgentId, &str, u64)> {
        match self {
            Self::AgentMoved { agent, to, through } => Some((agent, to, *through)),
            Self::SessionPrepared { .. }
            | Self::SessionActivated { .. }
            | Self::SessionEnded { .. }
            | Self::SessionRevoked { .. }
            | Self::RemoteSecurity { .. }
            | Self::RemoteMessageAttributed { .. }
            | Self::RemoteLaunchAttributed { .. }
            | Self::RemoteDelegateAttributed { .. }
            | Self::RemoteMailboxRecorded { .. }
            | Self::ProjectCaptainChanged { .. }
            | Self::CoordinationHomeCreated { .. }
            | Self::ChiefDesignated { .. }
            | Self::ProjectAttached { .. }
            | Self::ProjectAttachmentRevoked { .. }
            | Self::ChiefDirectiveRouted { .. }
            | Self::AssignmentOpened { .. }
            | Self::AssignmentTransitioned { .. }
            | Self::CaptainMessageRouted { .. }
            | Self::ProjectRegistered { .. }
            | Self::ProjectUpdated { .. }
            | Self::ProjectMoved { .. }
            | Self::ProjectRemoved { .. }
            | Self::PrincipalRegistered { .. }
            | Self::PrincipalRenamed { .. }
            | Self::PrincipalRoleUpdated { .. }
            | Self::AgentRetired { .. }
            | Self::AliasImported { .. }
            | Self::ProfileSaved { .. }
            | Self::GrantRecorded { .. }
            | Self::CredentialIssued { .. }
            | Self::CredentialActivated { .. }
            | Self::CredentialRevoked { .. }
            | Self::CredentialRotated { .. }
            | Self::MessageSent { .. }
            | Self::WorkMessageSent { .. }
            | Self::MessageDelivered { .. }
            | Self::MessageRead { .. }
            | Self::MessageDismissed { .. }
            | Self::MessageSuperseded { .. }
            | Self::DecisionProposed { .. }
            | Self::DecisionRatified { .. }
            | Self::DecisionRejected { .. }
            | Self::DecisionRetracted { .. }
            | Self::DecisionSuperseded { .. }
            | Self::SessionTurn { .. }
            | Self::SessionTurnPublished { .. }
            | Self::CaptureSource { .. }
            | Self::CaptureProgress { .. }
            | Self::CaptureFailed { .. }
            | Self::CaptureVerified { .. }
            | Self::CaptureSuppressed { .. }
            | Self::ProcessRegistered { .. }
            | Self::ProcessTransition { .. }
            | Self::WorkingStateSet { .. }
            | Self::CursorRecorded { .. }
            | Self::CursorAcknowledged { .. }
            | Self::EffectRequested { .. }
            | Self::EffectOffered { .. }
            | Self::EffectSettled { .. }
            | Self::IntegrationRecorded { .. }
            | Self::ChannelRecorded { .. }
            | Self::RuntimeOwnerEstablished { .. }
            | Self::RuntimeHandoverRecorded { .. }
            | Self::BackupRecorded { .. }
            | Self::ImportStarted { .. }
            | Self::ImportProgress { .. }
            | Self::ImportFinished { .. }
            | Self::ImportUnreadable { .. }
            | Self::LegacyRetained { .. }
            | Self::TurnErased { .. }
            | Self::MessageErased { .. }
            | Self::ErasureRequested { .. }
            | Self::ErasureCompleted { .. }
            | Self::RecoveryRecorded { .. } => None,
        }
    }
}
