use super::*;

/// Closed version-1 persisted kind catalogue. Body text is supplied by T once.
/// Exact closed storage/wire kinds; codec spellings are section 20's catalogue.
/// SessionTurn is `session.turn`; general settings have no storage event kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    RemoteSecurity,
    RemoteMessageAttributed,
    RemoteLaunchAttributed,
    RemoteDelegateAttributed,
    RemoteMailboxRecorded,
    ProjectCaptainChanged,
    CoordinationHomeCreated,
    ChiefDesignated,
    ProjectAttached,
    ProjectAttachmentRevoked,
    ChiefDirectiveRouted,
    AssignmentOpened,
    AssignmentTransitioned,
    CaptainMessageRouted,
    ProjectRegistered,
    ProjectUpdated,
    ProjectMoved,
    ProjectRemoved,
    PrincipalRegistered,
    PrincipalRenamed,
    PrincipalRoleUpdated,
    AgentRetired,
    AgentMoved,
    AliasImported,
    ProfileSaved,
    GrantRecorded,
    SessionPrepared,
    SessionActivated,
    SessionEnded,
    SessionRevoked,
    CredentialIssued,
    CredentialActivated,
    CredentialRevoked,
    CredentialRotated,
    MessageSent,
    WorkMessageSent,
    MessageDelivered,
    MessageRead,
    MessageDismissed,
    MessageSuperseded,
    DecisionProposed,
    DecisionRatified,
    DecisionRejected,
    DecisionRetracted,
    DecisionSuperseded,
    SessionTurn,
    SessionTurnPublished,
    CaptureSource,
    CaptureProgress,
    CaptureFailed,
    CaptureVerified,
    CaptureSuppressed,
    ProcessRegistered,
    ProcessTransition,
    WorkingStateSet,
    CursorRecorded,
    CursorAcknowledged,
    EffectRequested,
    EffectOffered,
    EffectSettled,
    IntegrationRecorded,
    ChannelRecorded,
    RuntimeOwnerEstablished,
    RuntimeHandoverRecorded,
    BackupRecorded,
    ImportStarted,
    ImportProgress,
    ImportFinished,
    ImportUnreadable,
    LegacyRetained,
    TurnErased,
    MessageErased,
    ErasureRequested,
    ErasureCompleted,
    RecoveryRecorded,
}

/// Recorded harness binding on a `SessionPrepared` event.
///
/// Legacy pre-reconfiguration sessions omitted `"harness"` from `aux_data`
/// (`Unrecorded`), whereas new sessions always write `"harness"` (explicit
/// `null` for native/generic `[acp]` harnesses, or the named harness string).
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum SessionHarness {
    #[default]
    Unrecorded,
    Recorded(Option<String>),
}

#[derive(Clone)]
pub enum EventBody<T> {
    /// A retired messaging-channel fact. The stored payload is retained exactly
    /// as an older build committed it so history stays readable; nothing in this
    /// build interprets or records one, so it is kept as inert JSON.
    ChannelRecorded {
        change: serde_json::Value,
    },
    RemoteSecurity {
        transition: crate::contract::remote::SecurityTransition,
    },
    RemoteMessageAttributed {
        record: crate::contract::remote::MessageAttribution,
    },
    RemoteLaunchAttributed {
        record: crate::contract::remote::LaunchAttribution,
    },
    RemoteDelegateAttributed {
        record: crate::contract::remote::DelegateAttribution,
    },
    RemoteMailboxRecorded {
        change: crate::contract::remote::MailboxChange,
    },
    ProjectCaptainChanged {
        project: ProjectId,
        captain: Option<Actor>,
        expected: Expected,
    },
    CaptainMessageRouted {
        message_event: EventId,
        captain: Actor,
    },
    /// The data home's one rootless coordination home, created by its Owner
    /// in the home's own scope. It is never a repository project.
    CoordinationHomeCreated {
        home: ProjectId,
        name: String,
        owner: HumanId,
        expected: Expected,
    },
    /// The coordination home agent that acts as Chief of Staff.
    ChiefDesignated {
        home: ProjectId,
        chief: AgentId,
        expected: Expected,
    },
    /// The project's Owner grants the Chief of Staff this project.
    ProjectAttached {
        project: ProjectId,
        home: ProjectId,
        expected: Expected,
    },
    /// The project's Owner withdraws that grant; it takes effect at once.
    ProjectAttachmentRevoked {
        project: ProjectId,
        home: ProjectId,
        expected: Expected,
    },
    /// Written with the Owner's Chief of Staff directive so the store checks,
    /// in the same transaction, that the project is still attached to `chief`
    /// and `captain` is still its active agent captain.
    ChiefDirectiveRouted {
        message_event: EventId,
        chief: ChiefRef,
        captain: AgentId,
    },
    AssignmentOpened {
        project: ProjectId,
        assignment: EventId,
        assignee: AgentId,
        captain: Option<Actor>,
        floor_event: EventId,
        expected: Expected,
    },
    AssignmentTransitioned {
        assignment: EventId,
        action: crate::contract::assignment::AssignmentTransition,
        captain: Option<Actor>,
        floor_event: EventId,
        expected: Expected,
    },
    ProjectRegistered {
        project: ProjectId,
        name: String,
        roots: Vec<Root>,
        owner: HumanId,
        history_from: Option<ProjectId>,
        expected: Expected,
    },
    ProjectUpdated {
        project: ProjectId,
        name: String,
        roots: Vec<Root>,
        expected: Expected,
    },
    /// A moved repository: the CLI verified the target's recorded git identity
    /// (matching project, recorded HEAD ancestry) before this revision applied.
    /// The registered name is carried so active-body readers stay uniform; the
    /// store refuses any move that renames the project.
    ProjectMoved {
        project: ProjectId,
        name: String,
        from: Vec<Root>,
        to: Root,
        head: Option<String>,
        branch: Option<String>,
        expected: Expected,
    },
    ProjectRemoved {
        project: ProjectId,
        expected: Expected,
        witnesses: Vec<EventId>,
        preserved: Vec<String>,
    },
    PrincipalRegistered {
        principal: Actor,
        kind: PrincipalKind,
        owner: HumanId,
        created_by: Option<Actor>,
        name: String,
        role: String,
        ephemeral: Option<EphemeralSpec>,
        expected: Expected,
    },
    PrincipalRenamed {
        principal: Actor,
        name: String,
        role: Option<String>,
        expected: Expected,
    },
    PrincipalRoleUpdated {
        principal: Actor,
        name: String,
        role: String,
        expected: Expected,
    },
    AgentRetired {
        agent: AgentId,
        reason: RetirementReason,
        final_session: Option<SessionId>,
    },
    /// The Owner moved this saved agent to another data home. `to` is the
    /// Owner's own label for it; `through` is the last position the exported
    /// copy had read.
    AgentMoved {
        agent: AgentId,
        to: String,
        through: u64,
    },
    AliasImported {
        alias: String,
        principal: Actor,
        source: EventId,
        expected: Expected,
    },
    ProfileSaved {
        agent: AgentId,
        profile: Profile,
        expected: Expected,
    },
    GrantRecorded {
        principal: Actor,
        key: GrantKey,
        active: bool,
        expected: Expected,
    },
    SessionPrepared {
        session: SessionId,
        agent: AgentId,
        provider: Provider,
        harness: SessionHarness,
        surface: Option<SessionSurface>,
        native_ref: String,
        consent: Consent,
        generation: u64,
        expected: Expected,
    },
    SessionActivated {
        session: SessionId,
        expected: Expected,
        incumbent: Option<(SessionId, Revision)>,
        process: Option<LifecycleId>,
        containment: ContainmentFact,
        witnesses: Vec<EventId>,
    },
    SessionEnded {
        session: SessionId,
        expected: Expected,
        reason: T,
        final_turn: Option<EventId>,
        final_cursor: Option<EventId>,
    },
    SessionRevoked {
        session: SessionId,
        expected: Expected,
        reason: T,
    },
    CredentialIssued {
        credential: RecordId,
        session: SessionId,
        purpose: String,
        secret_sha256: [u8; 32],
        expires_at_us: i64,
        activation_deadline_us: i64,
        expected: Expected,
    },
    CredentialActivated {
        credential: RecordId,
        session: SessionId,
        expected: Expected,
        first_request: Option<RecordId>,
    },
    CredentialRotated {
        credential: RecordId,
        session: SessionId,
        secret_sha256: [u8; 32],
        expires_at_us: i64,
        restart: CredentialRestart,
        expected: Expected,
    },
    CredentialRevoked {
        credential: RecordId,
        expected: Expected,
        reason: T,
    },
    MessageSent {
        message: MessageId,
        recipient: Actor,
        kind: String,
        body: T,
        refs: Vec<EventId>,
        reply_to: Option<MessageId>,
        quiet: bool,
    },
    WorkMessageSent {
        message: MessageId,
        work: se_types::WorkAddressing,
        kind: String,
        body: T,
        refs: Vec<EventId>,
        reply_to: Option<MessageId>,
        quiet: bool,
    },
    MessageDelivered {
        message: MessageId,
        recipient: Actor,
        evidence: EventId,
    },
    MessageRead {
        message: MessageId,
        recipient: Actor,
    },
    MessageDismissed {
        message: MessageId,
        recipient: Actor,
    },
    MessageSuperseded {
        message: MessageId,
        replacement: MessageId,
        expected: Expected,
    },
    DecisionProposed {
        decision: DecisionId,
        key: String,
        statement: T,
        rationale: Option<T>,
        prior: Option<DecisionId>,
        kind: DecisionKind,
    },
    DecisionRatified {
        decision: DecisionId,
        expected: Expected,
        approval: EventId,
    },
    DecisionRejected {
        decision: DecisionId,
        expected: Expected,
        reason: T,
    },
    DecisionRetracted {
        decision: DecisionId,
        expected: Expected,
        reason: T,
    },
    DecisionSuperseded {
        prior: DecisionId,
        replacement: DecisionId,
        prior_expected: Revision,
        replacement_expected: Revision,
        approval: EventId,
    },
    SessionTurn {
        turn: RecordId,
        agent: AgentId,
        session: SessionId,
        provider: Provider,
        vendor_ref: String,
        role: Role,
        text: T,
        evidence: SourceEvidence,
    },
    /// `session.turn_published`: all prose is the one optional body.
    SessionTurnPublished {
        turn: crate::contract::published_turn::PublishedTurn,
        body: Option<T>,
    },
    CaptureSource {
        source: RecordId,
        session: SessionId,
        consent: Consent,
        native_ref: String,
        incarnation: Vec<u8>,
        expected: Expected,
    },
    CaptureProgress {
        source: RecordId,
        expected: Expected,
        incarnation: Vec<u8>,
        old_offset: u64,
        new_offset: u64,
        last_turn: RecordId,
        /// Current source range when the turn was retained from an earlier engine session.
        replay_evidence: Option<SourceEvidence>,
    },
    /// A trusted final reader reached EOF at this exact committed source cursor.
    CaptureVerified {
        source: RecordId,
        session: SessionId,
        offset: u64,
    },
    CaptureFailed {
        source: RecordId,
        session: SessionId,
        from_offset: u64,
        to_offset: u64,
        code: se_types::Code,
        cause: String,
        retry: se_types::Retry,
    },
    CaptureSuppressed {
        source: RecordId,
        session: SessionId,
        expected: Expected,
        reason: String,
        from_offset: u64,
        to_offset: u64,
        count: u64,
    },
    ProcessRegistered {
        identity: Box<ProcessIdentityRecord>,
        initial: ProcessState,
    },
    ProcessTransition {
        process: LifecycleId,
        identity: Box<ProcessIdentityRecord>,
        expected: Expected,
        from: ProcessState,
        to: ProcessState,
        observation: EventId,
        outcome: String,
        recovery_reason: Option<se_types::RecoveryPendingReason>,
        containment: ContainmentFact,
    },
    WorkingStateSet {
        agent: AgentId,
        text: T,
        expected: Expected,
    },
    CursorRecorded {
        cursor: Box<CursorRecord>,
    },
    CursorAcknowledged {
        cursor: RecordId,
        expected: Revision,
        evidence: EventId,
    },
    EffectRequested {
        principal: Option<Actor>,
        effect: RecordId,
        kind: EffectKind,
        intent: EffectIntent,
        cause: EventId,
        request_key: IdempotencyKey,
    },
    EffectOffered {
        effect: RecordId,
        principal: Actor,
        attempt: RecordId,
        evidence: crate::contract::mail::OfferEvidence,
    },
    EffectSettled {
        effect: RecordId,
        expected: Expected,
        outcome: EffectOutcome,
        evidence: Vec<EventId>,
        failure: Option<String>,
        attempts: u32,
    },
    IntegrationRecorded {
        integration: RecordId,
        path: NativePath,
        key: String,
        marker: String,
        prior_sha256: Option<[u8; 32]>,
        written_sha256: Option<[u8; 32]>,
        state: IntegrationState,
        witness: EventId,
        expected: Expected,
    },
    /// Initial or checked cold owner admission, never an implicit handover abort.
    RuntimeOwnerEstablished {
        epoch: HostEpoch,
        generation: Generation,
        expected_owner_generation: Option<Generation>,
        expected: Expected,
        witnesses: Vec<EventId>,
        recovered: Option<Box<RuntimeRecoveredTransfer>>,
    },
    RuntimeHandoverRecorded {
        record: Box<RuntimeHandoverRecord>,
        expected: Expected,
        witnesses: Vec<EventId>,
    },
    BackupRecorded {
        generation: RecordId,
        through: crate::contract::StorePosition,
        bytes: u64,
        sha256: [u8; 32],
        schema_version: u32,
        witness: EventId,
    },
    ImportStarted {
        import: RecordId,
        source: NativePath,
        source_sha256: [u8; 32],
        format: String,
        policy_version: u32,
    },
    ImportProgress {
        checkpoint: ImportCheckpoint,
        counts: ImportCounts,
    },
    ImportFinished {
        import: RecordId,
        expected: Expected,
        counts: ImportCounts,
        complete: bool,
        omissions: Vec<RecordId>,
    },
    ImportUnreadable {
        import: RecordId,
        family: crate::contract::ImportFamily,
        evidence: SourceEvidence,
        code: String,
    },
    LegacyRetained {
        import: RecordId,
        family: crate::contract::ImportFamily,
        format_version: u32,
        legacy_id: String,
        mapped_id: crate::contract::imports::LegacyTarget,
        source: SourceEvidence,
        bytes: Option<LegacyBytes>,
        /// Duplicate history refers to the original owning payload instead of
        /// making another undeclared text copy.
        retained_from: Option<EventId>,
    },
    TurnErased {
        target: EventId,
        erasure: RecordId,
        original_bytes: u64,
        by: HumanId,
    },
    MessageErased {
        target: EventId,
        erasure: RecordId,
        original_bytes: u64,
        by: HumanId,
    },
    ErasureRequested {
        erasure: RecordId,
        targets: Vec<crate::contract::EraseTarget>,
        residuals: Vec<crate::contract::ResidualCopy>,
        /// The backup generations taken before this erasure, pinned under the backup
        /// fence before it commits; cleanup replaces exactly these. Absent in requests
        /// recorded before generations were pinned.
        generations: Option<Vec<RecordId>>,
    },
    ErasureCompleted {
        erasure: RecordId,
        manifest_sha256: [u8; 32],
        incarnation: u64,
        witnesses: Vec<EventId>,
    },
    RecoveryRecorded {
        recovery: RecordId,
        request_key: IdempotencyKey,
        source: Option<StoreId>,
        source_incarnation: Option<u64>,
        source_artifact: SourceEvidence,
        target: StoreId,
        target_incarnation: u64,
        backup: RecordId,
        restored_through: crate::contract::StorePosition,
        loss: crate::contract::RestoreLoss,
        schema_version: u32,
        witnesses: Vec<EventId>,
        /// Complete original se.restore/v1 JSON, one immutable payload (max 1 MiB).
        receipt: T,
    },
}

/// Closed session lifecycle head states carried by `EventBody`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionLifecycle {
    Prepared,
    Active,
    Ended,
    Revoked,
}

impl<T> EventBody<T> {
    /// Exhaustively classify session lifecycle events; adding a future event
    /// variant forces compile-time review here.
    pub fn session_lifecycle(&self) -> Option<SessionLifecycle> {
        match self {
            Self::SessionPrepared { .. } => Some(SessionLifecycle::Prepared),
            Self::SessionActivated { .. } => Some(SessionLifecycle::Active),
            Self::SessionEnded { .. } => Some(SessionLifecycle::Ended),
            Self::SessionRevoked { .. } => Some(SessionLifecycle::Revoked),
            Self::RemoteSecurity { .. }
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
            | Self::AgentMoved { .. }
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
