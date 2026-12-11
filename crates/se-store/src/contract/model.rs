use crate::contract::{StoreError, StoreResult};
pub use se_types::StoreId;
use se_types::{
    AgentId, Cursor, EventId, Generation, HostEpoch, HumanId, IdempotencyKey, NativePath,
    ProjectId, Sequence, SessionId, UnixMicros, Window,
};
use std::{
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
    path::PathBuf,
    time::Duration,
};

/// Logical internal object (effect/source/import/erasure/process record), never an OS PID.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RecordId {
    _bytes: [u8; 16],
}
/// UUIDv7 representation only; allocation supplies explicit time/entropy.
pub trait RecordIdentity: Sized {
    fn from_parts(unix_millis: u64, random: [u8; 10]) -> StoreResult<Self>;
    fn from_bytes(bytes: [u8; 16]) -> StoreResult<Self>;
    fn as_bytes(&self) -> &[u8; 16];
}
/// Per-entity counter: creation is one, committed changes increment by one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Revision {
    pub value: NonZeroU64,
}
/// Store-owned ordering token; never a wire revision or caller-selected sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorePosition {
    _store: StoreId,
    _incarnation: u64,
    _sequence: Sequence,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PositionPurpose {
    Receipt,
    Checked,
    History,
    /// A resume/continuity position for exactly this target agent; it never
    /// decodes as a history cursor or for another target.
    Continuity(AgentId),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Expected {
    Absent,
    Revision(Revision),
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Actor {
    Human(HumanId),
    Agent(AgentId),
    Remote(se_types::remote::RemotePrincipalId),
    /// An identity-free, project-scoped native reader. Never a roster entry.
    Guest,
    /// The Chief of Staff acting on one attached project. Never a principal
    /// of that project; every write and read rechecks the attachment.
    Chief(Box<crate::contract::ChiefRef>),
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Scope {
    Registry,
    Project(ProjectId),
}
/// Facts for the trusted native owner observer; these do not grant owner authority.
#[derive(Clone, Debug)]
pub struct OwnerGuardInventory {
    pub store: StoreInfo,
    /// The data home that holds this store. Auxiliary provider custody kept
    /// beside the store (shared provider servers, private services) is read
    /// from here, so the owner guard's inventory stays complete.
    pub home: std::path::PathBuf,
    pub owners: Vec<HumanId>,
    /// Any process row across this home, including exited, historical and released records.
    /// Read under the same protected snapshot as the unresolved native inventory.
    pub has_process_records: bool,
    /// Unreleased nonterminal heads, plus Exited heads whose exact session is
    /// still Prepared/Active and therefore owes startup capture/session cleanup.
    pub processes: Vec<OwnerGuardProcess>,
}
#[derive(Clone, Debug)]
pub struct OwnerGuardProcess {
    pub project: ProjectId,
    pub revision: Revision,
    pub state: crate::contract::ProcessState,
    pub identity: crate::contract::ProcessIdentityRecord,
}
/// Supplied by admitted core policy; this is not a deserializable authority credential.
#[derive(Clone, Debug)]
pub struct Admission {
    pub scope: Scope,
    pub actor: Actor,
    pub session: Option<SessionId>,
    pub generation: u64,
}
#[derive(Clone, Debug)]
pub enum Visibility {
    /// Delegated devices have no authority on the ordinary local read port.
    None,
    /// Project-scoped, identity-free reads. Private events are excluded.
    Guest,
    Owner,
    SelfOnly(AgentId),
    SharedProject(AgentId),
    /// The Chief of Staff on one attached project: project metadata, and only
    /// mail it sent or received. Never crew private mail, transcripts or
    /// capture sources.
    Chief(Box<crate::contract::ChiefRef>),
}
impl Visibility {
    pub fn project_metadata_is_scoped(&self) -> bool {
        matches!(self, Self::SelfOnly(_) | Self::Guest | Self::Chief(_))
    }
}
#[derive(Clone, Debug)]
pub struct ReadScope {
    pub admission: Admission,
    pub visibility: Visibility,
}
impl ReadScope {
    pub fn guest_event_visible(&self, event: &crate::contract::StoredEvent) -> bool {
        event.header.scope == self.admission.scope
            && matches!(
                event.body,
                crate::contract::EventBody::ProjectCaptainChanged { .. }
            )
    }
    /// Guest visibility is valid only for a project without an agent session.
    pub fn guest_consistent(&self) -> bool {
        match (
            &self.admission.actor,
            &self.admission.scope,
            &self.admission.session,
            &self.visibility,
        ) {
            (Actor::Guest, Scope::Project(_), None, Visibility::Guest) => true,
            (Actor::Guest, _, _, _) | (_, _, _, Visibility::Guest) => false,
            _ => true,
        }
    }
    /// Chief visibility is valid only for the same Chief of Staff, without a
    /// session, on one project other than its own coordination home.
    pub fn chief_consistent(&self) -> bool {
        match (
            &self.admission.actor,
            &self.admission.scope,
            &self.admission.session,
            &self.visibility,
        ) {
            (Actor::Chief(actor), Scope::Project(project), None, Visibility::Chief(seen)) => {
                actor == seen && *project != actor.home
            }
            (Actor::Chief(_), _, _, _) | (_, _, _, Visibility::Chief(_)) => false,
            _ => true,
        }
    }
}
#[derive(Clone, Debug)]
pub struct StoreOptions {
    pub state_directory: PathBuf,
    pub busy_timeout: Duration,
}
#[derive(Clone, Debug)]
pub struct StoreInfo {
    pub id: StoreId,
    pub incarnation: u64,
    pub schema_version: u32,
    pub head: Option<StorePosition>,
    pub state: StoreState,
}
impl StoreInfo {
    /// Form a direct lease request from this observation. The lease and the
    /// opened store must still validate identity and readiness before use.
    pub fn direct_lease_identity(&self, generation: u64) -> LeaseIdentity {
        LeaseIdentity {
            store: Some(self.id.clone()),
            generation,
            mode: LeaseMode::DirectClient,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreState {
    Ready,
    Migrating,
    Recovering,
    Erasing,
}
#[derive(Clone, Debug)]
pub struct LeaseIdentity {
    pub store: Option<StoreId>,
    pub generation: u64,
    pub mode: LeaseMode,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseMode {
    Host,
    DirectClient,
}
/// One transfer identity and immutable manifest binding; phase advances by CAS.
/// Nonce is private native peer-binding material, so the record is not Debug.
#[derive(Clone)]
pub struct RuntimeHandoverRecord {
    pub transfer: RecordId,
    pub native_nonce: [u8; 16],
    pub source_epoch: HostEpoch,
    pub successor_epoch: HostEpoch,
    pub source_generation: Generation,
    pub successor_generation: Generation,
    pub phase: RuntimeHandoverPhase,
    pub manifest_sha256: [u8; 32],
    pub frozen_at: StorePosition,
    pub deadline_at: UnixMicros,
    /// Present only for Finished; verified before ordinary consumers start.
    pub completion: Option<Box<RuntimeHandoverCompletion>>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeHandoverPhase {
    Prepared,
    Claimed,
    Finished,
    Aborted,
    /// Terminal resolution recorded inside the fresh FULL runtime.owner fact.
    Recovered,
}
/// Finished binds native activation and outside source-resource closure in one FULL fact.
#[derive(Clone)]
pub struct RuntimeHandoverCompletion {
    pub activated_custody_sha256: [u8; 32],
    pub capture_at: StorePosition,
    pub queue_cut_sha256: [u8; 32],
    pub source_closed_sha256: [u8; 32],
}
/// Binds checked cold ownership to the original transfer without rewriting peers.
/// The enclosing event header is the new owner/completion EventId.
#[derive(Clone)]
pub struct RuntimeRecoveredTransfer {
    pub transfer: RecordId,
    pub handover_event: EventId,
    pub activated_custody_sha256: [u8; 32],
    pub capture_at: StorePosition,
    pub queue_cut_sha256: [u8; 32],
}
/// Non-secret singleton view; private transfer material stays on the host port.
#[derive(Clone, Debug)]
pub struct RuntimeOwnerHead {
    pub epoch: HostEpoch,
    pub generation: Generation,
    pub event: EventId,
    pub revision: Revision,
    pub handover: Option<RuntimeHandoverHead>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeHandoverHead {
    pub transfer: RecordId,
    pub phase: RuntimeHandoverPhase,
}
#[derive(Clone, Debug)]
pub struct WriterOptions {
    pub maximum_requests: NonZeroU16,
    pub queue_requests: NonZeroU16,
    pub resident_bytes: NonZeroU32,
    pub group_bytes: NonZeroU32,
}
#[derive(Clone, Debug)]
pub struct ReadBudget {
    pub page: se_types::PageRequest,
    pub deadline: Duration,
}
/// One page request; a zero limit or byte cap becomes the smallest valid one.
pub fn read_budget(
    after: Option<se_types::Cursor>,
    limit: u32,
    max_bytes: u32,
    deadline: Duration,
) -> ReadBudget {
    ReadBudget {
        page: se_types::PageRequest {
            after,
            limit: NonZeroU32::new(limit).unwrap_or(NonZeroU32::MIN),
            max_bytes: NonZeroU32::new(max_bytes).unwrap_or(NonZeroU32::MIN),
        },
        deadline,
    }
}

/// Core computes this from the closed admitted operation input, before allocating IDs.
/// Includes caller-explicit expectations; excludes default head reads and allocated outputs.
/// It is never accepted from JSON/MCP or a caller-selected environment value.
#[derive(Clone, Debug)]
pub struct IntentDigest {
    pub operation: &'static str,
    pub codec_version: u16,
    pub sha256: [u8; 32],
}
#[derive(Clone, Debug)]
pub struct RequestIdentity {
    pub key: IdempotencyKey,
    pub intent: IntentDigest,
}
#[derive(Clone, Debug)]
pub struct CommitReceipt {
    /// Current host submission only; never persisted or reconstructed on receipt lookup.
    /// Direct writes and retained receipt reads leave this absent.
    pub write_timings: Option<crate::contract::WriteTimings>,
    /// A known commit succeeded but maintenance is scheduled or needs retry.
    pub maintenance_pending: bool,
    /// Maintenance actually failed; scheduled healthy work is not a warning.
    pub maintenance_failed: bool,
    pub request_key: Option<IdempotencyKey>,
    pub state: CommitState,
    pub primary_event: EventId,
    pub writer: WriterMode,
    pub durability: CommitDurability,
    pub wakes: Vec<Wake>,
    pub first: StorePosition,
    pub last: StorePosition,
    pub events: Vec<EventId>,
}
/// Constructed only by the canonical store committer or retained-event decoder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriterMode {
    _kind: WriterKind,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriterKind {
    Host { generation: u64 },
    Direct,
}
pub trait WriterModeValue {
    fn kind(&self) -> WriterKind;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitDurability {
    Normal,
    Full,
}
#[derive(Clone, Debug)]
pub struct Wake {
    pub project: ProjectId,
    pub principal: Actor,
    pub through: StorePosition,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitState {
    Committed,
    Replayed,
    NaturalKeyReplay,
}
#[derive(Clone, Debug)]
pub struct FlushReport {
    pub maintenance_pending: bool,
    pub maintenance_failed: bool,
    /// The last maintenance error retained by the writer engine or the
    /// background checkpoint task; absent while maintenance is clean.
    pub maintenance_error: Option<Box<StoreError>>,
    pub through: Option<StorePosition>,
    pub pending_requests: u32,
    pub indeterminate: Vec<PendingOperation>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PendingOperation {
    CallerKey(IdempotencyKey),
    NaturalEvents(Vec<EventId>),
}
#[derive(Clone, Debug)]
pub struct CheckpointReport {
    pub wal_frames: u64,
    pub checkpointed_frames: u64,
    pub busy: bool,
}
#[derive(Clone, Debug)]
pub struct BackupGeneration {
    pub id: RecordId,
    pub through: StorePosition,
    pub schema_version: u32,
    pub bytes: u64,
    pub sha256: [u8; 32],
    pub path: PathBuf,
}
#[derive(Clone, Debug)]
pub struct BackupReport {
    pub published: BackupGeneration,
    pub retained: Vec<BackupGeneration>,
    pub removed: Vec<RecordId>,
    /// Generation files kept beside the backups but outside the index, never
    /// vouched for: a copy whose index publication failed, or a retained one
    /// whose bytes no longer match its record.
    pub set_aside: Vec<PathBuf>,
    /// Generations that left the index because their file was measured absent.
    pub missing: Vec<RecordId>,
}
/// Immutable outcome read from the published recovery fact, not current file state.
#[derive(Clone)]
pub struct RestoreReceipt {
    /// Exact complete original se.restore/v1 UTF-8 JSON (max 1 MiB); emit verbatim.
    /// Includes the original plan, witnesses, state and completeness; never reconstructed.
    pub original_receipt: String,
    pub request_key: IdempotencyKey,
    pub event: EventId,
    pub backup: RecordId,
    pub source: Option<StoreId>,
    pub source_incarnation: Option<u64>,
    pub target: StoreId,
    pub target_incarnation: u64,
    pub restored_through: StorePosition,
    pub loss: RestoreLoss,
    pub writer: WriterMode,
}
pub struct RestoreOutcome<H> {
    pub host: H,
    pub receipt: RestoreReceipt,
}
/// Post-backup range lost on explicit restore; None means its upper bound is unknown.
#[derive(Clone, Debug)]
pub struct RestoreLoss {
    pub after: StorePosition,
    pub prior_head: Option<StorePosition>,
}
#[derive(Clone, Debug)]
pub enum EraseField {
    Body,
    SourceDigest,
}
#[derive(Clone, Debug)]
pub struct EraseTarget {
    pub event: EventId,
    pub expected: Revision,
}
#[derive(Clone, Debug)]
pub struct ResidualCopy {
    pub custodian: String,
    pub location: NativePath,
    pub reason: String,
}
#[derive(Clone, Debug)]
pub struct ErasurePlan {
    pub id: RecordId,
    pub targets: Vec<EraseTarget>,
    pub owned_generations: Vec<RecordId>,
    pub residuals: Vec<ResidualCopy>,
    pub required_bytes: u64,
}
/// Host supplies actual buffer/consumer readback; mere callback completion is not a witness.
#[derive(Clone, Debug)]
pub struct ErasureApproval {
    pub erasure: RecordId,
    pub owner: HumanId,
    /// The owner's own key: it admits this erasure's targets and no others.
    pub request_key: IdempotencyKey,
    pub expected_incarnation: u64,
    pub buffer_witnesses: Vec<EventId>,
    pub accept_named_residuals: bool,
}
#[derive(Clone, Debug)]
pub struct ErasureReport {
    pub erasure: RecordId,
    pub completed_event: Option<EventId>,
    pub cleanup_complete: bool,
    pub incarnation: u64,
    pub erased_fields: Vec<EraseTarget>,
    pub residuals: Vec<ResidualCopy>,
    /// Backup generations taken before the erasure that are confirmed replaced.
    pub backups_replaced: usize,
    /// Why cleanup stopped after the bodies were erased, when it did.
    pub cleanup_failure: Option<String>,
}
/// User history only; no fleet/runtime/configuration repair protocols.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFamily {
    Projects,
    Owners,
    Agents,
    Profiles,
    Messages,
    Decisions,
    WorkingState,
    Conversations,
    Turns,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ImportCheckpoint {
    pub import: RecordId,
    pub family: ImportFamily,
    pub source_key: Vec<u8>,
    pub source_sha256: [u8; 32],
    pub byte_offset: u64,
    pub row_offset: u64,
    pub expected: Expected,
}
pub use crate::contract::imports::ImportCounts;
#[derive(Clone, Debug)]
pub struct ResumeHead {
    pub principal: Actor,
    pub turn: Option<StorePosition>,
    pub working_state: Option<StorePosition>,
    pub cursor: Option<StorePosition>,
    pub session: Option<StorePosition>,
    pub unread: u64,
    pub pending_effects: u64,
    pub through: StorePosition,
}
#[derive(Clone, Debug)]
pub struct CursorRecord {
    pub id: RecordId,
    pub agent: AgentId,
    pub purpose: String,
    pub value: Cursor,
    pub window: Window,
    pub expected: Expected,
}
impl RecordId {
    pub(crate) fn new_internal(bytes: [u8; 16]) -> Self {
        Self { _bytes: bytes }
    }
    pub(crate) fn bytes_internal(&self) -> &[u8; 16] {
        &self._bytes
    }
}
impl StorePosition {
    #[doc(hidden)]
    pub fn new_internal(store: StoreId, incarnation: u64, sequence: u64) -> StoreResult<Self> {
        Ok(Self {
            _store: store,
            _incarnation: incarnation,
            _sequence: Sequence::new(sequence).map_err(crate::contract::error::invalid)?,
        })
    }
    #[doc(hidden)]
    pub fn sequence(&self) -> u64 {
        self._sequence.get()
    }
    #[doc(hidden)]
    pub fn storage_parts(&self) -> (&StoreId, u64, u64) {
        (&self._store, self._incarnation, self.sequence())
    }
    #[doc(hidden)]
    pub fn belongs(&self, info: &StoreInfo) -> bool {
        self._store == info.id && self._incarnation == info.incarnation
    }
}
impl WriterMode {
    #[doc(hidden)]
    pub fn from_lease(lease: &LeaseIdentity) -> Self {
        Self {
            _kind: match lease.mode {
                LeaseMode::Host => WriterKind::Host {
                    generation: lease.generation,
                },
                LeaseMode::DirectClient => WriterKind::Direct,
            },
        }
    }
}
impl WriterModeValue for WriterMode {
    fn kind(&self) -> WriterKind {
        self._kind
    }
}
