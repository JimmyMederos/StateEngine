use crate::*;
use se_types::{
    AgentId, EventId, IdempotencyKey, LifecycleId, MessageId, Page, ProjectId, Read, SessionId,
};
use std::{future::Future, io::Read as ByteReader, sync::Arc, time::Duration};

/// Saved status facts for one agent under target-control authority.
pub struct ControlledAgentStatus {
    pub principal: ProjectionRecord,
    pub profile: Read<ProjectionRecord>,
    pub latest_process: Read<ProjectionRecord>,
}
impl From<ControlTarget> for ControlledAgentStatus {
    fn from(target: ControlTarget) -> Self {
        Self {
            principal: target.principal,
            profile: target.profile,
            latest_process: target.latest_process,
        }
    }
}

/// Host filesystem custody supplies the held per-user runtime lease. An in-process
/// caller is trusted; IPC callers cannot construct this object from request JSON.
pub trait RuntimeLease: Send + Sync {
    fn identity(&self) -> StoreResult<LeaseIdentity>;
    fn files(&self) -> &dyn StateFiles;
    /// A long-lived host can withdraw the name before background SQLite
    /// maintenance opens it. Short-lived leases have no displacement watch.
    fn checkpoint_allowed(&self) -> std::io::Result<bool> {
        Ok(true)
    }
}
/// Native adapter owned by se-proc and wired by the CLI/host, never by request JSON.
/// Every path stays in the held per-user state directory. No shell or ambient umask.
pub trait StateFiles: Send + Sync {
    /// Return at most maximum immediate, owned regular files under retained
    /// no-follow directory custody; over-budget and unreadable are errors.
    fn list_owned(
        &self,
        directory: &std::path::Path,
        maximum: usize,
    ) -> StoreResult<Vec<std::path::PathBuf>> {
        let _ = (directory, maximum);
        Err(crate::error::fail(
            StoreErrorCode::BackupFailed,
            "native bounded backup listing is not wired",
        ))
    }
    /// Ensure a fixed descendant directory exists with native owner-only protection.
    /// Validate existing custody without repairing permissions or following links.
    fn prepare_directory(&self, path: &std::path::Path) -> StoreResult<()> {
        let _ = path;
        Err(crate::error::fail(
            StoreErrorCode::BackupFailed,
            "native protected backup directory preparation is not wired",
        ))
    }
    /// Reserve a unique, protected regular staging file in the owned directory.
    /// Read back owner-only mode/ACL and directory custody before returning.
    fn create_staging(&self, directory: &std::path::Path) -> StoreResult<ProtectedStaging>;
    /// Consume fresh empty staging and retire its exact native name before text
    /// is written, retaining the writable anonymous file until its final drop.
    fn retire_empty_staging(&self, staged: ProtectedStaging) -> StoreResult<std::fs::File>;
    /// Open without following links and verify regular-file identity and owner-only
    /// file/directory protection. Missing is Absent; unknown/unreadable is not absence.
    fn readback(&self, path: &std::path::Path) -> StoreResult<Read<std::fs::File>>;
    /// Inspect protection and size without opening/closing a live SQLite inode.
    fn inspect_metadata(&self, path: &std::path::Path) -> StoreResult<Read<std::fs::Metadata>> {
        let _ = path;
        Err(crate::error::fail(
            StoreErrorCode::Unreadable,
            "native protected metadata inspection is not wired",
        ))
    }

    /// All SQLite/backup handles have been closed. Sync staged data, publish without
    /// replacing any destination, and sync/read back the destination parent/name.
    /// Collision must return AlreadyExists and preserve the winner.
    fn publish_no_replace(
        &self,
        staged: &std::path::Path,
        destination: &std::path::Path,
    ) -> StoreResult<()>;
    /// Compare-and-replace one owned manifest under held no-follow custody.
    /// Stage/sync new bytes, recheck old digest/identity, atomically publish and witness.
    fn replace_owned(
        &self,
        path: &std::path::Path,
        expected_sha256: Option<[u8; 32]>,
        bytes: &[u8],
    ) -> StoreResult<()> {
        let _ = (path, expected_sha256, bytes);
        Err(crate::error::fail(
            StoreErrorCode::BackupFailed,
            "native owned manifest replacement is not wired",
        ))
    }
    /// Unlink only the held owned regular file matching the expected complete digest.
    /// Success includes parent sync and independent absence readback.
    fn remove_owned(&self, path: &std::path::Path, expected_sha256: [u8; 32]) -> StoreResult<()> {
        let _ = (path, expected_sha256);
        Err(crate::error::fail(
            StoreErrorCode::BackupFailed,
            "native owned generation retirement is not wired",
        ))
    }
}
pub struct ProtectedStaging {
    pub path: std::path::PathBuf,
    pub file: std::fs::File,
}
/// Role-bound constructors; opening never initializes missing state.
pub trait StoreFactory {
    type Reader: ReadStore;
    type Direct: DirectStore;
    type Host: HostStore;
    /// Whole-copy stable read transaction; WAL pressure cancels backup, not writes.
    fn backup(
        options: &StoreOptions,
        lease: Arc<dyn RuntimeLease>,
        context: BackupContext,
        deadline: Duration,
    ) -> StoreResult<BackupReport>;
    /// Read-only inventory before owner approval or writer drain; recheck on erase.
    fn erasure_plan(
        options: &StoreOptions,
        targets: Vec<EraseTarget>,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<ErasurePlan>;
    /// Inspect owned automatic generations even when the live store is corrupt.
    fn inspect_backups(
        options: &StoreOptions,
        budget: ReadBudget,
    ) -> StoreResult<Page<Read<BackupGeneration>>>;
    /// Resolve the published key before selecting a backup or checking new heads.
    /// Return its stored complete original receipt verbatim, with no fresh fields.
    fn recovery_receipt(
        options: &StoreOptions,
        request: &RequestIdentity,
        admission: &Admission,
    ) -> StoreResult<Read<RestoreReceipt>>;
    /// Owner restore only: keyed recovery fact is FULL-staged before publication.
    fn restore_backup(
        options: &StoreOptions,
        backup: BackupGeneration,
        request: &RequestIdentity,
        target_store: StoreId,
        admission: &Admission,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<RestoreOutcome<Self::Host>>;
    /// The owners a backup registers, after verifying it as `restore_backup` does.
    fn backup_owners(
        options: &StoreOptions,
        files: &dyn StateFiles,
        backup: &BackupGeneration,
    ) -> StoreResult<Vec<se_types::HumanId>>;
    fn open_reader(options: &StoreOptions) -> StoreResult<Read<Self::Reader>>;
    fn open_direct(
        options: &StoreOptions,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<Read<Self::Direct>>;
    /// Supported additive migrations finish automatically under exclusive custody
    /// after verified backup; an older schema never escapes as a HostStore.
    fn open_host(options: &StoreOptions, lease: &dyn RuntimeLease)
    -> StoreResult<Read<Self::Host>>;
    /// Explicit owner init with shared runtime lease; FULL-publish schema no-replace.
    fn create_direct(
        options: &StoreOptions,
        lease: &dyn RuntimeLease,
        store_id: StoreId,
    ) -> StoreResult<Self::Direct>;
    /// Explicit owner init only; never an embedded open/activation fallback.
    fn create(
        options: &StoreOptions,
        lease: &dyn RuntimeLease,
        store_id: StoreId,
    ) -> StoreResult<Self::Host>;
}
pub trait ReadStore {
    type Snapshot: Snapshot;
    fn info(&self) -> StoreResult<StoreInfo>;
    /// Non-secret owner/fence view; never returns the private owning event.
    fn runtime_owner(&self) -> StoreResult<Read<RuntimeOwnerHead>>;
    fn inspect_backups(&self, budget: ReadBudget) -> StoreResult<Page<Read<BackupGeneration>>>;
    fn snapshot(&self, scope: ReadScope) -> StoreResult<Self::Snapshot>;
    /// Trusted bootstrap inventory after protected native file access, before Admission.
    /// Across the whole home; returns only a complete finite result, never a partial page.
    fn owner_guard(
        &self,
        files: &dyn StateFiles,
        budget: ReadBudget,
    ) -> StoreResult<OwnerGuardInventory>;
    /// Bootstrap-only hash lookup used by the trusted capability verifier before
    /// constructing Admission; never an operation/tool or a principal fallback.
    fn credential(&self, secret_sha256: [u8; 32]) -> StoreResult<Read<CredentialRecord>>;
}
pub trait TextStaging {
    fn stage_text(
        &self,
        source: &mut dyn ByteReader,
        maximum_bytes: u64,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<StagedText>;
}
/// Synchronous hostless route; returns the canonical engine receipt directly.
pub trait DirectStore: ReadStore + TextStaging {
    fn append(
        &mut self,
        batch: AtomicBatch,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<CommitReceipt>;
    fn close(self) -> StoreResult<()>
    where
        Self: Sized;
}
pub trait HostStore: ReadStore + TextStaging + Sized {
    type Writer: WriterOwner<Host = Self>;
    /// Trusted maintenance point read of a runtime.* fact, including private nonce.
    /// Public snapshots/history/search/export must never expose these kinds.
    fn runtime_ownership_fact(&self, event: EventId) -> StoreResult<Read<StoredEvent>>;
    /// Same coordination context before/after the writer ownership transfer.
    fn backup_context(&self) -> BackupContext;
    fn start_writer(
        self,
        options: WriterOptions,
        lease: Arc<dyn RuntimeLease>,
    ) -> StoreResult<Self::Writer>;
    /// Exclusive maintenance only; one ownership event, canonical FULL commit.
    fn record_runtime_ownership(
        &mut self,
        batch: AtomicBatch,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<CommitReceipt>;
    /// Embedded cold first bind only, before writer startup: registry owner and
    /// project session retain separate admissions/operations but commit FULL
    /// together. Any member failure rolls back both; no ordinary group exposure.
    fn record_first_binding(
        &mut self,
        binding: FirstBinding,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<FirstBindingReceipt>;
    fn checkpoint(
        &mut self,
        mode: CheckpointMode,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<CheckpointReport>;
    fn erase(
        &mut self,
        plan: ErasurePlan,
        approval: ErasureApproval,
        lease: &dyn RuntimeLease,
    ) -> StoreResult<ErasureReport>;
    fn close_clean(self, lease: &dyn RuntimeLease, deadline: Duration) -> StoreResult<BackupReport>
    where
        Self: Sized;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointMode {
    Passive,
    Truncate,
}
pub trait WriterOwner {
    type Host: HostStore;
    type Client: WriterClient;
    fn client(&self) -> Self::Client;
    /// Clone shared state without a writer barrier or a new worker.
    fn backup_context(&self) -> BackupContext;
    type Flush: Future<Output = StoreResult<FlushReport>> + Send;
    type Drain: Future<Output = StoreResult<DrainedHost<Self::Host>>> + Send;
    fn flush(&mut self, deadline: Duration) -> StoreResult<Self::Flush>;
    fn drain(self, deadline: Duration) -> Self::Drain
    where
        Self: Sized;
}
pub struct DrainedHost<H: HostStore> {
    pub host: H,
    pub report: FlushReport,
}
/// Host route: obtained from HostStore::start_writer -> WriterOwner::client.
/// Submit never waits for COMMIT; host async task awaits the returned CommitWait.
pub trait WriterClient: Clone + Send + Sync {
    type Completion: CommitWait;
    fn submit(&self, batch: AtomicBatch) -> StoreResult<Self::Completion>;
}
/// Await-only host completion. DirectStore::append returns CommitReceipt synchronously.
pub trait CommitWait: Future<Output = StoreResult<CommitReceipt>> + Send {}
/// What one session that captured a native file records about lineage: the
/// conversation its preparation planned and the one its source bound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundSource {
    pub session: SessionId,
    pub agent: AgentId,
    pub provider: Provider,
    pub planned: String,
    pub bound: String,
}
/// One finite read transaction. No method mutates a marker/cursor or repairs data.
pub trait Snapshot {
    type LegacyRegistry<'a>: se_types::LegacyIdRegistry
    where
        Self: 'a;
    /// Bound to this snapshot's admitted project and recorded import sources.
    fn legacy_registry(&self) -> StoreResult<Self::LegacyRegistry<'_>>;
    fn channel_reply_route(
        &mut self,
        _message: &MessageId,
    ) -> StoreResult<Option<channel::ReplyRoute>>;
    fn info(&self) -> StoreInfo;
    /// Encode an admitted, visible position for a public receipt/checked/history
    /// field. Binds store/incarnation, scope, principal and purpose; no arithmetic.
    fn position_cursor(
        &self,
        position: &StorePosition,
        purpose: PositionPurpose,
    ) -> StoreResult<se_types::Cursor>;
    /// Inverse of position_cursor for the same store, incarnation, scope,
    /// principal and purpose; any other cursor refuses rather than guessing.
    fn cursor_position(
        &self,
        cursor: &se_types::Cursor,
        purpose: PositionPurpose,
    ) -> StoreResult<StorePosition>;
    /// runtime.* facts are private: known excluded IDs return a typed refusal.
    /// Read a committed position from this exact store/incarnation and scope.
    fn event_position(&mut self, _position: &StorePosition) -> StoreResult<Read<StoredEvent>>;
    fn event(&mut self, id: EventId) -> StoreResult<Read<StoredEvent>>;
    /// Excludes runtime.* facts, including their native nonces.
    fn history(
        &mut self,
        query: HistoryQuery,
        budget: ReadBudget,
    ) -> StoreResult<Page<StoredEvent>>;
    /// Excludes runtime.* facts before matching/snippet construction.
    fn search(&mut self, query: SearchQuery, budget: ReadBudget) -> StoreResult<SearchPage>;
    /// Non-mail mutable lists are labelled live keysets; Page describes this read only.
    /// Active repository projects. The coordination home is never listed;
    /// read it with `coordination`.
    fn projects(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    /// The Owner's coordination home and project attachments.
    fn coordination(&mut self) -> StoreResult<Read<Coordination>>;
    /// Owner-only targeted lookup of removed registrations, retaining all matches
    /// so callers cannot silently resolve reused names or roots.
    fn removed_projects(
        &mut self,
        query: RemovedProjectQuery,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>>;
    fn project(&mut self, id: ProjectId) -> StoreResult<Read<ProjectionRecord>>;
    fn project_captain(&mut self) -> StoreResult<Read<ProjectionRecord>>;
    /// The captain whose authority applies now: the recorded captain while it
    /// is a registered, unretired agent of this project; Present(None) when
    /// none is set or the recorded one is retired or absent.
    fn active_captain(&mut self) -> StoreResult<Read<Option<Actor>>>;
    fn assignment(&mut self, id: EventId) -> StoreResult<Read<ProjectionRecord>>;
    fn assignments(
        &mut self,
        filter: crate::assignment::AssignmentListFilter,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>>;
    fn open_assignments(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    fn held_assignments(
        &mut self,
        agent: &AgentId,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>>;
    fn principals(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    /// Non-retired project principals (hiding retired ephemeral agents on schema >= 17).
    fn active_principals(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    /// The admitted project's agents that match `selection`, in creation order.
    fn agents(
        &mut self,
        selection: AgentSelection,
        budget: ReadBudget,
    ) -> StoreResult<Page<ProjectionRecord>>;
    /// A remote caller's live temporary workers across every project in this
    /// store: the per-machine worker bound counts these.
    fn remote_active_workers(&mut self) -> StoreResult<u32>;
    /// The admitted Owner's or agent's place in its delegation tree at
    /// `now_us`, checked as the write transaction checks a new temporary
    /// child: an authorizing root, fewer than `max_depth` temporary levels,
    /// and every temporary agent on the chain unretired and unexpired.
    fn delegation_lineage(&mut self, max_depth: u32, now_us: i64)
    -> StoreResult<DelegationLineage>;
    /// Whether this agent is closed: retired, or moved to another data home
    /// (`principals.retired_seq IS NOT NULL`).
    /// Project-scoped roster visibility (same as `principals()` and `active_principals()`):
    /// readable under `Visibility::SelfOnly` for peer addressing without exposing private agent data.
    fn principal_retired(&mut self, agent: AgentId) -> StoreResult<bool>;
    /// Where a moved agent went; `None` for an active or retired one. Same
    /// visibility as `principal_retired`.
    fn agent_move(&mut self, agent: AgentId) -> StoreResult<Option<AgentMove>>;
    /// The newest change to what an export of this agent carries. A move
    /// compares it with the one its export had read.
    fn agent_change(&mut self, agent: AgentId) -> StoreResult<StorePosition>;
    /// Every turn recorded for this agent, provider notices left out.
    fn turn_total(&mut self, agent: AgentId) -> StoreResult<u64>;
    /// The project principal registered under this name, closed ones included:
    /// exactly what a new registration would collide with.
    fn name_holder(&mut self, name: &str) -> StoreResult<Option<Actor>>;
    /// Paginated unretired ephemeral agents in the admitted project for host cascade and TTL sweeps.
    fn active_ephemeral_agents(
        &mut self,
        after_seq: Option<u64>,
        limit: u32,
    ) -> StoreResult<(Vec<EphemeralAgentRecord>, Option<u64>)>;
    fn principal(&mut self, id: Actor) -> StoreResult<Read<ProjectionRecord>>;
    fn profile(&mut self, agent: AgentId) -> StoreResult<Read<ProjectionRecord>>;
    /// Current permission projection. SelfOnly may read its own AgentCanCreate
    /// grant for authorization; this does not admit the event to ordinary reads.
    fn grant(&mut self, principal: Actor, key: GrantKey) -> StoreResult<Read<ProjectionRecord>>;
    fn session(&mut self, id: SessionId) -> StoreResult<Read<ProjectionRecord>>;
    fn active_peer_count(&mut self, agent: &AgentId) -> StoreResult<u64>;
    fn sessions(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    /// One agent's most recent session in any state, ended and revoked
    /// included, with its original preparation; absent if it never had one.
    fn latest_session(&mut self, agent: AgentId) -> StoreResult<Read<ProjectionRecord>>;
    /// The published main-conversation turn of this agent's session that reported
    /// usage and occurred last; a late backfill of an older turn never wins.
    /// Nested turns describe another context and are skipped.
    fn published_usage(
        &mut self,
        agent: AgentId,
        session: SessionId,
    ) -> StoreResult<Read<crate::published_turn::PublishedUsage>>;
    fn message(&mut self, id: MessageId) -> StoreResult<Read<MessageRecord>>;
    /// Read the verified original source of this visible addressed message.
    /// Local mail returns None; missing remote provenance refuses. Later revoke
    /// cannot erase the identity under which an existing message committed.
    fn remote_message_attribution(
        &mut self,
        _id: MessageId,
    ) -> StoreResult<Option<se_types::remote::RemoteAttribution>> {
        Err(crate::error::fail(
            StoreErrorCode::Unreadable,
            "remote mail provenance reader is unavailable",
        ))
    }
    /// Resolve only an exact authenticated sender of this recipient's mail.
    /// The store checks the same contact again when the reply commits.
    fn remote_reply_recipient(
        &mut self,
        _original: MessageId,
        _selector: &str,
    ) -> StoreResult<Option<Actor>> {
        Ok(None)
    }
    fn remote_return_sender(
        &mut self,
        _message: MessageId,
    ) -> StoreResult<Option<se_types::remote::RemoteAgentAddress>> {
        Ok(None)
    }
    fn messages(
        &mut self,
        query: MessageQuery,
        budget: ReadBudget,
    ) -> StoreResult<Page<MessageRecord>>;
    /// Exact matching count in this finite snapshot, independent of pagination.
    /// Uses the same actor/kind/unread and visibility predicates as messages.
    fn message_count(&mut self, query: MessageQuery) -> StoreResult<u64>;
    /// One immutable turn by its record ID, under this snapshot's project and visibility.
    fn turn(&mut self, id: RecordId) -> StoreResult<Read<StoredEvent>>;
    /// Resolve an item through this session's native conversation and agent.
    /// Codex resumes reuse the original immutable event across engine sessions.
    fn native_turn(
        &mut self,
        session: SessionId,
        provider: Provider,
        vendor: &str,
    ) -> StoreResult<Read<StoredEvent>>;
    fn turns(&mut self, agent: AgentId, budget: ReadBudget) -> StoreResult<Page<StoredEvent>>;
    /// Complete chat candidates for one captured native conversation and agent.
    fn conversation_turns(
        &mut self,
        _agent: AgentId,
        _provider: Provider,
        _native_ref: &str,
        _budget: ReadBudget,
    ) -> StoreResult<Page<StoredEvent>>;
    /// The newest turns after `since`, oldest first; older turns the bound
    /// left out are counted exactly in the window's omitted-before.
    fn recent_turns(
        &mut self,
        agent: AgentId,
        since: Option<StorePosition>,
        budget: ReadBudget,
    ) -> StoreResult<Page<StoredEvent>>;
    /// Latest non-turn provider records and the independent latest compaction.
    /// Session=None reads this agent's continuity across its saved sessions.
    fn transcript_events(
        &mut self,
        agent: AgentId,
        session: Option<SessionId>,
        budget: ReadBudget,
    ) -> StoreResult<TranscriptRecords>;
    fn capture_source(&mut self, source: RecordId) -> StoreResult<Read<ProjectionRecord>>;
    /// Latest failure/EOF verification after this source's current cursor.
    /// `kind` is None for either outcome, or CaptureFailed/CaptureVerified.
    /// Uses a reverse session-index seek rather than an oldest-first history page.
    fn capture_outcome(
        &mut self,
        source: RecordId,
        kind: Option<EventKind>,
    ) -> StoreResult<Read<StoredEvent>>;
    /// Bounded list of `CaptureFailed` outcomes after this source's current cursor,
    /// newest first (`Read::Unknown` if more than 64 exist so callers fail closed).
    fn capture_failures(&mut self, source: RecordId) -> StoreResult<Read<Vec<StoredEvent>>>;
    /// True only when the session bound to `source` has at least one recorded
    /// process and every recorded process reached `exited` without ownership release.
    fn capture_source_process_exited(&mut self, source: RecordId) -> StoreResult<bool>;
    /// Launch/stop metadata for one agent under self, owner or creator control.
    /// A creator needs its current can-create grant and the target's immutable
    /// direct created_by, both read in this snapshot; other private reads are
    /// unchanged.
    fn control_target(&mut self, target: AgentId) -> StoreResult<Read<ControlTarget>>;
    /// Control metadata and transcript search roots for launch planning.
    fn launch_control_target(&mut self, target: AgentId) -> StoreResult<Read<LaunchControlTarget>>;
    /// Agent status metadata under the same authority.
    fn controlled_agent_status(
        &mut self,
        target: AgentId,
    ) -> StoreResult<Read<ControlledAgentStatus>>;
    /// Refuse unless the caller may reopen `target`'s saved conversation: the
    /// Owner, the agent itself, or the active project captain for a saved,
    /// unretired agent. A create grant never does. For the captain, this
    /// snapshot then reads that agent's capture facts and captured turns, and
    /// nothing else of its private history, to verify the resume source.
    fn admit_resume(&mut self, target: AgentId) -> StoreResult<()>;
    /// Candidate fork attestations bound to `incarnation` for `agent`.
    /// Sessions prepared with the current `conversation` cannot attest its fork.
    /// Readers of other agents are refused without learning whether any exist.
    fn fork_source_candidates(
        &mut self,
        agent: &AgentId,
        conversation: &str,
        incarnation: &[u8],
    ) -> StoreResult<Vec<BoundSource>>;
    /// One exact saved session under the same target-control authority. This
    /// returns launch metadata only, never conversation contents.
    fn control_session(
        &mut self,
        _target: AgentId,
        _session: SessionId,
    ) -> StoreResult<Read<ProjectionRecord>> {
        Ok(Read::Unknown {
            what: "exact saved-session selection is not implemented by this snapshot".into(),
        })
    }
    /// One exact process checkpoint under the same target-control authority,
    /// so a creator or captain can stop what another principal launched.
    fn control_process(
        &mut self,
        _target: AgentId,
        _lifecycle: LifecycleId,
    ) -> StoreResult<Read<ProjectionRecord>> {
        Ok(Read::Unknown {
            what: "exact process control selection is not implemented by this snapshot".into(),
        })
    }
    /// The coordination home's Owner when this snapshot is scoped to the coordination home.
    fn coordination_home_owner(&mut self) -> StoreResult<Option<se_types::HumanId>> {
        Ok(None)
    }
    /// Check whether `selector` aims at the Chief of Staff currently attached to this project.
    fn matches_attached_chief(
        &mut self,
        _selector: &str,
    ) -> StoreResult<crate::AttachedChiefMatch> {
        Ok(crate::AttachedChiefMatch::NoMatch { attached: false })
    }
    /// Exact credential head for host-owned rotation and cleanup; owner-only.
    fn credential_head(&self, _id: RecordId) -> StoreResult<Read<CredentialHead>> {
        Ok(Read::Unknown {
            what: "credential head is unavailable in this snapshot".into(),
        })
    }
    fn process(&mut self, id: LifecycleId) -> StoreResult<Read<ProjectionRecord>>;
    /// Internal recorded custody for status/agent control, not a public process.list operation.
    fn processes(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    fn working_state(&mut self, agent: AgentId) -> StoreResult<Read<ProjectionRecord>>;
    /// The agent's current cursor for one purpose and whether it was acknowledged.
    fn cursor(&mut self, agent: AgentId, purpose: String) -> StoreResult<Read<CursorHead>>;
    fn resume_head(&mut self, principal: Actor) -> StoreResult<Read<ResumeHead>>;
    fn pending_effects(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    fn effect(&mut self, id: RecordId) -> StoreResult<Read<ProjectionRecord>>;
    fn integrations(&mut self, budget: ReadBudget) -> StoreResult<Page<ProjectionRecord>>;
    /// Resolve the original key and semantic intent before native I/O or head checks.
    fn resolve_request(&mut self, _request: &RequestIdentity) -> StoreResult<Read<CommitReceipt>>;
    fn operation_receipt(
        &mut self,
        actor: Actor,
        request_key: IdempotencyKey,
    ) -> StoreResult<Read<CommitReceipt>>;
    fn import_progress(
        &mut self,
        import: RecordId,
        budget: ReadBudget,
    ) -> StoreResult<Page<ImportCheckpoint>>;
    fn close(self) -> StoreResult<()>
    where
        Self: Sized;
}
