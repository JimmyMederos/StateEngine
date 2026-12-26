//! Join the one native checkpoint codec to protected store indices, plus the
//! auxiliary provider custody kept beside the store (see `auxiliary`). Native
//! handles are never reconstructed here.
use se_proc::{
    CheckpointKind, CheckpointPrincipal, CheckpointSource, LifecycleState, ProcessRecord,
    RootPublication,
};
use se_store::{
    Actor, ContainmentFact, OwnerGuardInventory, ProcessState, RecordedIdentity, RootIdentityState,
};
use se_types::Result;

mod auxiliary;
mod session;
pub use auxiliary::{auxiliary_custody_held, codex_recovery_required};
pub use session::verify_session_process;
#[cfg(feature = "runtime")]
pub(crate) use session::{verify_session_peer, verify_session_trees};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerInventoryMode {
    /// Strict custody check: live-host pending launch custody refuses with
    /// retryable `StateConflict("native launch custody")`.
    Strict,
    /// Read-only Owner inspection (`Effect::Read` with `HumanPolicy::Never`):
    /// all published records are still verified and returned for ancestry
    /// checks, and corrupt, unreadable, or dead-host-unpublished custody still
    /// refuses; only an in-flight `Reservation` / `Scope` / `Root` owned by a
    /// verified live host is tolerated without blocking read-only inspection.
    ReadOnly,
    /// Owner writes and host stop that need no human terminal: as `ReadOnly`,
    /// but a pending `Scope` still refuses. Between scope and root the launch
    /// can run helper processes, such as the Grapt bootstrap, that no
    /// inventory records. A `Reservation` has no child yet and a `Root` is
    /// returned as a verified record, so both are tolerated.
    Write,
}

/// The custody mode for one Owner call: strict when it needs a human
/// terminal (including through its CLI selections), otherwise the read or
/// write tolerance of live pending custody.
pub fn owner_mode_for(
    operation: &se_core::ops::AnyOp,
    selections: Option<&se_core::ops::CliSelections>,
) -> OwnerInventoryMode {
    if !operation.tolerates_live_pending_custody(selections) {
        OwnerInventoryMode::Strict
    } else if operation.meta().effect == se_core::registry::Effect::Read {
        OwnerInventoryMode::ReadOnly
    } else {
        OwnerInventoryMode::Write
    }
}

#[derive(Clone, Debug)]
pub struct DecodedOwnerInventory {
    pub records: Vec<ProcessRecord>,
    /// The agent whose tree each record (same index) holds; `None` for
    /// owner-run and shared provider helper custody.
    pub agents: Vec<Option<se_types::AgentId>>,
    pub has_live_pending_custody: bool,
}

/// The provider custody kept beside the store under `home`, for a caller
/// whose store is absent or unreadable. Those records do not live in the
/// store and outlive it, so a missing or broken store never proves that no
/// provider tree is running. The same rules and refusals apply as when they
/// join a store inventory.
pub fn decode_auxiliary_custody(
    home: &std::path::Path,
    mode: OwnerInventoryMode,
) -> Result<DecodedOwnerInventory> {
    let auxiliary = auxiliary::read(home, mode)?;
    Ok(DecodedOwnerInventory {
        agents: vec![None; auxiliary.records.len()],
        records: auxiliary.records,
        has_live_pending_custody: auxiliary.has_live_pending_custody,
    })
}

enum PendingOwnerDecision {
    Continue,
    SkipDeadReservation,
    SkipLivePending,
    EmitLivePendingRoot(Box<ProcessRecord>),
}

pub fn decode_owner_inventory(inventory: &OwnerGuardInventory) -> Result<Vec<ProcessRecord>> {
    Ok(decode_owner_inventory_with_mode(inventory, OwnerInventoryMode::Strict)?.records)
}

pub fn decode_owner_inventory_with_mode(
    inventory: &OwnerGuardInventory,
    mode: OwnerInventoryMode,
) -> Result<DecodedOwnerInventory> {
    let mut records = Vec::with_capacity(inventory.processes.len());
    let mut agents = Vec::with_capacity(inventory.processes.len());
    let mut has_live_pending_custody = false;
    for entry in &inventory.processes {
        let identity = &entry.identity;
        let checkpoint =
            se_proc::decode_checkpoint(identity.custody.format_version, &identity.custody.record)
                .map_err(|error| unreadable(&error.to_string()))?;
        verify_checkpoint_header(&checkpoint, identity)?;
        let agent = match &checkpoint.principal {
            CheckpointPrincipal::Agent(agent) => Some(agent.clone()),
            CheckpointPrincipal::Human(_) => None,
        };
        match check_pending_owner(&checkpoint, entry.state, identity, mode)? {
            PendingOwnerDecision::Continue => {}
            PendingOwnerDecision::SkipDeadReservation => continue,
            PendingOwnerDecision::SkipLivePending => {
                has_live_pending_custody = true;
                continue;
            }
            PendingOwnerDecision::EmitLivePendingRoot(record) => {
                has_live_pending_custody = true;
                records.push(*record);
                agents.push(agent);
                continue;
            }
        }
        #[cfg(windows)]
        if check_windows_prepared_job(&checkpoint, entry.state, identity)? {
            continue;
        }
        let (record, terminal_cleanup) = resolve_guard_record(&checkpoint, entry.state)?;
        if (!terminal_cleanup && !state_matches(record.state, entry.state))
            || record.ownership_release.is_some()
        {
            return Err(unreadable(
                "checkpoint state/release differs from the protected unresolved process index",
            ));
        }
        verify_recorded_root(record, identity)?;
        // BootId is an opaque display/transport label, with no native encoding
        // contract. The decoded native boot/start pair is validated by the codec
        // and checked against the kernel by observe_owner; it is never replaced
        // by that label or by PID-only discovery here.
        records.push(record.clone());
        agents.push(agent);
    }
    // Provider helpers whose custody is kept beside the store join the same
    // ancestry inventory, so a process in their trees is never read as Owner.
    // A helper may serve several agents, so its tree names none of them.
    let auxiliary = auxiliary::read(&inventory.home, mode)?;
    agents.resize(records.len() + auxiliary.records.len(), None);
    records.extend(auxiliary.records);
    Ok(DecodedOwnerInventory {
        records,
        agents,
        has_live_pending_custody: has_live_pending_custody || auxiliary.has_live_pending_custody,
    })
}
fn verify_checkpoint_header(
    checkpoint: &se_proc::Checkpoint,
    identity: &se_store::ProcessIdentityRecord,
) -> Result<()> {
    let principal_matches = match (&checkpoint.principal, &identity.principal) {
        (CheckpointPrincipal::Agent(a), Actor::Agent(b)) => a == b,
        (CheckpointPrincipal::Human(a), Actor::Human(b)) => a == b,
        (
            CheckpointPrincipal::Agent(_),
            Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_),
        )
        | (
            CheckpointPrincipal::Human(_),
            Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_),
        ) => false,
    };
    let root_matches = matches!(
        (&checkpoint.root_identity, &identity.root_identity),
        (
            RootPublication::NoChildCreated,
            RootIdentityState::NoChildCreated
        ) | (RootPublication::Unpublished, RootIdentityState::Unpublished)
            | (RootPublication::Identified, RootIdentityState::Identified)
            | (RootPublication::Unknown, RootIdentityState::Unknown)
    );
    if checkpoint.lifecycle != identity.record
        || checkpoint.session != identity.session
        || !principal_matches
        || !root_matches
    {
        return Err(unreadable(
            "checkpoint lifecycle/principal/session/root publication differs from the protected process index",
        ));
    }
    Ok(())
}
fn check_pending_owner(
    checkpoint: &se_proc::Checkpoint,
    state: ProcessState,
    identity: &se_store::ProcessIdentityRecord,
    mode: OwnerInventoryMode,
) -> Result<PendingOwnerDecision> {
    let Some(alive) = pending_owner_alive(checkpoint)? else {
        return Ok(PendingOwnerDecision::Continue);
    };
    if alive {
        if mode != OwnerInventoryMode::Strict {
            return classify_live_pending(checkpoint, state, identity, mode);
        }
        return Err(live_pending_conflict());
    }
    // C1 precedes child publication. Once its exact owner is gone,
    // this reservation contributes no root to caller ancestry.
    // Keep the protected checkpoint intact: startup must still
    // reconcile native custody and commit its own exit witness.
    // A different native birth or executable is not the original
    // owner. This grants no signal rights over that successor;
    // scope/root custody and unreadable observations still refuse.
    if matches!(checkpoint.checkpoint, CheckpointKind::Reservation(_))
        && state == ProcessState::Reserved
        && matches!(identity.instance, RecordedIdentity::Absent { .. })
        && matches!(identity.containment, ContainmentFact::NotLaunched)
    {
        Ok(PendingOwnerDecision::SkipDeadReservation)
    } else {
        Ok(PendingOwnerDecision::Continue)
    }
}

/// For pending custody (reservation, scope or root), whether the exact host
/// that owns it is still running; `None` for any other checkpoint. A different
/// birth at the same PID, an exit or an absent PID is a gone owner; an
/// unreadable observation refuses.
fn pending_owner_alive(checkpoint: &se_proc::Checkpoint) -> Result<Option<bool>> {
    let owner = match &checkpoint.checkpoint {
        CheckpointKind::Reservation(value) => &value.owner,
        CheckpointKind::Scope(value) => &value.reservation.owner,
        CheckpointKind::Root(value) => &value.scope.reservation.owner,
        _ => return Ok(None),
    };
    let observed = se_proc::read_process(owner.machine.clone(), owner.pid)
        .map_err(|error| unreadable(&format!("{error:?}")))?;
    Ok(Some(
        matches!(&observed, se_proc::ProcessRead::Present(value)
        if value.identity == *owner
            && matches!(value.state, se_proc::NativeState::Running | se_proc::NativeState::Stopped)),
    ))
}

const LAUNCH_CUSTODY: &str = "native launch custody";

/// Whether this is the refusal that ends once a running host records its launch.
#[cfg(feature = "listener")]
pub(crate) fn is_live_pending_conflict(error: &se_types::SeError) -> bool {
    matches!(
        error.body.detail(),
        se_types::Detail::StateConflict(conflict) if conflict.subject == LAUNCH_CUSTODY
    )
}

pub(crate) fn live_pending_conflict() -> se_types::SeError {
    se_types::ErrorBody::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: LAUNCH_CUSTODY.into(),
            reason: "The original host is still alive and launch custody has not finished publication or retirement; owner admission remains withheld.".into(),
            next_step: "Wait one second, then retry the same command with its original request key. If this persists, inspect the original host; do not delete custody records.".into(),
        },
    ))
    .with_retry(se_types::Retry::After(std::time::Duration::from_secs(1)))
    .with_committed(se_types::ErrorCommitted::No)
    .into()
}

fn classify_live_pending(
    checkpoint: &se_proc::Checkpoint,
    state: ProcessState,
    identity: &se_store::ProcessIdentityRecord,
    mode: OwnerInventoryMode,
) -> Result<PendingOwnerDecision> {
    match &checkpoint.checkpoint {
        CheckpointKind::Reservation(_) => {
            if state == ProcessState::Reserved
                && matches!(identity.instance, RecordedIdentity::Absent { .. })
                && matches!(identity.containment, ContainmentFact::NotLaunched)
            {
                Ok(PendingOwnerDecision::SkipLivePending)
            } else {
                Err(unreadable(
                    "pending reservation custody differs from the protected process index",
                ))
            }
        }
        CheckpointKind::Scope(scope) => {
            if state != ProcessState::Starting
                || !matches!(identity.instance, RecordedIdentity::Absent { .. })
                || !containment_matches_scope(&scope.scope, scope.guarantee, &identity.containment)
            {
                return Err(unreadable(
                    "pending scope custody differs from the protected process index",
                ));
            }
            // Windows spawns runnable children atomically inside the Job object
            // without a separate CheckpointKind::Root; never skip a live Job scope.
            if mode == OwnerInventoryMode::Write
                || matches!(scope.scope, se_proc::ScopeIdentity::WindowsJob { .. })
            {
                return Err(live_pending_conflict());
            }
            Ok(PendingOwnerDecision::SkipLivePending)
        }
        CheckpointKind::Root(root) => {
            if state != ProcessState::Starting
                || !containment_matches_scope(
                    &root.scope.scope,
                    root.scope.guarantee,
                    &identity.containment,
                )
            {
                return Err(unreadable(
                    "pending root custody differs from the protected process index",
                ));
            }
            let record = pending_root_record(checkpoint, root, identity)?;
            Ok(PendingOwnerDecision::EmitLivePendingRoot(Box::new(record)))
        }
        _ => Ok(PendingOwnerDecision::Continue),
    }
}

fn containment_matches_scope(
    scope: &se_proc::ScopeIdentity,
    guarantee: se_proc::ContainmentGuarantee,
    containment: &ContainmentFact,
) -> bool {
    match (guarantee, containment) {
        (
            se_proc::ContainmentGuarantee::KernelScope { .. },
            ContainmentFact::Contained { kind, .. },
        ) => matches!(
            (scope, kind),
            (
                se_proc::ScopeIdentity::WindowsJob { .. },
                se_store::ContainmentKind::Job
            ) | (
                se_proc::ScopeIdentity::LinuxCgroup { .. },
                se_store::ContainmentKind::Cgroup
            )
        ),
        (
            se_proc::ContainmentGuarantee::TrackedTree { .. },
            ContainmentFact::Uncontained {
                cause: se_store::ContainmentCause::NoDelegation,
                ..
            },
        ) => true,
        (
            se_proc::ContainmentGuarantee::Uncontained { reason },
            ContainmentFact::Uncontained { cause, .. },
        ) => matches!(
            (reason, cause),
            (
                se_proc::UncontainedReason::NoUserManager,
                se_store::ContainmentCause::NoUserManager
            ) | (
                se_proc::UncontainedReason::NoDelegation,
                se_store::ContainmentCause::NoDelegation
            ) | (
                se_proc::UncontainedReason::CgroupV2Absent,
                se_store::ContainmentCause::CgroupV2Absent
            ) | (
                se_proc::UncontainedReason::CgroupUnreadable,
                se_store::ContainmentCause::CgroupUnreadable
            ) | (
                se_proc::UncontainedReason::ScopeCreateFailed,
                se_store::ContainmentCause::ScopeCreateFailed
            )
        ),
        _ => false,
    }
}

fn pending_root_record(
    checkpoint: &se_proc::Checkpoint,
    root: &se_proc::RootCheckpoint,
    identity: &se_store::ProcessIdentityRecord,
) -> Result<ProcessRecord> {
    let RecordedIdentity::Present(instance) = &identity.instance else {
        return Err(unreadable(
            "pending root custody has no readable recorded root identity",
        ));
    };
    let record = root_record(checkpoint, root, *instance.fields().argv_sha256.as_bytes());
    verify_recorded_root(&record, identity)?;
    Ok(record)
}

/// The starting process record a root checkpoint implies, for ancestry only.
fn root_record(
    checkpoint: &se_proc::Checkpoint,
    root: &se_proc::RootCheckpoint,
    argv_sha256: [u8; 32],
) -> ProcessRecord {
    let (scope, entry) = match &root.scope.scope {
        se_proc::ScopeIdentity::WindowsJob { .. } => (
            root.scope.scope.clone(),
            se_proc::EntryMethod::WindowsJobList,
        ),
        se_proc::ScopeIdentity::LinuxCgroup { .. } => {
            (root.scope.scope.clone(), se_proc::EntryMethod::LinuxClone3)
        }
        se_proc::ScopeIdentity::LinuxTracked { .. } => (
            root.scope.scope.clone(),
            se_proc::EntryMethod::LinuxProcessGroup,
        ),
        se_proc::ScopeIdentity::LinuxPrepared { .. } => (
            se_proc::ScopeIdentity::LinuxTracked {
                process_group: root.pre_exec.pid,
                root: root.pre_exec.clone(),
            },
            se_proc::EntryMethod::LinuxProcessGroup,
        ),
        se_proc::ScopeIdentity::MacOsTracked { .. } => (
            root.scope.scope.clone(),
            se_proc::EntryMethod::TerminalAttach,
        ),
        se_proc::ScopeIdentity::MacOsPrepared { .. } => (
            se_proc::ScopeIdentity::MacOsTracked {
                process_group: root.pre_exec.pid,
                root: root.pre_exec.clone(),
            },
            se_proc::EntryMethod::TerminalAttach,
        ),
    };
    ProcessRecord {
        format_version: checkpoint.format_version,
        lifecycle: checkpoint.lifecycle.clone(),
        host: root.scope.reservation.host,
        owner: root.scope.reservation.owner.clone(),
        generation: root.scope.reservation.generation,
        root: root.pre_exec.clone(),
        macos_boot_session: root.macos_boot_session.clone(),
        scope,
        tracked_obligations: None,
        guarantee: root.scope.guarantee,
        entry,
        state: LifecycleState::Starting,
        ownership_release: None,
        exit_status: None,
        observed_at_unix_ns: root.scope.reservation.created_at_unix_ns,
        argv_sha256,
    }
}
#[cfg(windows)]
fn check_windows_prepared_job(
    checkpoint: &se_proc::Checkpoint,
    state: ProcessState,
    identity: &se_store::ProcessIdentityRecord,
) -> Result<bool> {
    let prepared = match (&checkpoint.checkpoint, state) {
        (CheckpointKind::Scope(prepared), ProcessState::Starting) => Some(prepared),
        // A second crash can interrupt credential/file cleanup after
        // native exit was committed. Re-probe the original job rather
        // than treating its terminal witness as a current observation.
        (CheckpointKind::Exit { source, .. }, ProcessState::Exited) => match source.as_ref() {
            CheckpointSource::Scope(prepared) => Some(prepared),
            _ => None,
        },
        _ => None,
    };
    if let Some(prepared) = prepared
        && matches!(identity.instance, RecordedIdentity::Absent { .. })
        && matches!(
            identity.containment,
            ContainmentFact::Contained {
                kind: se_store::ContainmentKind::Job,
                ..
            }
        )
    {
        // Unlike an uncontained tree, the original Windows job can
        // independently prove closure before any root was published.
        // Keep its protected bytes: normal startup still has to commit
        // retirement, revoke credentials and remove the exact files.
        se_proc::observe_prepared_scope_exit(prepared)
            .map_err(|error| unreadable(&format!("{error:?}")))?;
        return Ok(true);
    }
    Ok(false)
}
fn resolve_guard_record(
    checkpoint: &se_proc::Checkpoint,
    state: ProcessState,
) -> Result<(&ProcessRecord, bool)> {
    match checkpoint
        .owner_guard_record()
        .map_err(|error| unreadable(&error.to_string()))?
    {
        Some(record) => Ok((record, false)),
        None => match (&checkpoint.checkpoint, state) {
            // Native exit is committed before final capture/session cleanup.
            // Keep the original process in the ancestry inventory while that
            // debt is reconciled; do not turn a terminal marker into absence
            // or use its old witness as a fresh native observation.
            (CheckpointKind::Exit { source, .. }, ProcessState::Exited) => match source.as_ref() {
                CheckpointSource::Process(record) => Ok((record, true)),
                _ => Err(unreadable(
                    "terminal cleanup lacks an identified process source for owner ancestry",
                )),
            },
            _ => Err(unreadable(
                "terminal checkpoint contradicts an unresolved process index; reconcile the index before owner admission",
            )),
        },
    }
}
fn verify_recorded_root(
    record: &ProcessRecord,
    identity: &se_store::ProcessIdentityRecord,
) -> Result<()> {
    let RecordedIdentity::Present(instance) = &identity.instance else {
        return Err(unreadable(
            "published custody has no readable recorded root identity",
        ));
    };
    let fields = instance.fields();
    let started =
        crate::host_process::same_start(&record.root.start, &fields.started).unwrap_or(false);
    if record.root.machine != fields.machine
        || record.root.pid.0 != fields.pid.get()
        || !started
        || record.root.image != fields.executable.to_local()?
        || record.argv_sha256 != *fields.argv_sha256.as_bytes()
    {
        return Err(unreadable(
            "native checkpoint root machine/PID/birth/image/argv differs from its protected index",
        ));
    }
    Ok(())
}
fn state_matches(native: LifecycleState, stored: ProcessState) -> bool {
    // StopRequested is a FULL control-intent barrier before native effects;
    // StopUnproved can retain that same checkpoint after a failed observation.
    // Neither is a new native identity or an exit/release witness. The original
    // root and custody remain necessary for the independent ancestry check.
    if matches!(
        stored,
        ProcessState::StopRequested | ProcessState::StopUnproved
    ) && matches!(
        native,
        LifecycleState::Running
            | LifecycleState::LeaderExited
            | LifecycleState::StopRequested
            | LifecycleState::StopUnproved
    ) {
        return true;
    }
    matches!(
        (native, stored),
        (LifecycleState::Reserved, ProcessState::Reserved)
            | (LifecycleState::Starting, ProcessState::Starting)
            // The exact exec checkpoint precedes provider readiness and C3.
            | (LifecycleState::Running, ProcessState::Starting)
            | (LifecycleState::Running, ProcessState::Running)
            | (LifecycleState::LeaderExited, ProcessState::LeaderExited)
            | (LifecycleState::StopRequested, ProcessState::StopRequested)
            | (LifecycleState::StopUnproved, ProcessState::StopUnproved)
            | (LifecycleState::Lost, ProcessState::Lost)
    )
}
fn unreadable(reason: &str) -> se_types::SeError {
    se_core::scope::unreadable("protected native custody inventory", reason)
}

#[cfg(feature = "runtime")]
pub(crate) fn verify_owner_peer(
    inventory: &OwnerGuardInventory,
    expected_owner: &se_types::HumanId,
    peer: &crate::PeerProof,
    mode: OwnerInventoryMode,
) -> Result<bool> {
    if inventory.owners.as_slice() != [expected_owner.clone()] {
        return Err(se_types::SeError::invalid(
            "host owner",
            "the same current protected store owner",
        ));
    }
    let decoded = decode_owner_inventory_with_mode(inventory, mode)?;
    let native = peer.native();
    let start = crate::host_process::proc_start(native.started());
    let observed = se_proc::observe_owner(
        se_proc::OwnerTarget::Process {
            pid: se_proc::ProcessId(native.pid()),
            start: &start,
        },
        &decoded.records,
    )
    .map_err(|e| se_core::scope::unreadable("native IPC peer ancestry", &e.to_string()))?;
    let owner = match observed.owner() {
        se_proc::NativeOwner::Unix {
            real_uid,
            effective_uid,
        } if real_uid == effective_uid => effective_uid.to_string(),
        se_proc::NativeOwner::Windows { sid } => sid.clone(),
        _ => {
            return Err(se_types::SeError::invalid(
                "native peer owner",
                "matching real and effective OS users",
            ));
        }
    };
    let expected = match native.principal() {
        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
    };
    if owner != expected {
        return Err(se_types::SeError::new(se_types::Detail::OsUserMismatch(
            se_types::details::OsUserMismatch {
                expected,
                actual: owner,
            },
        )));
    }
    ipc_owner_tree(observed.agent_trees())?;
    Ok(decoded.has_live_pending_custody)
}

/// The IPC owner refusal for a peer in any agent tree, under the shared
/// precedence (`AgentTreeRelation`): the vanished-job remedy is attached only
/// when no witnessed match exists.
#[cfg(any(feature = "runtime", test))]
fn ipc_owner_tree(trees: &[se_proc::AgentTreeMatch]) -> Result<()> {
    let refusal = || {
        se_types::SeError::new(se_types::Detail::OwnerRequired(
            se_types::details::OwnerRequired {
                op: "IPC owner".into(),
            },
        ))
    };
    match se_proc::AgentTreeRelation::of(trees) {
        se_proc::AgentTreeRelation::Outside => Ok(()),
        se_proc::AgentTreeRelation::Witnessed(_) => Err(refusal()),
        se_proc::AgentTreeRelation::UnobservablePersistentJob(_) => {
            let mut refusal = refusal();
            refusal.body = refusal.body.with_remedy(se_types::Remedy {
                text: se_core::admission::UNOBSERVABLE_PERSISTENT_JOB_REMEDY.into(),
                command: None,
            });
            Err(refusal)
        }
    }
}

#[cfg(test)]
mod tests {
    /// The host's IPC owner check attaches the vanished-job remedy only to a
    /// vanished-only observation; a witnessed match keeps the plain refusal.
    #[test]
    fn the_ipc_remedy_names_a_vanished_job_only_when_nothing_is_witnessed() {
        use se_proc::{AgentTreeBasis as B, AgentTreeMatch};
        let remedy = |trees: &[AgentTreeMatch]| {
            super::ipc_owner_tree(trees)
                .err()
                .and_then(|error| error.body.remedy(&se_types::RenderCx::default()).ok())
                .map(|remedy| remedy.text)
        };
        let vanished = AgentTreeMatch {
            record_index: 0,
            basis: B::VanishedPersistentJob,
        };
        let witnessed = AgentTreeMatch {
            record_index: 1,
            basis: B::WindowsJob,
        };
        assert!(super::ipc_owner_tree(&[]).is_ok());
        let named = se_core::admission::UNOBSERVABLE_PERSISTENT_JOB_REMEDY;
        assert_eq!(
            remedy(std::slice::from_ref(&vanished)).as_deref(),
            Some(named)
        );
        let mixed = remedy(&[vanished, witnessed]);
        assert!(mixed.is_some_and(|text| text != named));
    }

    use super::*;
    use std::time::Duration;

    #[test]
    fn live_windows_job_scope_never_skips_in_readonly_mode() -> Result<()> {
        let lifecycle = se_proc::LifecycleId::from_parts(1_700_000_000_001, [9; 10])
            .map_err(|e| unreadable(&e.to_string()))?;
        let agent = se_types::AgentId::from_parts(1_700_000_000_002, [8; 10])?;
        let host = se_proc::HostInstanceId([7; 16]);
        let owner = se_proc::ProcessIdentity {
            machine: se_types::MachineId::new("machine-win")?,
            pid: se_proc::ProcessId(4242),
            boot: se_proc::BootIdentity::WindowsAbsoluteCreationClock,
            start: se_proc::StartIdentity::Windows {
                creation_filetime: 1,
            },
            image: std::path::PathBuf::from(r"C:\Program Files\se\se.exe"),
        };
        let reservation = se_proc::LaunchReservation {
            format_version: 1,
            lifecycle: lifecycle.clone(),
            host,
            owner,
            generation: se_proc::GenerationId::new(1).map_err(|e| unreadable(&e.to_string()))?,
            scope_nonce: [5; 16],
            parent: se_proc::ReservationParent::Windows,
            created_at_unix_ns: 1,
        };
        let checkpoint = se_proc::Checkpoint {
            format_version: 1,
            lifecycle: lifecycle.clone(),
            principal: CheckpointPrincipal::Agent(agent.clone()),
            session: None,
            root_identity: RootPublication::Unpublished,
            checkpoint: CheckpointKind::Scope(se_proc::ScopeCheckpoint {
                reservation,
                parent: se_proc::ReservationParent::Windows,
                scope: se_proc::ScopeIdentity::WindowsJob {
                    host,
                    name: r"Local\se-job-test".into(),
                    persistent: false,
                },
                guarantee: se_proc::ContainmentGuarantee::KernelScope {
                    explicit_breakaway: false,
                },
            }),
        };
        let identity = se_store::ProcessIdentityRecord {
            record: lifecycle,
            principal: Actor::Agent(agent),
            session: None,
            root_identity: RootIdentityState::Unpublished,
            instance: RecordedIdentity::Absent {
                reason: "not published yet".into(),
            },
            custody: se_store::NativeCustody {
                format_version: 1,
                record: Vec::new(),
            },
            containment: ContainmentFact::Contained {
                kind: se_store::ContainmentKind::Job,
                observed_at_us: 1,
            },
        };
        let err = classify_live_pending(
            &checkpoint,
            ProcessState::Starting,
            &identity,
            OwnerInventoryMode::ReadOnly,
        )
        .err()
        .ok_or_else(|| unreadable("live WindowsJob scope unexpectedly skipped"))?;
        assert_eq!(err.body.code(), se_types::Code::StateConflict);
        assert_eq!(
            err.body.retry(),
            &se_types::Retry::After(Duration::from_secs(1))
        );
        Ok(())
    }
}
