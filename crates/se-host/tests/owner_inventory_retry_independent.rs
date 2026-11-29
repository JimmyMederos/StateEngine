//! Public decoder with actual native observations; no process-reader injection.
#![cfg(target_os = "linux")]
use se_proc::*;
use se_store::*;
use se_types::{Code, Retry};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    time::Duration,
};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
fn native(e: impl std::fmt::Debug) -> String {
    format!("{e:?}")
}
fn inventory(
    owner: ProcessIdentity,
) -> Result<(Fixture, OwnerGuardInventory), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let (direct, lease) = f.direct()?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut inventory = reader.owner_guard(&lease.files, budget(20, 65536, None)?)?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000 + serial(), [83; 10])?;
    let checkpoint = Checkpoint {
        format_version: 1,
        lifecycle: lifecycle.clone(),
        principal: CheckpointPrincipal::Agent(f.a.clone()),
        session: None,
        root_identity: RootPublication::NoChildCreated,
        checkpoint: CheckpointKind::Reservation(LaunchReservation {
            format_version: 1,
            lifecycle: lifecycle.clone(),
            host: HostInstanceId([31; 16]),
            owner,
            generation: GenerationId::new(1)?,
            scope_nonce: [37; 16],
            parent: ReservationParent::LinuxTracked,
            created_at_unix_ns: 1,
        }),
    };
    let custody = encode_checkpoint(&checkpoint)?;
    inventory.has_process_records = true;
    inventory.processes = vec![OwnerGuardProcess {
        project: f.project.clone(),
        revision: Revision {
            value: std::num::NonZeroU64::MIN,
        },
        state: ProcessState::Reserved,
        identity: ProcessIdentityRecord {
            record: lifecycle,
            principal: Actor::Agent(f.a.clone()),
            session: None,
            root_identity: RootIdentityState::NoChildCreated,
            instance: RecordedIdentity::Absent {
                reason: "not published yet".into(),
            },
            custody: NativeCustody {
                format_version: 1,
                record: custody,
            },
            containment: ContainmentFact::NotLaunched,
        },
    }];
    direct.close()?;
    drop(lease);
    Ok((f, inventory))
}
fn owner() -> Result<ProcessIdentity, Box<dyn std::error::Error>> {
    current_process_identity(MachineId::new("independent-owner-retry")?)
        .map_err(|e| native(e).into())
}
fn refusal(
    inventory: &OwnerGuardInventory,
) -> Result<se_types::SeError, Box<dyn std::error::Error>> {
    se_host::decode_owner_inventory(inventory)
        .err()
        .ok_or_else(|| "unpublished custody granted owner admission".into())
}
#[test]
fn exact_live_original_owner_only_gets_a_bounded_retry() -> Check {
    let (_f, inventory) = inventory(owner()?)?;
    let error = refusal(&inventory)?;
    assert_eq!(error.body.code(), Code::StateConflict);
    assert_eq!(error.body.retry(), &Retry::After(Duration::from_secs(1)));
    Ok(())
}
/// Protects: a reused owner PID is not the original live host and cannot deadlock C1 recovery.
#[test]
fn replaced_owner_birth_admits_c1_without_signalling_the_new_process() -> Check {
    let mut stale = owner()?;
    let StartIdentity::Linux { start_ticks } = &mut stale.start else {
        return Err("native Linux owner required".into());
    };
    *start_ticks = start_ticks
        .checked_sub(1)
        .ok_or("earlier native birth required")?;
    let (_f, inventory) = inventory(stale)?;
    let custody = inventory.processes[0].identity.custody.record.clone();
    assert!(se_host::decode_owner_inventory(&inventory)?.is_empty());
    assert_eq!(inventory.processes[0].identity.custody.record, custody);
    assert!(matches!(
        read_process(owner()?.machine, ProcessId(std::process::id())).map_err(native)?,
        ProcessRead::Present(_)
    ));
    Ok(())
}
struct ChildOwner {
    child: Child,
    output: BufReader<std::process::ChildStdout>,
    identity: ProcessIdentity,
}
impl ChildOwner {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let code = "import ctypes,sys; print('ready',flush=True); input(); ctypes.CDLL(None).prctl(4,0); print('sealed',flush=True); input()";
        let mut child = Command::new("/usr/bin/python3")
            .args(["-c", code])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = BufReader::new(child.stdout.take().ok_or("child stdout")?);
        let mut ready = String::new();
        output.read_line(&mut ready)?;
        if ready.trim() != "ready" {
            return Err("native child did not reach observation barrier".into());
        }
        let identity = match read_process(
            MachineId::new("independent-owner-retry")?,
            ProcessId(child.id()),
        )
        .map_err(native)?
        {
            ProcessRead::Present(value) => value.identity,
            _ => return Err("live child owner unreadable before barrier".into()),
        };
        Ok(Self {
            child,
            output,
            identity,
        })
    }
    fn seal(&mut self) -> Check {
        self.child
            .stdin
            .as_mut()
            .ok_or("child stdin")?
            .write_all(b"seal\n")?;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        assert_eq!(line.trim(), "sealed");
        Ok(())
    }
    fn finish(&mut self) -> Check {
        if let Some(mut input) = self.child.stdin.take() {
            input.write_all(b"seal\nexit\n")?;
        }
        assert!(self.child.wait()?.success());
        Ok(())
    }
}
impl Drop for ChildOwner {
    fn drop(&mut self) {
        if self.child.stdin.is_some() {
            let _ = self.finish();
        }
    }
}
/// Bug: 927f3cfc — a dead host's C1 reservation blocked every supported recovery command.
#[test]
fn dead_original_owner_admits_without_consuming_its_protected_custody() -> Check {
    let mut child = ChildOwner::new()?;
    let identity = child.identity.clone();
    child.finish()?;
    let (_f, mut inventory) = inventory(identity)?;
    let custody = inventory.processes[0].identity.custody.record.clone();
    for _ in 0..2 {
        assert!(se_host::decode_owner_inventory(&inventory)?.is_empty());
        assert_eq!(inventory.processes[0].identity.custody.record, custody);
        assert_eq!(inventory.processes[0].state, ProcessState::Reserved);
    }
    // Omission is legal only for an unpublished, unlaunched C1 reservation.
    inventory.processes[0].state = ProcessState::Running;
    assert_eq!(refusal(&inventory)?.body.code(), Code::SourceUnreadable);
    inventory.processes[0].state = ProcessState::Reserved;
    inventory.processes[0].identity.root_identity = RootIdentityState::Identified;
    assert_eq!(refusal(&inventory)?.body.code(), Code::SourceUnreadable);
    Ok(())
}
#[test]
fn actual_unreadable_native_owner_stays_closed() -> Check {
    let mut child = ChildOwner::new()?;
    let identity = child.identity.clone();
    child.seal()?;
    let native_error = read_process(identity.machine.clone(), identity.pid)
        .err()
        .ok_or("fixture did not make the real native identity unreadable")?;
    assert_eq!(native_error.code, ProcErrorCode::IdentityUnreadable);
    let (_f, inventory) = inventory(identity)?;
    let error = refusal(&inventory)?;
    child.finish()?;
    assert_eq!(error.body.code(), Code::SourceUnreadable);
    assert_eq!(error.body.retry(), &Retry::Never);
    Ok(())
}
#[test]
fn corrupt_and_mismatched_custody_never_become_retryable_or_empty() -> Check {
    let (_f, mut inventory) = inventory(owner()?)?;
    let original = inventory.processes[0].identity.custody.record.clone();
    for bytes in [b"{broken".to_vec(), vec![], original.clone()] {
        inventory.processes[0].identity.custody.record = bytes;
        if inventory.processes[0].identity.custody.record == original {
            inventory.processes[0].identity.root_identity = RootIdentityState::Identified;
        }
        let error = refusal(&inventory)?;
        assert_eq!(error.body.code(), Code::SourceUnreadable);
        assert_eq!(error.body.retry(), &Retry::Never);
    }
    Ok(())
}

/// Protects: a changed owner executable proves the old C1 owner gone, without touching its successor.
#[test]
fn changed_owner_image_admits_c1_without_consuming_custody() -> Check {
    let mut stale = owner()?;
    stale.image = std::path::PathBuf::from("/usr/bin/false");
    let (_f, inventory) = inventory(stale)?;
    let custody = inventory.processes[0].identity.custody.record.clone();
    assert!(se_host::decode_owner_inventory(&inventory)?.is_empty());
    assert_eq!(inventory.processes[0].identity.custody.record, custody);
    Ok(())
}

fn scope_inventory(
    owner: ProcessIdentity,
) -> Result<(Fixture, OwnerGuardInventory), Box<dyn std::error::Error>> {
    let (f, mut inv) = inventory(owner.clone())?;
    let lifecycle = inv.processes[0].identity.record.clone();
    let reservation = LaunchReservation {
        format_version: 1,
        lifecycle: lifecycle.clone(),
        host: HostInstanceId([31; 16]),
        owner,
        generation: GenerationId::new(1)?,
        scope_nonce: [37; 16],
        parent: ReservationParent::LinuxTracked,
        created_at_unix_ns: 1,
    };
    let checkpoint = Checkpoint {
        format_version: 1,
        lifecycle,
        principal: CheckpointPrincipal::Agent(f.a.clone()),
        session: None,
        root_identity: RootPublication::Unpublished,
        checkpoint: CheckpointKind::Scope(ScopeCheckpoint {
            reservation,
            parent: ReservationParent::LinuxTracked,
            scope: ScopeIdentity::LinuxPrepared { nonce: [37; 16] },
            guarantee: ContainmentGuarantee::Uncontained {
                reason: UncontainedReason::NoDelegation,
            },
        }),
    };
    inv.processes[0].state = ProcessState::Starting;
    inv.processes[0].identity.root_identity = RootIdentityState::Unpublished;
    inv.processes[0].identity.containment = ContainmentFact::Uncontained {
        cause: ContainmentCause::NoDelegation,
        observed_at_us: 1,
        probe: None,
    };
    inv.processes[0].identity.custody.record = encode_checkpoint(&checkpoint)?;
    Ok((f, inv))
}

fn root_inventory(
    owner: ProcessIdentity,
    pre_exec: ProcessIdentity,
) -> Result<(Fixture, OwnerGuardInventory), Box<dyn std::error::Error>> {
    let (f, mut inv) = scope_inventory(owner.clone())?;
    let lifecycle = inv.processes[0].identity.record.clone();
    let reservation = LaunchReservation {
        format_version: 1,
        lifecycle: lifecycle.clone(),
        host: HostInstanceId([31; 16]),
        owner,
        generation: GenerationId::new(1)?,
        scope_nonce: [37; 16],
        parent: ReservationParent::LinuxTracked,
        created_at_unix_ns: 1,
    };
    let scope = ScopeCheckpoint {
        reservation,
        parent: ReservationParent::LinuxTracked,
        scope: ScopeIdentity::LinuxPrepared { nonce: [37; 16] },
        guarantee: ContainmentGuarantee::Uncontained {
            reason: UncontainedReason::NoDelegation,
        },
    };
    let checkpoint = Checkpoint {
        format_version: 1,
        lifecycle,
        principal: CheckpointPrincipal::Agent(f.a.clone()),
        session: None,
        root_identity: RootPublication::Identified,
        checkpoint: CheckpointKind::Root(RootCheckpoint {
            scope,
            pre_exec: pre_exec.clone(),
            macos_boot_session: None,
            intended_executable: pre_exec.image.clone(),
        }),
    };
    let argv_sha256 = se_types::Sha256::from_bytes([9; 32]);
    let instance = se_types::ProcessInstance::from_observation(se_types::ProcessFields {
        machine: pre_exec.machine.clone(),
        boot: se_types::BootId::new("boot-test")?,
        pid: std::num::NonZeroU32::new(pre_exec.pid.0).ok_or("nonzero pid")?,
        started: match pre_exec.start {
            StartIdentity::Linux { start_ticks } => se_types::StartIdentity::Linux { start_ticks },
            _ => return Err("native Linux start identity required".into()),
        },
        executable: se_types::NativePath::from_local(pre_exec.image)?,
        argv_sha256,
    })?;
    inv.processes[0].state = ProcessState::Starting;
    inv.processes[0].identity.root_identity = RootIdentityState::Identified;
    inv.processes[0].identity.instance = RecordedIdentity::Present(instance);
    inv.processes[0].identity.custody.record = encode_checkpoint(&checkpoint)?;
    Ok((f, inv))
}

#[test]
fn readonly_mode_tolerates_live_pending_custody_while_preserving_strict_and_dead_host_checks()
-> Check {
    use se_host::{OwnerInventoryMode, decode_owner_inventory_with_mode};

    // 1. Live host with valid pending Starting Scope checkpoint:
    //    Strict still refuses with retryable StateConflict; ReadOnly succeeds and
    //    flags has_live_pending_custody so human-terminal presence stays withheld.
    let (_f, live_scope) = scope_inventory(owner()?)?;
    let strict_err = decode_owner_inventory_with_mode(&live_scope, OwnerInventoryMode::Strict)
        .err()
        .ok_or("Strict mode unexpectedly admitted live pending Scope")?;
    assert_eq!(strict_err.body.code(), Code::StateConflict);
    assert_eq!(
        strict_err.body.retry(),
        &Retry::After(Duration::from_secs(1))
    );

    let readonly = decode_owner_inventory_with_mode(&live_scope, OwnerInventoryMode::ReadOnly)?;
    assert!(readonly.has_live_pending_custody);
    assert!(readonly.records.is_empty());

    // 2. Inconsistent pending Scope (e.g. ContainmentFact::NotLaunched or wrong state)
    //    MUST still refuse with SourceUnreadable even in ReadOnly mode.
    let mut bad_containment = live_scope.clone();
    bad_containment.processes[0].identity.containment = ContainmentFact::NotLaunched;
    let bad_err = decode_owner_inventory_with_mode(&bad_containment, OwnerInventoryMode::ReadOnly)
        .err()
        .ok_or("ReadOnly mode unexpectedly admitted inconsistent Scope containment")?;
    assert_eq!(bad_err.body.code(), Code::SourceUnreadable);

    // 3. Live host with pending Starting Root checkpoint:
    //    Strict refuses with StateConflict; ReadOnly MUST emit the identified root
    //    ProcessRecord into `records` (never skip it) so observe_owner still catches
    //    callers inside the pending root's tree.
    let live_owner = owner()?;
    let (_f_root, live_root) = root_inventory(live_owner.clone(), live_owner.clone())?;
    let root_strict = decode_owner_inventory_with_mode(&live_root, OwnerInventoryMode::Strict)
        .err()
        .ok_or("Strict mode unexpectedly admitted live pending Root")?;
    assert_eq!(root_strict.body.code(), Code::StateConflict);

    let root_readonly = decode_owner_inventory_with_mode(&live_root, OwnerInventoryMode::ReadOnly)?;
    assert!(root_readonly.has_live_pending_custody);
    assert_eq!(root_readonly.records.len(), 1);
    assert_eq!(root_readonly.records[0].root, live_owner);
    let observed = observe_owner_self(&root_readonly.records).map_err(native)?;
    assert!(
        !observed.agent_trees().is_empty(),
        "pending Root must remain detectable in caller ancestry"
    );

    // 4. Dead host with unpublished Starting Scope checkpoint:
    //    Cross-host crash/recovery custody MUST still refuse even in ReadOnly mode.
    let mut dead_owner = owner()?;
    let StartIdentity::Linux { start_ticks } = &mut dead_owner.start else {
        return Err("native Linux owner required".into());
    };
    *start_ticks = start_ticks
        .checked_sub(1)
        .ok_or("earlier native birth required")?;
    let (_f2, dead_scope) = scope_inventory(dead_owner)?;
    let dead_err = decode_owner_inventory_with_mode(&dead_scope, OwnerInventoryMode::ReadOnly)
        .err()
        .ok_or("ReadOnly mode unexpectedly admitted dead-host unpublished Scope")?;
    assert_eq!(dead_err.body.code(), Code::SourceUnreadable);
    assert_eq!(dead_err.body.retry(), &Retry::Never);

    // 5. Corrupt custody MUST still refuse even in ReadOnly mode.
    let mut corrupt = live_scope;
    corrupt.processes[0].identity.custody.record = b"{broken".to_vec();
    let corrupt_err = decode_owner_inventory_with_mode(&corrupt, OwnerInventoryMode::ReadOnly)
        .err()
        .ok_or("ReadOnly mode unexpectedly admitted corrupt custody")?;
    assert_eq!(corrupt_err.body.code(), Code::SourceUnreadable);
    assert_eq!(corrupt_err.body.retry(), &Retry::Never);
    Ok(())
}
