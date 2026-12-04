//! Provider helpers whose custody is kept beside the store rather than in its
//! process index: each login's shared Codex app-server, and each SE Code
//! agent's bootstrap, service and retirement helpers. Tool commands and other
//! descendants run inside these trees, so their roots join the owner ancestry
//! inventory under the same rules as store-indexed custody: unreadable custody
//! refuses, retired custody is skipped, and pending custody of a live host
//! follows the caller's `OwnerInventoryMode`.
use super::{
    OwnerInventoryMode, live_pending_conflict, pending_owner_alive, root_record, unreadable,
};
use se_proc::{CheckpointKind, ProcessRecord};
use se_types::Result;
use std::path::Path;

pub(super) struct Auxiliary {
    pub records: Vec<ProcessRecord>,
    pub has_live_pending_custody: bool,
}

/// Which SE Code inventory a read uses. Owner ancestry passes over service
/// slots and unpublished siblings; proving that no helper can still run reads
/// the complete recovery inventory, where a slot with no journal refuses.
#[derive(Clone, Copy)]
enum Inventory {
    Ancestry,
    Recovery,
}

/// Every auxiliary root recorded under `home`, or a refusal.
pub(super) fn read(home: &Path, mode: OwnerInventoryMode) -> Result<Auxiliary> {
    read_inventory(home, mode, Inventory::Ancestry)
}

fn read_inventory(
    home: &Path,
    mode: OwnerInventoryMode,
    inventory: Inventory,
) -> Result<Auxiliary> {
    let mut auxiliary = Auxiliary {
        records: Vec::new(),
        has_live_pending_custody: false,
    };
    for checkpoint in settled_checkpoints(home, inventory)? {
        classify(&checkpoint, mode, &mut auxiliary)?;
    }
    Ok(auxiliary)
}

/// A running host replaces these files, holding their directory while it
/// does, and removes retired Codex records, all while they may be read. Read
/// again a few times before a failure stands; a persistent one still refuses.
fn settled_checkpoints(home: &Path, inventory: Inventory) -> Result<Vec<se_proc::Checkpoint>> {
    let mut attempt = 1;
    loop {
        match checkpoints(home, inventory) {
            Err(_) if attempt < 3 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            outcome => return outcome,
        }
    }
}

/// Whether this home has shared Codex server records that require recovery.
pub fn codex_recovery_required(home: &Path) -> Result<bool> {
    Ok(!codex_checkpoints(home)?.is_empty())
}

/// Whether provider helpers recorded beside the store under `home` may still
/// run: a published helper root, or pending custody of a live host. These
/// records outlive the store, so its absence never proves them stopped. The
/// complete recovery inventory is read, so unreadable custody and an SE Code
/// service slot with no journal refuse.
pub fn auxiliary_custody_held(home: &Path) -> Result<bool> {
    let auxiliary = read_inventory(home, OwnerInventoryMode::ReadOnly, Inventory::Recovery)?;
    Ok(!auxiliary.records.is_empty() || auxiliary.has_live_pending_custody)
}

#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
use crate::process::codex_server::owner_checkpoints as codex_checkpoints;

#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
fn checkpoints(home: &Path, inventory: Inventory) -> Result<Vec<se_proc::Checkpoint>> {
    let mut checkpoints = codex_checkpoints(home)?;
    // The same finite bound as the store inventory read before it.
    let deadline =
        crate::client::lease::Deadline::idle()?.stage(std::time::Duration::from_secs(5))?;
    checkpoints.extend(match inventory {
        Inventory::Ancestry => {
            se_secode_service::owner_checkpoints::<crate::LaunchCoordinator>(home, &deadline)?
        }
        Inventory::Recovery => {
            se_secode_service::recovery_checkpoints::<crate::LaunchCoordinator>(home, &deadline)?
        }
    });
    Ok(checkpoints)
}

/// A build without provider processes cannot read their custody. Any record
/// left by another build refuses rather than being read as absent.
#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
fn checkpoints(home: &Path, inventory: Inventory) -> Result<Vec<se_proc::Checkpoint>> {
    let checkpoints = codex_checkpoints(home)?;
    require_empty(home, "secode")?;
    if matches!(inventory, Inventory::Recovery) {
        require_empty(home, "secode-profiles")?;
    }
    Ok(checkpoints)
}

#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
fn codex_checkpoints(home: &Path) -> Result<Vec<se_proc::Checkpoint>> {
    require_empty(home, "codex-servers")?;
    Ok(Vec::new())
}

#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
fn require_empty(home: &Path, directory: &str) -> Result<()> {
    let path = home.join(directory);
    // A link, dangling or not, is never followed or read as absent, and
    // emptiness is read from the held, verified directory itself.
    let empty = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Ok(_) => se_proc::NativeStateFiles::open(&path)
            .and_then(|files| files.list_names(&path))
            .is_ok_and(|names| names.is_empty()),
        Err(_) => false,
    };
    if !empty {
        return Err(unreadable(&format!(
            "auxiliary provider custody under {directory} cannot be read by this build"
        )));
    }
    Ok(())
}

fn classify(
    checkpoint: &se_proc::Checkpoint,
    mode: OwnerInventoryMode,
    auxiliary: &mut Auxiliary,
) -> Result<()> {
    if let Some(alive) = pending_owner_alive(checkpoint)? {
        return pending(checkpoint, alive, mode, auxiliary);
    }
    match &checkpoint.checkpoint {
        // A published helper root: its tree is outside Owner ancestry while
        // the record stands, whether the root still runs or not.
        CheckpointKind::Process(record) if record.ownership_release.is_none() => {
            auxiliary.records.push(record.clone());
            Ok(())
        }
        // Exit is witnessed before custody is retired; nothing remains to join.
        CheckpointKind::Exit { .. }
        | CheckpointKind::Released { .. }
        | CheckpointKind::FailedReservation { .. }
        | CheckpointKind::Historical(_) => Ok(()),
        _ => Err(unreadable(
            "auxiliary provider custody is in a state owner admission cannot classify",
        )),
    }
}

fn pending(
    checkpoint: &se_proc::Checkpoint,
    alive: bool,
    mode: OwnerInventoryMode,
    auxiliary: &mut Auxiliary,
) -> Result<()> {
    if alive && mode == OwnerInventoryMode::Strict {
        return Err(live_pending_conflict());
    }
    match &checkpoint.checkpoint {
        // No child exists before the scope.
        CheckpointKind::Reservation(_) => {
            auxiliary.has_live_pending_custody |= alive;
            Ok(())
        }
        CheckpointKind::Scope(scope) if alive => {
            // Between scope and root a helper can already run unrecorded. Only
            // read-only inspection tolerates that, and never for a Windows job,
            // whose children start inside it without a separate root.
            if mode == OwnerInventoryMode::Write
                || matches!(scope.scope, se_proc::ScopeIdentity::WindowsJob { .. })
            {
                return Err(live_pending_conflict());
            }
            auxiliary.has_live_pending_custody = true;
            Ok(())
        }
        CheckpointKind::Scope(scope) => dead_host_scope(scope),
        CheckpointKind::Root(root) => {
            auxiliary.has_live_pending_custody |= alive;
            // Auxiliary custody records no argv; ancestry never reads it.
            auxiliary
                .records
                .push(root_record(checkpoint, root, [0; 32]));
            Ok(())
        }
        _ => Err(unreadable("auxiliary pending custody is inconsistent")),
    }
}

/// A scope whose host died before publishing a root. Elsewhere exec is
/// authorized only after the root is recorded, so at most the runtime's own
/// pre-exec helper remains and nothing will authorize it to run the provider.
/// A Windows job is different: its children start runnable inside it without
/// a root, so it contributes nothing only once the job is proved closed.
fn dead_host_scope(scope: &se_proc::ScopeCheckpoint) -> Result<()> {
    if !matches!(scope.scope, se_proc::ScopeIdentity::WindowsJob { .. }) {
        return Ok(());
    }
    #[cfg(windows)]
    return se_proc::observe_prepared_scope_exit(scope)
        .map(|_| ())
        .map_err(|error| {
            unreadable(&format!(
                "a stopped host's auxiliary Windows job is not proved closed: {error:?}"
            ))
        });
    #[cfg(not(windows))]
    Err(unreadable(
        "auxiliary custody names a Windows job, which only Windows can observe",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_proc::{Checkpoint, CheckpointPrincipal, RootPublication};

    fn host(alive: bool) -> Result<se_proc::ProcessIdentity> {
        let mut owner = se_proc::current_process_identity(se_types::MachineId::new("aux-test")?)
            .map_err(|error| unreadable(&format!("{error:?}")))?;
        if !alive {
            // The same PID with another birth is a different process, so the
            // recorded owner reads as gone.
            match &mut owner.start {
                se_proc::StartIdentity::Linux { start_ticks: start }
                | se_proc::StartIdentity::Windows {
                    creation_filetime: start,
                } => *start += 1,
                se_proc::StartIdentity::MacOs { seconds, .. } => *seconds += 1,
            }
        }
        Ok(owner)
    }

    fn reservation(alive: bool) -> Result<se_proc::LaunchReservation> {
        Ok(se_proc::LaunchReservation {
            format_version: 1,
            lifecycle: se_proc::LifecycleId::from_parts(1_700_000_000_001, [9; 10])
                .map_err(|e| unreadable(&e.to_string()))?,
            host: se_proc::HostInstanceId([7; 16]),
            owner: host(alive)?,
            generation: se_proc::GenerationId::new(1).map_err(|e| unreadable(&e.to_string()))?,
            scope_nonce: [5; 16],
            parent: se_proc::ReservationParent::Windows,
            created_at_unix_ns: 1,
        })
    }

    fn checkpoint(kind: CheckpointKind, publication: RootPublication) -> Result<Checkpoint> {
        Ok(Checkpoint {
            format_version: 1,
            lifecycle: se_proc::LifecycleId::from_parts(1_700_000_000_001, [9; 10])
                .map_err(|e| unreadable(&e.to_string()))?,
            principal: CheckpointPrincipal::Human(se_types::HumanId::from_parts(
                1_700_000_000_003,
                [6; 10],
            )?),
            session: None,
            root_identity: publication,
            checkpoint: kind,
        })
    }

    fn job_scope(alive: bool) -> Result<Checkpoint> {
        checkpoint(
            CheckpointKind::Scope(se_proc::ScopeCheckpoint {
                reservation: reservation(alive)?,
                parent: se_proc::ReservationParent::Windows,
                scope: se_proc::ScopeIdentity::WindowsJob {
                    host: se_proc::HostInstanceId([7; 16]),
                    name: r"Local\se-auxiliary-test".into(),
                    persistent: true,
                },
                guarantee: se_proc::ContainmentGuarantee::KernelScope {
                    explicit_breakaway: false,
                },
            }),
            RootPublication::Unpublished,
        )
    }

    fn classified(checkpoint: &Checkpoint, mode: OwnerInventoryMode) -> Result<Auxiliary> {
        let mut auxiliary = Auxiliary {
            records: Vec::new(),
            has_live_pending_custody: false,
        };
        classify(checkpoint, mode, &mut auxiliary)?;
        Ok(auxiliary)
    }

    #[test]
    fn strict_mode_withholds_admission_during_live_auxiliary_launch() -> Result<()> {
        let pending = checkpoint(
            CheckpointKind::Reservation(reservation(true)?),
            RootPublication::NoChildCreated,
        )?;
        let refused = classified(&pending, OwnerInventoryMode::Strict)
            .err()
            .ok_or_else(|| unreadable("a live auxiliary reservation was admitted strictly"))?;
        assert_eq!(refused.body.code(), se_types::Code::StateConflict);
        let tolerated = classified(&pending, OwnerInventoryMode::ReadOnly)?;
        assert!(tolerated.records.is_empty() && tolerated.has_live_pending_custody);
        Ok(())
    }

    #[test]
    fn a_dead_hosts_auxiliary_reservation_contributes_nothing() -> Result<()> {
        let pending = checkpoint(
            CheckpointKind::Reservation(reservation(false)?),
            RootPublication::NoChildCreated,
        )?;
        let skipped = classified(&pending, OwnerInventoryMode::Strict)?;
        assert!(skipped.records.is_empty() && !skipped.has_live_pending_custody);
        Ok(())
    }

    #[test]
    fn a_live_auxiliary_job_scope_is_never_skipped() -> Result<()> {
        for mode in [OwnerInventoryMode::ReadOnly, OwnerInventoryMode::Write] {
            let refused = classified(&job_scope(true)?, mode)
                .err()
                .ok_or_else(|| unreadable("a live auxiliary job scope was skipped"))?;
            assert_eq!(refused.body.code(), se_types::Code::StateConflict);
        }
        Ok(())
    }

    fn prepared_scope(alive: bool) -> Result<Checkpoint> {
        let mut checkpoint = job_scope(alive)?;
        if let CheckpointKind::Scope(scope) = &mut checkpoint.checkpoint {
            scope.scope = se_proc::ScopeIdentity::LinuxPrepared { nonce: [5; 16] };
        }
        Ok(checkpoint)
    }

    const MODES: [OwnerInventoryMode; 3] = [
        OwnerInventoryMode::Strict,
        OwnerInventoryMode::ReadOnly,
        OwnerInventoryMode::Write,
    ];

    #[test]
    fn a_dead_hosts_unrooted_scope_contributes_nothing() -> Result<()> {
        for mode in MODES {
            let skipped = classified(&prepared_scope(false)?, mode)?;
            assert!(skipped.records.is_empty() && !skipped.has_live_pending_custody);
        }
        Ok(())
    }

    /// Windows children start inside the job without a root, so a stopped
    /// host's job is never skipped unproved. On Windows the native probe
    /// decides; nowhere else can a job be observed at all.
    #[cfg(not(windows))]
    #[test]
    fn a_dead_hosts_job_scope_refuses_where_its_closure_cannot_be_proved() -> Result<()> {
        for mode in MODES {
            let refused = classified(&job_scope(false)?, mode)
                .err()
                .ok_or_else(|| unreadable("an unproved dead host's job scope was skipped"))?;
            assert_eq!(refused.body.code(), se_types::Code::SourceUnreadable);
        }
        Ok(())
    }

    fn root(alive: bool) -> Result<Checkpoint> {
        let CheckpointKind::Scope(scope) = job_scope(alive)?.checkpoint else {
            return Err(unreadable("the test scope is not a scope"));
        };
        let pre_exec = host(true)?;
        checkpoint(
            CheckpointKind::Root(se_proc::RootCheckpoint {
                scope,
                intended_executable: pre_exec.image.clone(),
                pre_exec,
                macos_boot_session: None,
            }),
            RootPublication::Identified,
        )
    }

    #[test]
    fn an_auxiliary_root_joins_ancestry_whether_its_host_lives_or_not() -> Result<()> {
        let live = classified(&root(true)?, OwnerInventoryMode::ReadOnly)?;
        assert_eq!(live.records.len(), 1);
        assert!(live.has_live_pending_custody);
        let refused = classified(&root(true)?, OwnerInventoryMode::Strict)
            .err()
            .ok_or_else(|| unreadable("a live auxiliary root was admitted strictly"))?;
        assert_eq!(refused.body.code(), se_types::Code::StateConflict);
        let orphan = classified(&root(false)?, OwnerInventoryMode::Strict)?;
        assert_eq!(orphan.records.len(), 1);
        assert!(!orphan.has_live_pending_custody);
        Ok(())
    }

    #[cfg(not(all(
        feature = "listener",
        any(target_os = "linux", target_os = "macos", windows)
    )))]
    #[test]
    fn a_build_without_providers_refuses_any_custody_it_cannot_read()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let home = crate::test_directory::private_directory()?;
        assert!(checkpoints(&home, Inventory::Ancestry)?.is_empty());
        let records = home.join("codex-servers");
        se_proc::NativeStateFiles::create(&records)?;
        assert!(checkpoints(&home, Inventory::Ancestry)?.is_empty());
        std::fs::write(records.join("record.json"), b"{}")?;
        assert!(checkpoints(&home, Inventory::Ancestry).is_err());
        std::fs::remove_file(records.join("record.json"))?;
        std::fs::remove_dir(&records)?;
        #[cfg(unix)]
        {
            // A dangling link is unreadable custody, never absence.
            std::os::unix::fs::symlink(home.join("missing"), &records)?;
            assert!(checkpoints(&home, Inventory::Ancestry).is_err());
        }
        home.finish(Ok(()))
    }
}
