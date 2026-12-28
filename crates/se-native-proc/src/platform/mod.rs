#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use crate::macos_process::{read_process, read_process_until};
#[cfg(target_os = "macos")]
pub use macos::process_attach_entry;
#[cfg(target_os = "macos")]
pub use macos::{Driver, Scope, uncreated_scope};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Driver, Scope, read_process, read_process_until, uncreated_scope};
#[cfg(target_os = "linux")]
pub(crate) use linux::{runtime_boot_id, runtime_cgroup, verify_live_identity};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::observe_prepared_scope_exit;
#[cfg(windows)]
pub(crate) use windows::verify_live_identity;
#[cfg(windows)]
pub use windows::{
    CONSOLE_INTERRUPT_ENTRY, Driver, NativeStdio, Scope, console_interrupt_entry,
    initialize_host_console_policy, read_process, read_process_until, uncreated_scope,
};

use crate::{
    EnumerationExtent, Population, ProcessIdentity, ProcessObservation, RemainingScope,
    ScopeExitBasis, ScopeIdentity, ScopeObservation,
};

pub enum Progress {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Pending,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Root(ProcessIdentity),
    Executed(ProcessIdentity, Box<ProcessObservation>),
}

/// A normal child exit after an empty exec-error channel cannot supply
/// the possibly interpreted image. Keep the root checkpoint for cleanup.
/// A matching zombie proves exit even before wait status becomes available.
/// Absence alone needs the retained child's own exit evidence.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn launch_image(
    root: &ProcessIdentity,
    observed: crate::ProcResult<crate::ProcessRead>,
    exited: impl FnOnce() -> crate::ProcResult<bool>,
) -> crate::ProcResult<crate::LiveObservation> {
    use crate::{ProcessRead, support::changed};
    match observed {
        Ok(ProcessRead::Present(live)) => {
            if live.identity.boot != root.boot || live.identity.start != root.start {
                return Err(changed(root, Some(&live.identity)));
            }
            return Ok(live);
        }
        Ok(ProcessRead::ExitedRecord { boot, start, .. }) => {
            if boot != root.boot || start != root.start {
                return Err(changed(root, None));
            }
        }
        Ok(ProcessRead::Absent { .. }) => {
            if !exited()? {
                return Err(changed(root, None));
            }
        }
        Err(failure) => {
            // The executable can disappear just before the zombie record.
            // An unreadable image is not proof without the child's status.
            if failure.code != crate::ProcErrorCode::IdentityUnreadable || !exited()? {
                return Err(failure);
            }
        }
    }
    Err(crate::support::error(
        crate::ProcErrorCode::LaunchFailed,
        crate::ProcErrorDetail::ExitedBeforeImage { pid: root.pid },
    ))
}

pub fn empty(scope: ScopeIdentity) -> crate::ProcResult<ScopeObservation> {
    Ok(ScopeObservation {
        scope,
        remaining: RemainingScope {
            population: Population::Empty,
            known_live: Vec::new(),
            extent: EnumerationExtent::Complete,
            observed_at_unix_ns: crate::support::now()?,
        },
        exit_basis: Some(ScopeExitBasis::ObservedEmpty),
    })
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn launch_image_requires_exit_evidence() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{MachineId, ProcErrorCode, ProcErrorDetail, ProcessRead};
    let root = crate::current_process_identity(MachineId::new("launch-image-test")?)
        .map_err(|e| format!("{e:?}"))?;
    let unreadable = crate::support::native(
        ProcErrorCode::IdentityUnreadable,
        "image observation",
        std::io::ErrorKind::PermissionDenied.into(),
    );
    let absent = ProcessRead::Absent {
        pid: root.pid,
        observed_at_unix_ns: 1,
    };
    for read in [Ok(absent), Err(unreadable)] {
        let unproved = launch_image(&root, read.clone(), || Ok(false))
            .err()
            .ok_or("unproved image accepted")?;
        assert!(!matches!(
            unproved.detail.as_ref(),
            ProcErrorDetail::ExitedBeforeImage { .. }
        ));
        let witnessed = launch_image(&root, read, || Ok(true))
            .err()
            .ok_or("exited child accepted")?;
        assert!(
            matches!(witnessed.detail.as_ref(), ProcErrorDetail::ExitedBeforeImage { pid } if *pid == root.pid)
        );
    }
    Ok(())
}
