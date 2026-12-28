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

/// One fixed observation window per launch ticket. Linux can lose /proc/PID/exe
/// just before either the zombie record or wait status is available.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub struct ImageGrace(std::sync::OnceLock<Box<(std::time::Instant, crate::ProcError)>>);

#[cfg(target_os = "linux")]
impl ImageGrace {
    pub fn pending(&self) -> Option<&(std::time::Instant, crate::ProcError)> {
        self.0.get().map(Box::as_ref)
    }

    fn defer(
        &self,
        error: crate::ProcError,
        now: std::time::Instant,
        deadline: std::time::Instant,
    ) -> crate::ProcResult<Progress> {
        if !linux::executable_teardown(&error) {
            return Err(error);
        }
        let (until, original) = self
            .0
            .get_or_init(|| {
                Box::new((
                    (now + std::time::Duration::from_millis(25)).min(deadline),
                    error,
                ))
            })
            .as_ref();
        if now >= *until {
            return Err(original.clone());
        }
        Ok(Progress::Pending)
    }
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
            #[cfg(target_os = "linux")]
            if !linux::executable_teardown(&failure) {
                return Err(failure);
            }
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
    #[cfg(target_os = "macos")]
    let unreadable = crate::support::native(
        ProcErrorCode::IdentityUnreadable,
        "image observation",
        std::io::ErrorKind::PermissionDenied.into(),
    );
    #[cfg(target_os = "linux")]
    let unreadable = crate::support::native(
        ProcErrorCode::IdentityUnreadable,
        "read proc executable",
        std::io::Error::from_raw_os_error(libc::ENOENT),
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

#[cfg(target_os = "linux")]
#[test]
fn disappearing_executable_defers_only_until_the_original_bound()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::{MachineId, ProcErrorCode, ProcErrorDetail};
    use std::time::{Duration, Instant};
    let root = crate::current_process_identity(MachineId::new("teardown-test")?)
        .map_err(|e| format!("{e:?}"))?;
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let failure = |errno| {
        crate::support::native(
            ProcErrorCode::IdentityUnreadable,
            "read proc executable",
            std::io::Error::from_raw_os_error(errno),
        )
    };
    for errno in [libc::ENOENT, libc::ESRCH] {
        let original = failure(errno);
        let grace = ImageGrace::default();
        let gap = launch_image(&root, Err(original.clone()), || Ok(false))
            .err()
            .ok_or("missing image accepted")?;
        assert!(matches!(
            grace.defer(gap, now, deadline),
            Ok(Progress::Pending)
        ));
        let (until, _) = grace.pending().ok_or("missing retry time")?;
        assert!(now < *until && *until < deadline);
        assert_eq!(
            grace.defer(failure(libc::ESRCH), *until, deadline).err(),
            Some(original.clone())
        );
        assert_eq!(
            ImageGrace::default()
                .defer(original.clone(), deadline, deadline)
                .err(),
            Some(original.clone())
        );
        let exit = launch_image(&root, Err(original), || Ok(true))
            .err()
            .ok_or("exited image accepted")?;
        assert!(matches!(
            exit.detail.as_ref(),
            ProcErrorDetail::ExitedBeforeImage { .. }
        ));
    }
    let denied = failure(libc::EACCES);
    let error = launch_image(&root, Err(denied.clone()), || Ok(true))
        .err()
        .ok_or("denied image accepted")?;
    let grace = ImageGrace::default();
    assert_eq!(grace.defer(error, now, deadline).err(), Some(denied));
    assert!(grace.pending().is_none());
    Ok(())
}
