//! Installed detached host entry. The inherited native bootstrap authenticates
//! private inputs; publication stays fenced until the parent commits this owner.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "host/detachment.rs"]
mod detachment;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use detachment::{DetachmentObservation, read_detachment, retire_detachment};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "host/child.rs"]
mod child;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "host/environment.rs"]
mod environment;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "host/interrupt.rs"]
mod interrupt;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "host/launch.rs"]
mod launch;
#[cfg(windows)]
#[path = "host/stack.rs"]
mod stack;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "host/startup_log.rs"]
pub(crate) mod startup_log;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) use child::foreground;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use launch::{StartedHost, StartupFailure, start, start_with_origin};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use se_store::MigrationPolicy;

use se_types::{Result, SeError};
use std::ffi::OsString;
/// Best-effort host stderr line: a detached host's closed stderr drops it
/// instead of panicking like `eprintln!`, as there is no other destination.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn report(line: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}
/// Authenticated private-frame policy, never selected from an environment flag.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupOrigin {
    Explicit(MigrationPolicy),
    Automatic,
}
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl StartupOrigin {
    fn frame(self) -> &'static str {
        match self {
            Self::Explicit(MigrationPolicy::Upgrade) => "explicit",
            Self::Explicit(MigrationPolicy::Refuse) => "explicit-no-migrate",
            Self::Automatic => "automatic",
        }
    }
    fn from_frame(frame: &std::ffi::OsStr) -> Option<Self> {
        [
            Self::Explicit(MigrationPolicy::Upgrade),
            Self::Explicit(MigrationPolicy::Refuse),
            Self::Automatic,
        ]
        .into_iter()
        .find(|origin| frame == origin.frame())
    }
    fn migration(self) -> MigrationPolicy {
        match self {
            Self::Explicit(migration) => migration,
            Self::Automatic => MigrationPolicy::Upgrade,
        }
    }
}
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
/// Explicit spawn-time override (milliseconds) of the provider-control
/// restore window, used by the independent judges. It is a plain tuning
/// value and carries no fleet or session authority.
pub(crate) const PROVIDER_RESTORE_DEADLINE_ENV: &str = "SE_PROVIDER_RESTORE_DEADLINE_MS";
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
/// Explicit spawn-time override (milliseconds) of the provider graceful-stop
/// window, used by the independent judges. It is a plain tuning value and
/// carries no fleet or session authority.
pub(crate) const PROVIDER_STOP_GRACE_ENV: &str = "SE_PROVIDER_STOP_GRACE_MS";
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
/// Explicit spawn-time override (milliseconds) of how long a dropped external
/// seat may take to reconnect before its helpers stop, used by the independent
/// judges. It is a plain tuning value and carries no fleet or session authority.
pub(crate) const EXTERNAL_PARENT_GRACE_ENV: &str = "SE_EXTERNAL_PARENT_GRACE_MS";
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::time::Duration;

pub fn dispatch(args: &[OsString]) -> Option<Result<u8>> {
    if args
        .get(1)
        .is_none_or(|arg| arg != "--stateengine-private-runtime-bootstrap")
    {
        return None;
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let result = se_proc::RuntimeBootstrap::from_process_entry()
            .map_err(native_error)
            .and_then(|guard| {
                guard.ok_or_else(|| invalid("authenticated inherited native channels"))
            })
            .and_then(child::receive);
        #[cfg(windows)]
        report(format_args!(
            "host shutdown pid={} stage=private-entry-return exit_code={}",
            std::process::id(),
            result.as_ref().copied().unwrap_or(1)
        ));
        Some(result)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Some(Err(invalid(
            "a supported Linux or Windows detached runtime bootstrap",
        )))
    }
}
fn invalid(expected: &str) -> SeError {
    SeError::invalid("private runtime entry", expected)
}
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn native_error(error: se_proc::ProcError) -> SeError {
    if error.code == se_proc::ProcErrorCode::BreakawayDenied {
        // The runtime must outlive its caller. Keep the native refusal instead
        // of retrying inside the job or misreporting a state-directory problem.
        return SeError::new(se_types::Detail::JobBreakawayRefused(
            se_types::details::JobBreakawayRefused {
                parent: format!("caller process PID {}", std::process::id()),
            },
        ));
    }
    if error.code == se_proc::ProcErrorCode::LaunchFailed
        && let se_proc::ProcErrorDetail::Executable { program } = error.detail.as_ref()
    {
        return SeError::new(se_types::Detail::LaunchFailed(
            se_types::details::LaunchFailed {
                subject: program.display().to_string(),
                reason: format!(
                    "runtime executable could not be pinned: {}",
                    error.native.as_ref().map(|native| native.reason.as_str())
                        .unwrap_or("the image does not meet native launch preconditions")
                ),
                next_step: "Reinstall StateEngine or copy this executable to a regular single-link file and run that copy, then retry se up".into(),
            },
        ));
    }
    se_core::scope::unreadable("native runtime bootstrap", &format!("{error:?}"))
}
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn decode_instance(value: &std::ffi::OsStr) -> Result<se_proc::HostInstanceId> {
    let text = value
        .to_str()
        .ok_or_else(|| invalid("a native host instance identifier"))?;
    if text.len() != 32 || !text.bytes().all(|v| v.is_ascii_hexdigit()) {
        return Err(invalid("a 16-byte hex host instance identifier"));
    }
    let mut id = [0; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("a hex host identifier"))?;
    }
    if id == [0; 16] {
        return Err(invalid("a nonzero host identifier"));
    }
    Ok(se_proc::HostInstanceId(id))
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn machine(home: &std::path::Path) -> Result<se_types::MachineId> {
    let files = crate::route::files::Files::open(home)
        .map_err(|error| se_core::store_error::store_error(&error))?;
    crate::route::identity::require_machine(&files)
}
