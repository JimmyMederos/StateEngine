//! Descriptor numbers for spawned children on Unix.
//!
//! A child receives its standard streams by copying descriptors onto 0, 1
//! and 2 (`dup2` in the Linux fork child, `posix_spawn_file_actions_adddup2`
//! on macOS). A host started with those numbers closed hands them to its next
//! allocations, so a descriptor the child keeps or copies from (an error
//! pipe, a PTY master or slave, an attach socket) could sit on 0-2 and be
//! silently replaced in the child before exec. Every such descriptor is
//! therefore created at or above a floor clear of the standard streams, and
//! a launch plan that still names one on 0-2 is refused before the child
//! exists.
use crate::support::*;
use crate::*;
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, RawFd},
};

/// An independent close-on-exec copy of `file` numbered at least `floor`.
pub(crate) fn duplicate_from(file: &File, floor: RawFd, api: &str) -> ProcResult<File> {
    // SAFETY: the borrowed descriptor is live; F_DUPFD_CLOEXEC returns a new
    // descriptor numbered >= floor that nothing else owns.
    let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, floor) };
    if raw < 0 {
        return Err(native(
            ProcErrorCode::LaunchFailed,
            api,
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: successful fcntl returned exclusive ownership of `raw`.
    Ok(unsafe { File::from_raw_fd(raw) })
}

/// Own the result of a descriptor-allocating call (`open`, `posix_openpt`)
/// at a number clear of the standard streams. A low original is closed once
/// its copy exists.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn owned_above_standard_streams(rc: RawFd, api: &str) -> ProcResult<File> {
    if rc < 0 {
        return Err(native(
            ProcErrorCode::LaunchFailed,
            api,
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: the successful allocation returned a new descriptor we own.
    let file = unsafe { File::from_raw_fd(rc) };
    if rc > 2 {
        return Ok(file);
    }
    duplicate_from(&file, 3, api)
}

/// Refuse a launch plan whose kept or copied descriptor sits on 0-2: the
/// child's copy onto its standard streams would replace it before exec.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn require_above_standard_streams(
    fds: impl IntoIterator<Item = RawFd>,
) -> ProcResult<()> {
    match fds.into_iter().find(|fd| (0..=2).contains(fd)) {
        Some(_) => Err(input(
            "child descriptors",
            "a descriptor the child keeps occupies a standard stream number; it would be overwritten before exec",
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE: &str = "SE_NATIVE_PROC_CLOSED_STDIO_PROBE";
    const PROBE_TEST: &str = "child_descriptors::tests::closed_standard_streams_probe";

    fn probe() -> Result<(), i32> {
        // SAFETY: opens /dev/null; with 0-2 closed the kernel returns 0.
        let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if null != 0 {
            return Err(10);
        }
        let high = owned_above_standard_streams(null, "closed stdio probe").map_err(|_| 11)?;
        if high.as_raw_fd() <= 2 {
            return Err(12);
        }
        // SAFETY: F_GETFD only queries descriptor 0, which must now be closed.
        if unsafe { libc::fcntl(0, libc::F_GETFD) } != -1 {
            return Err(13);
        }
        // The pair may itself land on 0 and 1; it only supplies a slave path,
        // which is then opened the way the Linux bridge launch opens it.
        let pair = crate::pty_bridge::open_pty_pair().map_err(|_| 14)?;
        let path = std::ffi::CString::new(pair.slave_path.as_os_str().as_encoded_bytes())
            .map_err(|_| 15)?;
        // SAFETY: NUL-terminated slave path, opened without acquiring a ctty.
        let raw = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if raw != 2 {
            return Err(16);
        }
        let slave = owned_above_standard_streams(raw, "probe PTY slave").map_err(|_| 17)?;
        if slave.as_raw_fd() <= 2 {
            return Err(18);
        }
        if require_above_standard_streams([slave.as_raw_fd(), high.as_raw_fd()]).is_err()
            || require_above_standard_streams([5, 2]).is_ok()
        {
            return Err(19);
        }
        Ok(())
    }

    /// Runs only inside the child process the test below starts: it closes
    /// 0, 1 and 2 like a host started without standard streams, exercises the
    /// real descriptor helpers, and reports through its exit status alone.
    #[test]
    fn closed_standard_streams_probe() {
        if std::env::var_os(PROBE).is_none() {
            return;
        }
        for fd in 0..3 {
            // SAFETY: this process exists only for the probe; nothing else
            // in it uses the standard streams afterwards.
            unsafe { libc::close(fd) };
        }
        let code = match probe() {
            Ok(()) => 0,
            Err(code) => code,
        };
        // SAFETY: ends the probe process without touching the closed streams.
        unsafe { libc::_exit(code) }
    }

    /// A host started with 0-2 closed hands those numbers to its next
    /// descriptors; every descriptor a child keeps must still land at 3 or
    /// above, or its copy onto the standard streams would replace it.
    #[test]
    fn child_descriptors_stay_above_closed_standard_streams()
    -> Result<(), Box<dyn std::error::Error>> {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", PROBE_TEST, "--nocapture", "--test-threads=1"])
            .env(PROBE, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        assert_eq!(
            status.code(),
            Some(0),
            "closed-stdio probe failed: {status}"
        );
        Ok(())
    }
}
