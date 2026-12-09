use super::*;
use std::{
    mem::zeroed,
    os::{fd::OwnedFd, unix::process::CommandExt},
    process::{Child, Command, Stdio},
    sync::{Mutex, MutexGuard},
};

fn unix_signal_name(sig: i32) -> String {
    match sig {
        libc::SIGHUP => "SIGHUP".into(),
        libc::SIGINT => "SIGINT".into(),
        libc::SIGQUIT => "SIGQUIT".into(),
        libc::SIGKILL => "SIGKILL".into(),
        libc::SIGTERM => "SIGTERM".into(),
        libc::SIGABRT => "SIGABRT".into(),
        libc::SIGSEGV => "SIGSEGV".into(),
        libc::SIGPIPE => "SIGPIPE".into(),
        other => format!("SIG{other}"),
    }
}

fn siginfo_pid(info: &libc::siginfo_t) -> libc::pid_t {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `waitid` populated `info` with a valid `SIGCHLD` record.
        unsafe { info.si_pid() }
    }
    #[cfg(not(target_os = "linux"))]
    {
        info.si_pid
    }
}

fn siginfo_status(info: &libc::siginfo_t) -> i32 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `waitid` populated `info` with a valid `SIGCHLD` record.
        unsafe { info.si_status() }
    }
    #[cfg(not(target_os = "linux"))]
    {
        info.si_status
    }
}

fn exit_from_siginfo(info: &libc::siginfo_t) -> ContainedExit {
    let status = siginfo_status(info);
    if info.si_code == libc::CLD_EXITED {
        ContainedExit {
            exit_code: u32::try_from(status).ok(),
            signal: None,
        }
    } else {
        ContainedExit {
            exit_code: None,
            signal: Some(unix_signal_name(status)),
        }
    }
}

fn exit_from_wait_status(status: libc::c_int) -> ContainedExit {
    if libc::WIFSIGNALED(status) {
        ContainedExit {
            exit_code: None,
            signal: Some(unix_signal_name(libc::WTERMSIG(status))),
        }
    } else if libc::WIFEXITED(status) {
        ContainedExit {
            exit_code: u32::try_from(libc::WEXITSTATUS(status)).ok(),
            signal: None,
        }
    } else {
        ContainedExit {
            exit_code: None,
            signal: None,
        }
    }
}

/// Observe a leader exit without reaping it.
/// Uses `waitid(P_PID, pgid, ..., WEXITED | WNOWAIT)` so the leader's
/// zombie and `pgid` remain pinned in the kernel until `kill_tree_until` reaps it.
fn observe_exit(pgid: libc::pid_t, flags: libc::c_int) -> io::Result<Option<ContainedExit>> {
    loop {
        // SAFETY: Zero initialization is the documented `waitid` no-event state.
        let mut info: libc::siginfo_t = unsafe { zeroed() };
        // SAFETY: Exact unreaped child owned by this process; `WNOWAIT` retains
        // the PID/PGID pin; the caller controls whether to block.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pgid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | flags,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok((siginfo_pid(&info) != 0).then(|| exit_from_siginfo(&info)));
    }
}

/// On Darwin/XNU, `kill(-pgid, sig)` returns `EPERM` when every remaining
/// member of the process group is already a zombie waiting to be reaped.
fn is_darwin_eperm(err: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = err;
        false
    }
}

enum LeaderPhase {
    Pinned,
    ObservingExit,
    Reaped,
    Drained,
}

struct UnixGroupState {
    phase: LeaderPhase,
    /// Preserve the leader's exact status for waits after group cleanup.
    observed_exit: Option<ContainedExit>,
}

#[derive(Clone)]
pub(super) struct KillerState {
    pgid: libc::pid_t,
    state: Arc<Mutex<UnixGroupState>>,
}

impl KillerState {
    fn lock(&self) -> io::Result<MutexGuard<'_, UnixGroupState>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("contained killer state poisoned"))
    }

    /// Signal `-pgid` with `SIGKILL` while the unreaped leader pins `pgid`.
    /// Containment boundary: POSIX process-group signalling reaches every
    /// descendant remaining in `-pgid`; a descendant that calls `setsid` or
    /// `setpgid` leaves this process group and cannot be targeted by `-pgid`.
    /// On Darwin, `EPERM` is accepted only when `waitid(WNOWAIT)` independently
    /// witnesses that the leader has already exited.
    fn signal_group_while_pinned(&self) -> io::Result<()> {
        let exit = match observe_exit(self.pgid, libc::WNOHANG) {
            Ok(exit) => exit,
            // A sandbox can deny waitid while still permitting kill and waitpid.
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => None,
            Err(error) => return Err(error),
        };
        // SAFETY: Negative pgid targets the child's isolated group. The caller
        // holds the state lock in an unreaped phase, excluding the sole waitpid
        // reaper. The unreaped leader pins the group even if waitid is unavailable.
        let rc = unsafe { libc::kill(-self.pgid, libc::SIGKILL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            if is_darwin_eperm(&err)
                && (exit.is_some() || observe_exit(self.pgid, libc::WNOHANG)?.is_some())
            {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    /// Terminate the entire process group `-pgid` up to `deadline`:
    /// 1. While the leader is unreaped (`pgid` kernel-pinned), send `SIGKILL`
    ///    to `-pgid`, then reap the leader via `waitpid(pgid, ..., WNOHANG)`
    ///    while preserving its exit status in `state.observed_exit`.
    /// 2. After reaping the leader (never sending `SIGKILL` to the numeric
    ///    `pgid` again), probe `kill(-pgid, 0)` up to `deadline` until `ESRCH`
    ///    witnesses that EVERY member of `-pgid` has terminated.
    pub(super) fn kill_tree_until(&self, deadline: Instant) -> io::Result<()> {
        // Phase 1: signal -pgid while the unreaped leader pins pgid, then reap
        // the leader without holding `self.state` across sleeps so concurrent
        // callers never block past their own deadlines.
        loop {
            let mut should_sleep = false;
            {
                let mut state = self.lock()?;
                let observing = match state.phase {
                    LeaderPhase::Drained => return Ok(()),
                    LeaderPhase::Reaped => break,
                    LeaderPhase::Pinned => false,
                    LeaderPhase::ObservingExit => true,
                };
                self.signal_group_while_pinned()?;
                if observing {
                    // waitid may be about to enter the kernel. Keep the leader
                    // pinned until that observation returns.
                    should_sleep = true;
                } else {
                    let mut raw_status: libc::c_int = 0;
                    // SAFETY: the state lock excludes another reaper and any
                    // concurrent waitid observation of this exact child.
                    let rc = unsafe { libc::waitpid(self.pgid, &mut raw_status, libc::WNOHANG) };
                    if rc == self.pgid {
                        state
                            .observed_exit
                            .get_or_insert_with(|| exit_from_wait_status(raw_status));
                        state.phase = LeaderPhase::Reaped;
                        break;
                    }
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::Interrupted {
                            return Err(err);
                        }
                    } else {
                        should_sleep = true;
                    }
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::other(format!(
                    "contained leader {} did not exit after SIGKILL before deadline",
                    self.pgid
                )));
            }
            if should_sleep {
                std::thread::sleep(KILL_POLL_INTERVAL.min(deadline.saturating_duration_since(now)));
            }
        }
        // Phase 2: leader is now reaped; probe `kill(-pgid, 0)` only until
        // `ESRCH` witnesses that all non-leader descendants in `-pgid` exited.
        loop {
            {
                let mut state = self.lock()?;
                if matches!(state.phase, LeaderPhase::Drained) {
                    return Ok(());
                }
                // SAFETY: signal 0 queries existence without delivering a signal.
                let probe = unsafe { libc::kill(-self.pgid, 0) };
                if probe < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ESRCH) {
                        state.phase = LeaderPhase::Drained;
                        return Ok(());
                    }
                    if !is_darwin_eperm(&err) {
                        return Err(err);
                    }
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::other(format!(
                    "contained process group {} still has live descendants after SIGKILL",
                    self.pgid
                )));
            }
            std::thread::sleep(KILL_POLL_INTERVAL.min(deadline.saturating_duration_since(now)));
        }
    }
}

pub(super) struct Inner {
    _child: Child,
    killer: KillerState,
    skip_drop_drain: bool,
}

impl Inner {
    pub(super) fn spawn(spec: ContainedChildSpec) -> io::Result<(Self, File, File)> {
        let mut cmd = Command::new(&spec.command);
        cmd.args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(build_sanitized_env(&spec.env))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: `setsid` is async-signal-safe and isolates the child in
        // its own session and process group (`pgid == child.id()`).
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let pgid = libc::pid_t::try_from(child.id())
            .map_err(|_| io::Error::other("child pid exceeds pid_t"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("child stdout pipe absent"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("child stderr pipe absent"))?;
        let killer = KillerState {
            pgid,
            state: Arc::new(Mutex::new(UnixGroupState {
                observed_exit: None,
                phase: LeaderPhase::Pinned,
            })),
        };
        Ok((
            Self {
                _child: child,
                killer,
                skip_drop_drain: false,
            },
            File::from(OwnedFd::from(stdout)),
            File::from(OwnedFd::from(stderr)),
        ))
    }

    pub(super) fn killer(&self) -> KillerState {
        self.killer.clone()
    }

    fn wait_no_reap(&mut self, flags: libc::c_int) -> io::Result<Option<ContainedExit>> {
        {
            let mut state = self.killer.lock()?;
            if let Some(exit) = &state.observed_exit {
                return Ok(Some(exit.clone()));
            }
            state.phase = LeaderPhase::ObservingExit;
        }
        // Group cleanup can signal while waitid blocks, but it cannot reap
        // until waitid has returned and this observation releases the pin.
        let observed = observe_exit(self.killer.pgid, flags);
        let mut state = self.killer.lock()?;
        state.phase = LeaderPhase::Pinned;
        state.observed_exit = observed?;
        Ok(state.observed_exit.clone())
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ContainedExit>> {
        self.wait_no_reap(libc::WNOHANG)
    }

    pub(super) fn wait(&mut self) -> io::Result<ContainedExit> {
        self.wait_no_reap(0)?
            .ok_or_else(|| io::Error::other("waitid returned without child exit record"))
    }

    pub(super) fn terminate_and_reap_until(&mut self, deadline: Instant) -> io::Result<()> {
        self.killer.kill_tree_until(deadline)
    }

    pub(super) fn disarm_drop_drain(&mut self) {
        self.skip_drop_drain = true;
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if !self.skip_drop_drain {
            let _ = self
                .killer
                .kill_tree_until(Instant::now() + KILL_DRAIN_TIMEOUT);
        }
    }
}
