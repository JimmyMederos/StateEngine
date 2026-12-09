//! Idle hangup detector for viewer stdout in `pty_bridge`.
//!
//! XNU `pipe_poll` ignores hangup on write-end pipes when `events == 0`.
//! On macOS, watching `EVFILT_WRITE` with `EV_CLEAR` drains the initial
//! writable edge at registration so the kqueue fd stays quiet until peer close
//! posts `EV_EOF`. Non-macOS Unix targets report hangup directly via `poll`.
use std::os::fd::RawFd;
#[cfg(target_os = "macos")]
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
};

#[cfg(not(target_os = "macos"))]
pub(super) struct IdleOutputHangup;

#[cfg(not(target_os = "macos"))]
impl IdleOutputHangup {
    pub(super) fn open(_fd: RawFd) -> Self {
        Self
    }
    pub(super) fn is_gone(&self) -> bool {
        false
    }
    pub(super) fn arm_idle(&self, _idle: bool, _entry: &mut libc::pollfd) {}
    pub(super) fn output_gone(&self, idle: bool, revents: i16, gone: i16) -> bool {
        revents & if idle { gone } else { libc::POLLNVAL } != 0
    }
}

#[cfg(target_os = "macos")]
const ZERO: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 0,
};
#[cfg(target_os = "macos")]
const EMPTY: libc::kevent = libc::kevent {
    ident: 0,
    filter: 0,
    flags: 0,
    fflags: 0,
    data: 0,
    udata: ptr::null_mut(),
};

#[cfg(target_os = "macos")]
pub(super) enum IdleOutputHangup {
    Watching(OwnedFd),
    Gone,
    Unsupported,
}

#[cfg(target_os = "macos")]
impl IdleOutputHangup {
    pub(super) fn open(fd: RawFd) -> Self {
        let Ok(ident) = usize::try_from(fd) else {
            return Self::Unsupported;
        };
        // SAFETY: allocates a private Darwin kqueue descriptor (not inherited across fork).
        let raw = unsafe { libc::kqueue() };
        if raw < 0 {
            return Self::Unsupported;
        }
        // SAFETY: successful kqueue allocation transfers sole descriptor ownership.
        let queue = unsafe { OwnedFd::from_raw_fd(raw) };
        let change = libc::kevent {
            ident,
            filter: libc::EVFILT_WRITE,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
            ..EMPTY
        };
        let mut event = EMPTY;
        let rc = kevent_eintr(queue.as_raw_fd(), Some(&change), &mut event);
        let gone_epipe = (rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EPIPE))
            || (rc > 0 && event.flags & libc::EV_ERROR != 0 && event.data == libc::EPIPE as isize);
        if gone_epipe || (rc > 0 && event.flags & libc::EV_EOF != 0) {
            return Self::Gone;
        }
        if rc < 0 || (rc > 0 && event.flags & libc::EV_ERROR != 0) {
            return Self::Unsupported;
        }
        Self::Watching(queue)
    }

    pub(super) fn is_gone(&self) -> bool {
        matches!(self, Self::Gone)
    }

    pub(super) fn arm_idle(&self, idle: bool, entry: &mut libc::pollfd) {
        if idle && let Self::Watching(queue) = self {
            entry.fd = queue.as_raw_fd();
            entry.events = libc::POLLIN;
            entry.revents = 0;
        }
    }

    pub(super) fn output_gone(&self, idle: bool, revents: i16, gone: i16) -> bool {
        if !idle {
            return revents & libc::POLLNVAL != 0;
        }
        match self {
            Self::Gone => true,
            Self::Unsupported => revents & gone != 0,
            Self::Watching(queue) => {
                if revents & gone != 0 {
                    return true;
                }
                if revents & libc::POLLIN == 0 {
                    return false;
                }
                let mut event = EMPTY;
                let rc = kevent_eintr(queue.as_raw_fd(), None, &mut event);
                rc < 0 || (rc > 0 && event.flags & (libc::EV_EOF | libc::EV_ERROR) != 0)
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn kevent_eintr(
    queue: RawFd,
    change: Option<&libc::kevent>,
    out: &mut libc::kevent,
) -> libc::c_int {
    let (changelist, nchanges) = change.map_or((ptr::null(), 0), |c| (ptr::from_ref(c), 1));
    loop {
        // SAFETY: live kqueue fd, optional single change, initialized event slot, zero timeout.
        let rc = unsafe { libc::kevent(queue, changelist, nchanges, out, 1, &ZERO) };
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return rc;
    }
}
