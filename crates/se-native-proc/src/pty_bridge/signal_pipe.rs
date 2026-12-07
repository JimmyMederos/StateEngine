//! The PTY bridge's signal self-pipe: SIGWINCH, SIGTERM, SIGHUP and SIGINT
//! become one byte (`W` for a resize, `T` otherwise) on a non-blocking pipe
//! the attach loop polls.
//!
//! The handler runs on whatever thread the kernel picks, at any instruction,
//! so it touches nothing but two lock-free atomics, `write(2)` and `errno`:
//!
//! * `errno` is saved and restored, so an interrupted `read`/`write` in the
//!   bridge never sees the handler's `EAGAIN` as its own failure;
//! * the write end is non-blocking and install refuses to proceed if that
//!   cannot be set, so a full pipe drops a redundant wakeup instead of
//!   deadlocking the interrupted thread inside the handler;
//! * teardown never closes the write end while a handler may still hold its
//!   number: it publishes -1 and then waits until no handler is in flight
//!   (`IN_FLIGHT`, sequentially consistent), so a handler can never write a
//!   stray byte into an unrelated descriptor that reused the number;
//! * only one pipe exists at a time: the global write end is claimed with a
//!   compare-and-swap, so a second install is refused rather than silently
//!   redirecting the first bridge's signals.
use std::{
    io,
    os::fd::RawFd,
    sync::atomic::{AtomicI32, AtomicUsize, Ordering},
};

/// The write end the handler targets, or -1 when no pipe is installed.
static SIGNAL_PIPE_W: AtomicI32 = AtomicI32::new(-1);
/// Handlers between their first and last touch of `SIGNAL_PIPE_W`.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
/// A claimed but not yet published pipe; keeps a racing install out.
const CLAIMED: i32 = -2;
const SIGNALS: [libc::c_int; 4] = [libc::SIGWINCH, libc::SIGTERM, libc::SIGHUP, libc::SIGINT];

fn errno_location() -> *mut libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: returns this thread's errno slot; async-signal-safe.
        unsafe { libc::__errno_location() }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        // SAFETY: returns this thread's errno slot; async-signal-safe.
        unsafe { libc::__error() }
    }
}

extern "C" fn handle_signal(sig: libc::c_int) {
    let errno = errno_location();
    // SAFETY: the slot belongs to the interrupted thread and stays valid for
    // the handler's whole run; it is restored before returning.
    let saved = unsafe { *errno };
    IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    let fd = SIGNAL_PIPE_W.load(Ordering::SeqCst);
    if fd >= 0 {
        #[cfg(test)]
        tests::seam::holding_write_end();
        let byte = if sig == libc::SIGWINCH { b'W' } else { b'T' };
        loop {
            // SAFETY: write(2) is async-signal-safe; `fd` stays open until
            // IN_FLIGHT returns to zero (see `SignalPipe::drop`), and the end
            // is non-blocking, so a full pipe returns EAGAIN at once.
            let written = unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
            // SAFETY: as above; reads this thread's errno after the write.
            if written < 0 && unsafe { *errno } == libc::EINTR {
                continue;
            }
            // Written, or EAGAIN: a full pipe already holds a pending wakeup.
            break;
        }
    }
    IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    // SAFETY: restores the interrupted thread's errno in its own slot.
    unsafe { *errno = saved };
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// Close-on-exec and non-blocking, or the reason it could not be made so.
fn configure(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor this module just created and still owns.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(last_error());
    }
    // SAFETY: as above; reads the current status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(last_error());
    }
    // SAFETY: as above; adds O_NONBLOCK to the read flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(last_error());
    }
    Ok(())
}

fn close_pair(fds: [RawFd; 2]) {
    for fd in fds {
        // SAFETY: closes a descriptor this module created and nobody else
        // holds; the handler cannot see it (never published, or unpublished
        // with no handler in flight).
        unsafe { libc::close(fd) };
    }
}

pub struct SignalPipe {
    read_fd: RawFd,
    write_fd: RawFd,
    prev: Vec<(libc::c_int, libc::sigaction)>,
}

impl SignalPipe {
    /// Create the pipe and install the handlers, all or nothing: any failure
    /// restores the handlers already replaced, closes the pipe and is
    /// returned. A second pipe while one exists is refused.
    pub fn install() -> io::Result<Self> {
        if SIGNAL_PIPE_W
            .compare_exchange(-1, CLAIMED, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a PTY bridge signal pipe is already installed in this process",
            ));
        }
        let result = Self::create();
        if result.is_err() {
            SIGNAL_PIPE_W.store(-1, Ordering::SeqCst);
        }
        result
    }

    fn create() -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: pipe writes two fresh descriptors into the 2-slot array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(last_error());
        }
        if let Err(error) = fds.iter().try_for_each(|fd| configure(*fd)) {
            close_pair(fds);
            return Err(error);
        }
        let mut pipe = Self {
            read_fd: fds[0],
            write_fd: fds[1],
            prev: Vec::with_capacity(SIGNALS.len()),
        };
        SIGNAL_PIPE_W.store(fds[1], Ordering::SeqCst);
        for sig in SIGNALS {
            // SAFETY: sigaction is POD; the handler is async-signal-safe and
            // the previous action is saved for restoration in Drop.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = handle_signal as *const () as usize;
                action.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut action.sa_mask);
                let mut previous: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, &action, &mut previous) < 0 {
                    let error = last_error();
                    drop(pipe); // restores what was replaced and closes
                    return Err(error);
                }
                pipe.prev.push((sig, previous));
            }
        }
        Ok(pipe)
    }

    pub fn read_fd(&self) -> RawFd {
        self.read_fd
    }

    /// Drain pending signal notifications: returns `(saw_resize, saw_terminate)`.
    pub fn drain(&self) -> (bool, bool) {
        let mut buf = [0u8; 64];
        let mut resize = false;
        let mut terminate = false;
        loop {
            // SAFETY: non-blocking read from the owned read end.
            let n = unsafe { libc::read(self.read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 && last_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            let Ok(n) = usize::try_from(n) else { break };
            if n == 0 {
                break;
            }
            for &byte in &buf[..n] {
                if byte == b'W' {
                    resize = true;
                } else {
                    terminate = true;
                }
            }
        }
        (resize, terminate)
    }
}

impl Drop for SignalPipe {
    fn drop(&mut self) {
        for (sig, old) in self.prev.iter().rev() {
            // SAFETY: restores the action this pipe replaced. A failure
            // leaves our handler installed, which stays harmless below: it
            // sees -1 and writes nothing.
            unsafe { libc::sigaction(*sig, old, std::ptr::null_mut()) };
        }
        // Unpublish, then wait out any handler that loaded the old number
        // before the store. A handler that starts after this load of
        // IN_FLIGHT observes -1 (sequential consistency), so once it reads
        // zero no handler can write to `write_fd` again. Handlers are a few
        // instructions long and never block, so the wait is short, and a
        // handler interrupting this thread runs to completion first.
        SIGNAL_PIPE_W.store(-1, Ordering::SeqCst);
        while IN_FLIGHT.load(Ordering::SeqCst) != 0 {
            #[cfg(test)]
            tests::seam::teardown_waiting();
            std::thread::yield_now();
        }
        #[cfg(test)]
        tests::seam::teardown_closing();
        close_pair([self.read_fd, self.write_fd]);
    }
}

#[cfg(test)]
mod tests;
