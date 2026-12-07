use super::*;
use std::sync::Mutex;

/// The pipe is process-global by design; tests that install it take turns.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn flags(fd: RawFd, command: libc::c_int) -> libc::c_int {
    // SAFETY: fcntl query on a descriptor the test holds open.
    unsafe { libc::fcntl(fd, command) }
}

fn set_errno(value: libc::c_int) {
    // SAFETY: writes this thread's own errno slot.
    unsafe { *errno_location() = value };
}

fn errno() -> libc::c_int {
    // SAFETY: reads this thread's own errno slot.
    unsafe { *errno_location() }
}

#[test]
fn install_is_nonblocking_close_on_exec_and_exclusive() -> io::Result<()> {
    let _turn = serial();
    let pipe = SignalPipe::install()?;
    for fd in [pipe.read_fd, pipe.write_fd] {
        assert_ne!(flags(fd, libc::F_GETFL) & libc::O_NONBLOCK, 0);
        assert_ne!(flags(fd, libc::F_GETFD) & libc::FD_CLOEXEC, 0);
    }
    let second = SignalPipe::install();
    assert!(second.is_err_and(|error| error.kind() == io::ErrorKind::AlreadyExists));
    assert_eq!(SIGNAL_PIPE_W.load(Ordering::SeqCst), pipe.write_fd);
    drop(pipe);
    assert_eq!(SIGNAL_PIPE_W.load(Ordering::SeqCst), -1);
    let again = SignalPipe::install()?;
    drop(again);
    Ok(())
}

/// A full pipe makes the handler's write fail with EAGAIN. Without the
/// save/restore the interrupted code would read EAGAIN as its own errno; with
/// a blocking write end the handler would never return at all.
#[test]
fn the_handler_returns_on_a_full_pipe_and_preserves_errno() -> io::Result<()> {
    let _turn = serial();
    let pipe = SignalPipe::install()?;
    // Far beyond any pipe capacity: every call must return promptly.
    for _ in 0..200_000 {
        handle_signal(libc::SIGWINCH);
    }
    set_errno(libc::EDOM);
    handle_signal(libc::SIGTERM);
    assert_eq!(errno(), libc::EDOM, "a full-pipe EAGAIN leaked into errno");
    assert_eq!(pipe.drain(), (true, false));
    set_errno(libc::ERANGE);
    handle_signal(libc::SIGTERM);
    assert_eq!(errno(), libc::ERANGE);
    assert_eq!(pipe.drain(), (false, true));
    Ok(())
}

/// A test-only pause point inside the handler, between loading the published
/// write end and writing to it, so teardown can be ordered against a handler
/// that already holds the old descriptor number.
pub(super) mod seam {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    /// The next handler to load a published write end pauses there.
    static ARMED: AtomicBool = AtomicBool::new(false);
    /// The armed handler holds the write end and waits for release.
    pub(super) static HOLDING: AtomicBool = AtomicBool::new(false);
    static RELEASED: AtomicBool = AtomicBool::new(false);
    /// Teardown has reached the close of the pipe descriptors.
    static CLOSING: AtomicBool = AtomicBool::new(false);
    /// The paused handler resumed its write only after teardown began closing.
    pub(super) static WROTE_AFTER_CLOSE: AtomicBool = AtomicBool::new(false);

    pub(super) fn arm() {
        for flag in [&HOLDING, &RELEASED, &CLOSING, &WROTE_AFTER_CLOSE] {
            flag.store(false, SeqCst);
        }
        ARMED.store(true, SeqCst);
    }

    pub(in super::super) fn holding_write_end() {
        if !ARMED.swap(false, SeqCst) {
            return;
        }
        HOLDING.store(true, SeqCst);
        while !RELEASED.load(SeqCst) {
            std::thread::yield_now();
        }
        WROTE_AFTER_CLOSE.store(CLOSING.load(SeqCst), SeqCst);
    }

    /// Teardown is waiting for in-flight handlers: let the paused one finish.
    pub(in super::super) fn teardown_waiting() {
        RELEASED.store(true, SeqCst);
    }

    /// Teardown is about to close. Release a still-paused handler too, so a
    /// teardown that skips the wait is reported instead of hanging the test.
    pub(in super::super) fn teardown_closing() {
        CLOSING.store(true, SeqCst);
        RELEASED.store(true, SeqCst);
    }
}

/// A handler that loaded the write end before teardown unpublished it must
/// finish its write before teardown closes the descriptor; otherwise the
/// write can land in an unrelated descriptor that reused the number. The
/// handler is paused while holding the number, so a teardown that does not
/// wait for in-flight handlers fails deterministically.
#[test]
fn teardown_waits_for_a_handler_holding_the_write_end() -> io::Result<()> {
    let _turn = serial();
    let pipe = SignalPipe::install()?;
    seam::arm();
    let handler = std::thread::spawn(|| handle_signal(libc::SIGWINCH));
    while !seam::HOLDING.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    drop(pipe);
    handler
        .join()
        .map_err(|_| io::Error::other("handler thread panicked"))?;
    assert!(
        !seam::WROTE_AFTER_CLOSE.load(Ordering::SeqCst),
        "teardown closed the write end while a handler still held its number"
    );
    assert_eq!(SIGNAL_PIPE_W.load(Ordering::SeqCst), -1);
    assert_eq!(IN_FLIGHT.load(Ordering::SeqCst), 0);
    Ok(())
}
