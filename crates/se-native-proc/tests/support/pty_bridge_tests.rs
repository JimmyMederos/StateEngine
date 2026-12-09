use super::*;
use std::io::Write;

#[test]
fn raw_terminal_and_sigterm_pipe_restore_original_termios() -> io::Result<()> {
    let pair = open_pty_pair()?;
    let slave_fd = pair.slave.as_raw_fd();
    set_winsize(pair.master.as_raw_fd(), 100, 30)?;
    assert_eq!(require_tty_winsize(slave_fd)?, (100, 30));

    // SAFETY: termios is POD; tcgetattr initializes it on the live PTY slave fd.
    let mut before: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: slave_fd is an open PTY slave owned by `pair`.
    assert_eq!(unsafe { libc::tcgetattr(slave_fd, &mut before) }, 0);

    {
        let _raw = RawTerminal::enter(slave_fd)?;
        // SAFETY: verify raw mode actually cleared canonical/echo flags.
        let mut during: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: slave_fd is an open PTY slave owned by `pair`.
        assert_eq!(unsafe { libc::tcgetattr(slave_fd, &mut during) }, 0);
        assert_eq!(during.c_lflag & (libc::ICANON | libc::ECHO), 0);

        let _turn = signal_test_turn();
        let signals = SignalPipe::install()?;
        // SAFETY: deliver SIGTERM to our own process; handler writes 'T' to self-pipe.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        assert!(poll_readable(signals.read_fd(), 1000)?);
        let (resize, terminate) = signals.drain();
        assert!(!resize);
        assert!(terminate);
    }

    // SAFETY: termios is POD; tcgetattr initializes it on the live PTY slave fd.
    let mut after: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: slave_fd is an open PTY slave owned by `pair`.
    assert_eq!(unsafe { libc::tcgetattr(slave_fd, &mut after) }, 0);
    // Assert exact restoration of every flag group `cfmakeraw` mutates (ignoring
    // kernel-managed bits such as Darwin's PENDIN on canonical re-entry).
    let lmask = libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN;
    let imask = libc::ICRNL | libc::IXON | libc::ISTRIP | libc::INLCR | libc::IGNCR;
    assert_eq!(before.c_lflag & lmask, after.c_lflag & lmask);
    assert_eq!(before.c_iflag & imask, after.c_iflag & imask);
    assert_eq!(before.c_oflag & libc::OPOST, after.c_oflag & libc::OPOST);
    assert_eq!(before.c_cflag & libc::CSIZE, after.c_cflag & libc::CSIZE);
    Ok(())
}

#[test]
fn sigterm_interrupts_attach_loop_under_stdout_backpressure() -> io::Result<()> {
    let pair = open_pty_pair()?;
    let slave_fd = pair.slave.as_raw_fd();
    set_winsize(pair.master.as_raw_fd(), 80, 24)?;

    // Create a pipe for stdout and fill it completely so writes would block.
    let mut pipe_fds = [-1i32; 2];
    // SAFETY: pipe creates two fresh descriptors.
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    // SAFETY: freshly created owned pipe ends.
    let _pipe_read = unsafe { File::from_raw_fd(pipe_fds[0]) };
    // SAFETY: freshly created owned pipe ends.
    let pipe_write = unsafe { File::from_raw_fd(pipe_fds[1]) };
    set_nonblocking(pipe_write.as_raw_fd())?;
    let chunk = [b'x'; 4096];
    loop {
        // SAFETY: nonblocking write until pipe buffer is completely full.
        let n = unsafe { libc::write(pipe_write.as_raw_fd(), chunk.as_ptr().cast(), chunk.len()) };
        if n <= 0 {
            break;
        }
    }

    let (mut client, mut server) = UnixStream::pair()?;
    let mut frame = Vec::new();
    push_frame(&mut frame, PTY_BRIDGE_TAG_DATA, &[b'A'; 4096]);
    server.write_all(&frame)?;

    let _turn = signal_test_turn();
    let signals = SignalPipe::install()?;
    let _raw = RawTerminal::enter(slave_fd)?;
    // SAFETY: deliver SIGTERM to our own process while stdout is completely backpressured.
    assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
    let started = Instant::now();
    run_tty_attach_loop_fds(slave_fd, pipe_write.as_raw_fd(), &mut client, &signals)?;
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    Ok(())
}

#[test]
fn attach_loop_drains_socket_tail_after_host_close_under_stdout_backpressure() -> io::Result<()> {
    let pair = open_pty_pair()?;
    let slave_fd = pair.slave.as_raw_fd();
    set_winsize(pair.master.as_raw_fd(), 80, 24)?;

    let mut pipe_fds = [-1i32; 2];
    // SAFETY: pipe creates two fresh descriptors.
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    // SAFETY: freshly created owned pipe ends.
    let mut pipe_read = unsafe { File::from_raw_fd(pipe_fds[0]) };
    // SAFETY: freshly created owned pipe ends.
    let pipe_write = unsafe { File::from_raw_fd(pipe_fds[1]) };

    let (mut client, mut server) = UnixStream::pair()?;
    let marker = b"TAIL-MARKER-AFTER-CLOSE";
    // Push > HIGH_WATER (64 KiB) of DATA frames plus final marker and EOF, then
    // close the host side immediately so POLLHUP arrives while tty_out is full.
    let sender = std::thread::spawn(move || -> io::Result<()> {
        let block = vec![b'B'; PTY_BRIDGE_MAX_CHUNK];
        let mut frame = Vec::with_capacity(5 + block.len());
        for _ in 0..8 {
            frame.clear();
            push_frame(&mut frame, PTY_BRIDGE_TAG_DATA, &block);
            server.write_all(&frame)?;
        }
        frame.clear();
        push_frame(&mut frame, PTY_BRIDGE_TAG_DATA, marker);
        push_frame(&mut frame, PTY_BRIDGE_TAG_EOF, &[]);
        server.write_all(&frame)?;
        drop(server);
        Ok(())
    });

    let _turn = signal_test_turn();
    let signals = SignalPipe::install()?;
    let reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        // Delay briefly so stdout pipe fills and triggers HIGH_WATER backpressure.
        std::thread::sleep(std::time::Duration::from_millis(40));
        let mut out = Vec::new();
        pipe_read.read_to_end(&mut out)?;
        Ok(out)
    });

    run_tty_attach_loop_fds(slave_fd, pipe_write.as_raw_fd(), &mut client, &signals)?;
    drop(pipe_write);
    sender
        .join()
        .map_err(|_| io::Error::other("sender panicked"))??;
    let drained = reader
        .join()
        .map_err(|_| io::Error::other("reader panicked"))??;
    assert_eq!(drained.len(), 8 * PTY_BRIDGE_MAX_CHUNK + marker.len());
    assert!(drained.ends_with(marker));
    Ok(())
}

#[test]
fn attach_loop_drains_tail_when_outbound_write_fails_after_host_close() -> io::Result<()> {
    let mut in_pipe = [-1i32; 2];
    let mut out_pipe = [-1i32; 2];
    // SAFETY: pipe creates fresh descriptors for stdin and stdout.
    assert_eq!(unsafe { libc::pipe(in_pipe.as_mut_ptr()) }, 0);
    // SAFETY: pipe creates fresh descriptors for stdin and stdout.
    assert_eq!(unsafe { libc::pipe(out_pipe.as_mut_ptr()) }, 0);
    // SAFETY: freshly created owned pipe ends.
    let in_read = unsafe { File::from_raw_fd(in_pipe[0]) };
    // SAFETY: freshly created owned pipe ends.
    let mut in_write = unsafe { File::from_raw_fd(in_pipe[1]) };
    // SAFETY: freshly created owned pipe ends.
    let mut out_read = unsafe { File::from_raw_fd(out_pipe[0]) };
    // SAFETY: freshly created owned pipe ends.
    let out_write = unsafe { File::from_raw_fd(out_pipe[1]) };

    // Queue readable stdin input so the attach loop queues outbound sock_out
    // frames that will hit EPIPE/ECONNRESET once the host side closes.
    in_write.write_all(b"viewer-input-after-host-close\n")?;
    in_write.flush()?;

    let (mut client, mut server) = UnixStream::pair()?;
    let marker = b"FINAL-TAIL-DESPITE-OUTBOUND-EPIPE";
    let sender = std::thread::spawn(move || -> io::Result<()> {
        let block = vec![b'C'; PTY_BRIDGE_MAX_CHUNK];
        let mut frame = Vec::with_capacity(5 + block.len());
        for _ in 0..8 {
            frame.clear();
            push_frame(&mut frame, PTY_BRIDGE_TAG_DATA, &block);
            server.write_all(&frame)?;
        }
        frame.clear();
        push_frame(&mut frame, PTY_BRIDGE_TAG_DATA, marker);
        push_frame(&mut frame, PTY_BRIDGE_TAG_EOF, &[]);
        server.write_all(&frame)?;
        drop(server);
        Ok(())
    });

    let _turn = signal_test_turn();
    let signals = SignalPipe::install()?;
    let reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        std::thread::sleep(std::time::Duration::from_millis(40));
        let mut out = Vec::new();
        out_read.read_to_end(&mut out)?;
        Ok(out)
    });

    run_tty_attach_loop_fds(
        in_read.as_raw_fd(),
        out_write.as_raw_fd(),
        &mut client,
        &signals,
    )?;
    drop(out_write);
    drop(in_write);
    sender
        .join()
        .map_err(|_| io::Error::other("sender panicked"))??;
    let drained = reader
        .join()
        .map_err(|_| io::Error::other("reader panicked"))??;
    assert_eq!(drained.len(), 8 * PTY_BRIDGE_MAX_CHUNK + marker.len());
    assert!(drained.ends_with(marker));
    Ok(())
}

/// A hung-up viewer output with nothing queued for it must end the attach loop
/// (whether already closed at entry or closed while sleeping idle), not spin.
fn assert_idle_hangup_ends(close_before_start: bool) -> io::Result<()> {
    let mut in_pipe = [-1i32; 2];
    let mut out_pipe = [-1i32; 2];
    // SAFETY: pipe creates fresh descriptors for stdin and stdout.
    assert_eq!(unsafe { libc::pipe(in_pipe.as_mut_ptr()) }, 0);
    // SAFETY: pipe creates fresh descriptors for stdin and stdout.
    assert_eq!(unsafe { libc::pipe(out_pipe.as_mut_ptr()) }, 0);
    // SAFETY: freshly created owned pipe ends.
    let in_read = unsafe { File::from_raw_fd(in_pipe[0]) };
    // SAFETY: freshly created owned pipe ends; the writer stays open and silent.
    let in_write = unsafe { File::from_raw_fd(in_pipe[1]) };
    // SAFETY: freshly created owned pipe ends; closing the reader hangs up stdout.
    let mut out_read = Some(unsafe { File::from_raw_fd(out_pipe[0]) });
    if close_before_start {
        drop(out_read.take());
    }
    // SAFETY: freshly created owned pipe ends.
    let out_write = unsafe { File::from_raw_fd(out_pipe[1]) };
    let (mut client, mut server) = UnixStream::pair()?;
    // Set before spawning: macOS returns EINVAL on SO_RCVTIMEO after peer close.
    server.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let _turn = signal_test_turn();
    let signals = SignalPipe::install()?;
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = run_tty_attach_loop_fds(
            in_read.as_raw_fd(),
            out_write.as_raw_fd(),
            &mut client,
            &signals,
        );
        let _ = done.send(outcome.map(|()| (in_read, out_write)));
    });
    if !close_before_start {
        std::thread::sleep(std::time::Duration::from_millis(60));
        drop(out_read.take());
    }
    let outcome = finished
        .recv_timeout(std::time::Duration::from_secs(5))
        .map_err(|_| io::Error::other("attach loop kept polling a hung-up viewer"))?;
    outcome?;
    let mut eof = [0u8; 5];
    server.read_exact(&mut eof)?;
    assert_eq!(
        eof[0], PTY_BRIDGE_TAG_EOF,
        "the host must learn the viewer left"
    );
    drop(in_write);
    Ok(())
}

#[test]
fn attach_loop_ends_when_idle_viewer_output_hangs_up() -> io::Result<()> {
    assert_idle_hangup_ends(true)
}

#[test]
fn attach_loop_ends_when_sleeping_viewer_output_hangs_up() -> io::Result<()> {
    assert_idle_hangup_ends(false)
}

#[test]
fn read_exact_until_rejects_expired_deadline_with_queued_bytes() -> io::Result<()> {
    let (mut a, mut b) = UnixStream::pair()?;
    a.set_nonblocking(true)?;
    b.write_all(b"already-queued")?;
    let mut buf = [0u8; 14];
    let expired = Instant::now()
        .checked_sub(std::time::Duration::from_millis(10))
        .unwrap_or_else(Instant::now);
    let err = read_exact_until(&mut a, &mut buf, expired)
        .err()
        .ok_or_else(|| io::Error::other("expected TimedOut on expired deadline"))?;
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    Ok(())
}

#[test]
fn non_tty_fd_is_refused_for_raw_mode_and_winsize() -> io::Result<()> {
    let (a, _b) = UnixStream::pair()?;
    assert!(RawTerminal::enter(a.as_raw_fd()).is_err());
    assert!(require_tty_winsize(a.as_raw_fd()).is_err());
    Ok(())
}

#[test]
fn poll_two_events_reports_invalid_descriptor() -> io::Result<()> {
    let (stream, _peer) = UnixStream::pair()?;
    let result = poll_two_events(stream.as_raw_fd(), true, false, i32::MAX, true, false, 100);
    assert_eq!(
        result.err().and_then(|error| error.raw_os_error()),
        Some(libc::EBADF)
    );
    Ok(())
}

#[test]
fn poll_two_events_reports_output_queued_before_hangup() -> io::Result<()> {
    let (mut stream, mut peer) = UnixStream::pair()?;
    peer.write_all(b"tail")?;
    drop(peer);
    assert!(poll_two_events(stream.as_raw_fd(), true, false, -1, false, false, 100)?.0);
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"tail");
    Ok(())
}

#[test]
fn attach_loop_drains_output_when_stdin_reaches_eof() -> io::Result<()> {
    let _turn = signal_test_turn();
    let (input, mut input_peer) = UnixStream::pair()?;
    let (output, mut output_peer) = UnixStream::pair()?;
    let (mut client, mut server) = UnixStream::pair()?;
    let timeout = Some(std::time::Duration::from_secs(5));
    input_peer.set_write_timeout(timeout)?;
    server.set_read_timeout(timeout)?;

    // Fill the input queue while the server pauses its reads, then close stdin.
    let input_len = 512 * 1024;
    let writer = std::thread::spawn(move || input_peer.write_all(&vec![b'i'; input_len]));
    let peer = std::thread::spawn(move || -> io::Result<()> {
        std::thread::sleep(std::time::Duration::from_millis(40));
        let mut frames = Vec::new();
        let mut count = 0;
        loop {
            let mut header = [0; 5];
            server.read_exact(&mut header)?;
            let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
            if header[0] == PTY_BRIDGE_TAG_EOF {
                assert_eq!(len, 0);
                break;
            }
            assert_eq!(header[0], PTY_BRIDGE_TAG_DATA);
            assert!(len <= PTY_BRIDGE_MAX_CHUNK);
            frames.resize(len, 0);
            server.read_exact(&mut frames)?;
            assert!(frames.iter().all(|byte| *byte == b'i'));
            count += len;
        }
        assert_eq!(count, input_len);
        frames.clear();
        push_frame(&mut frames, PTY_BRIDGE_TAG_DATA, b"tail");
        push_frame(&mut frames, PTY_BRIDGE_TAG_EOF, &[]);
        server.write_all(&frames)
    });

    let signals = SignalPipe::install()?;
    run_tty_attach_loop_fds(input.as_raw_fd(), output.as_raw_fd(), &mut client, &signals)?;
    writer
        .join()
        .map_err(|_| io::Error::other("writer panicked"))??;
    peer.join()
        .map_err(|_| io::Error::other("peer panicked"))??;
    drop(output);
    let mut bytes = Vec::new();
    output_peer.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"tail");
    Ok(())
}
