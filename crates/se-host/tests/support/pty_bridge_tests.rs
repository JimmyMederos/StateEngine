use super::*;
use std::time::Duration;

#[test]
fn desktop_env_allowlist_strips_host_and_provider_secrets() {
    let input = vec![
        (
            OsString::from("WAYLAND_DISPLAY"),
            OsString::from("wayland-0"),
        ),
        (OsString::from("DISPLAY"), OsString::from(":0")),
        (
            OsString::from("XDG_SESSION_TYPE"),
            OsString::from("wayland"),
        ),
        (OsString::from("LC_CTYPE"), OsString::from("en_US.UTF-8")),
        (OsString::from("SE_SESSION"), OsString::from("secret-token")),
        (
            OsString::from("ANTHROPIC_API_KEY"),
            OsString::from("sk-fake"),
        ),
        (
            OsString::from("OPENAI_API_KEY"),
            OsString::from("sk-fake-2"),
        ),
    ];
    let kept = desktop_env_allowlist(input);
    let keys: Vec<String> = kept
        .iter()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    assert!(keys.contains(&"WAYLAND_DISPLAY".to_owned()));
    assert!(keys.contains(&"DISPLAY".to_owned()));
    assert!(keys.contains(&"XDG_SESSION_TYPE".to_owned()));
    assert!(keys.contains(&"LC_CTYPE".to_owned()));
    assert!(!keys.contains(&"SE_SESSION".to_owned()));
    assert!(!keys.contains(&"ANTHROPIC_API_KEY".to_owned()));
    assert!(!keys.contains(&"OPENAI_API_KEY".to_owned()));
}

#[test]
fn poll_reap_launcher_reaps_exited_handoff_child_without_zombie()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let child = Command::new("/bin/sh").args(["-c", "exit 0"]).spawn()?;
    let mut slot = Some(child);
    let deadline = Instant::now() + Duration::from_secs(2);
    while slot.is_some() && Instant::now() < deadline {
        poll_reap_launcher(&mut slot);
        if slot.is_some() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(slot.is_none(), "handoff child was not reaped cleanly");
    Ok(())
}

fn write_test_frame(
    stream: &mut UnixStream,
    tag: u8,
    payload: &[u8],
) -> std::result::Result<(), String> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    se_proc::pty_bridge::push_frame(&mut frame, tag, payload);
    stream.write_all(&frame).map_err(|e| e.to_string())
}

fn read_test_frame(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
) -> std::result::Result<Option<u8>, String> {
    let mut header = [0u8; 5];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    buf.resize(len, 0);
    if len > 0 {
        stream.read_exact(buf).map_err(|e| e.to_string())?;
    }
    Ok(Some(header[0]))
}

fn run_test_bridge_client(
    sock_path: PathBuf,
    good_token: [u8; 32],
) -> std::result::Result<Vec<u8>, String> {
    let mut bad = UnixStream::connect(&sock_path).map_err(|e| e.to_string())?;
    let mut bad_hs = [0u8; PTY_BRIDGE_HANDSHAKE_LEN];
    bad_hs[0] = good_token[0] ^ 0xff;
    bad_hs[32..34].copy_from_slice(&80u16.to_be_bytes());
    bad_hs[34..36].copy_from_slice(&24u16.to_be_bytes());
    bad.write_all(&bad_hs).map_err(|e| e.to_string())?;
    drop(bad);

    let mut conn = UnixStream::connect(&sock_path).map_err(|e| e.to_string())?;
    let mut hs = [0u8; PTY_BRIDGE_HANDSHAKE_LEN];
    hs[..32].copy_from_slice(&good_token);
    hs[32..34].copy_from_slice(&132u16.to_be_bytes());
    hs[34..36].copy_from_slice(&43u16.to_be_bytes());
    conn.write_all(&hs).map_err(|e| e.to_string())?;

    let mut resize = [0u8; 4];
    resize[0..2].copy_from_slice(&100u16.to_be_bytes());
    resize[2..4].copy_from_slice(&30u16.to_be_bytes());
    write_test_frame(&mut conn, PTY_BRIDGE_TAG_RESIZE, &resize)?;
    write_test_frame(&mut conn, PTY_BRIDGE_TAG_DATA, b"hello-pty\n")?;

    let mut received = Vec::new();
    let mut buf = Vec::new();
    while let Some(tag) = read_test_frame(&mut conn, &mut buf)? {
        if tag == PTY_BRIDGE_TAG_DATA {
            received.extend_from_slice(&buf);
            if received.windows(10).any(|w| w == b"from-slave") {
                write_test_frame(&mut conn, PTY_BRIDGE_TAG_EOF, &[])?;
                break;
            }
        } else if tag == PTY_BRIDGE_TAG_EOF {
            break;
        }
    }
    Ok(received)
}

#[test]
fn viewer_disconnect_detected_while_pty_write_is_backpressured()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let pair = open_pty_pair()?;
    se_proc::pty_bridge::set_nonblocking(pair.master.as_raw_fd())?;
    let (host_stream, mut client_stream) = UnixStream::pair()?;
    host_stream.set_nonblocking(true)?;

    let cancel = Arc::new(AtomicBool::new(false));
    let disconnected = Arc::new(AtomicBool::new(false));
    let pump_cancel = Arc::clone(&cancel);
    let pump_disconnected = Arc::clone(&disconnected);
    let master = pair.master;
    let _keep_slave_unread = pair.slave;
    let pump = std::thread::spawn(move || {
        pump_loop(
            master,
            host_stream,
            LauncherGuard(None),
            &pump_cancel,
            &pump_disconnected,
            None,
        );
    });

    // Flood viewer -> PTY frames beyond HIGH_WATER while the slave never reads,
    // then close the viewer socket and assert pump detects POLLHUP promptly.
    client_stream.set_nonblocking(true)?;
    let payload = vec![b'z'; 16 * 1024];
    for _ in 0..16 {
        let mut frame = Vec::with_capacity(5 + payload.len());
        se_proc::pty_bridge::push_frame(&mut frame, PTY_BRIDGE_TAG_DATA, &payload);
        if client_stream.write_all(&frame).is_err() {
            break;
        }
    }
    drop(client_stream);

    pump.join().map_err(|_| "pump thread panicked")?;
    assert!(
        disconnected.load(Ordering::Acquire),
        "viewer disconnect must trigger teardown even while PTY writes are backpressured"
    );
    Ok(())
}

#[test]
fn pty_eof_drains_queued_output_and_eof_frame_before_closing()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let pair = open_pty_pair()?;
    se_proc::pty_bridge::set_nonblocking(pair.master.as_raw_fd())?;
    let (host_stream, mut client_stream) = UnixStream::pair()?;
    host_stream.set_nonblocking(true)?;

    let cancel = Arc::new(AtomicBool::new(false));
    let disconnected = Arc::new(AtomicBool::new(false));
    let pump_cancel = Arc::clone(&cancel);
    let pump_disconnected = Arc::clone(&disconnected);
    let master = pair.master;
    let pump = std::thread::spawn(move || {
        pump_loop(
            master,
            host_stream,
            LauncherGuard(None),
            &pump_cancel,
            &pump_disconnected,
            None,
        );
    });

    // Write final output to the slave and close it immediately while the viewer
    // pauses briefly before draining, verifying queued output + EOF are preserved.
    let mut slave = pair.slave;
    let marker = b"final-pty-output-before-eof";
    slave.write_all(marker)?;
    slave.write_all(b"\n")?;
    slave.flush()?;
    drop(slave);

    std::thread::sleep(Duration::from_millis(40));
    let mut received = Vec::new();
    let mut buf = Vec::new();
    let mut saw_eof = false;
    while let Some(tag) = read_test_frame(&mut client_stream, &mut buf).map_err(io::Error::other)? {
        if tag == PTY_BRIDGE_TAG_DATA {
            received.extend_from_slice(&buf);
        } else if tag == PTY_BRIDGE_TAG_EOF {
            saw_eof = true;
            break;
        }
    }
    pump.join().map_err(|_| "pump thread panicked")?;
    assert!(
        received.windows(marker.len()).any(|w| w == marker),
        "final PTY output was dropped before EOF"
    );
    assert!(saw_eof, "PTY_BRIDGE_TAG_EOF frame was not drained");
    Ok(())
}

#[test]
fn pty_bridge_verifies_token_pumps_io_resizes_and_tears_down()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let pair = open_pty_pair()?;
    let prepared = prepare_bridge_listener()?;
    let sock_path = prepared.dir.path().join(PTY_BRIDGE_SOCK_FILE);
    let token_path = prepared.dir.path().join(PTY_BRIDGE_TOKEN_FILE);
    let token_hex = fs::read_to_string(&token_path)?;
    assert_eq!(token_hex.len(), 64);

    let client_sock = sock_path.clone();
    let good_token = prepared.token;
    let client = std::thread::spawn(move || run_test_bridge_client(client_sock, good_token));

    let mut no_launcher = LauncherGuard(None);
    let (stream, cols, rows) = accept_verified(
        &prepared,
        &mut no_launcher,
        Instant::now() + Duration::from_secs(5),
        "test",
    )?;
    assert_eq!((cols, rows), (132, 43));
    se_proc::pty_bridge::set_winsize(pair.master.as_raw_fd(), cols, rows)?;
    assert_eq!(
        se_proc::pty_bridge::read_winsize(pair.slave.as_raw_fd())?,
        (132, 43)
    );
    let _ = fs::remove_file(&token_path);
    let _ = fs::remove_file(&sock_path);
    assert!(!token_path.exists());
    assert!(!sock_path.exists());

    se_proc::pty_bridge::set_nonblocking(pair.master.as_raw_fd())?;
    stream.set_nonblocking(true)?;
    let cancel = Arc::new(AtomicBool::new(false));
    let disconnected = Arc::new(AtomicBool::new(false));
    let pump_cancel = Arc::clone(&cancel);
    let pump_disconnected = Arc::clone(&disconnected);
    let master = pair.master;
    let pump = std::thread::spawn(move || {
        pump_loop(
            master,
            stream,
            LauncherGuard(None),
            &pump_cancel,
            &pump_disconnected,
            None,
        );
    });

    let mut slave = pair.slave;
    let mut line = [0u8; 64];
    let n = slave.read(&mut line)?;
    assert!(
        std::str::from_utf8(&line[..n])?.contains("hello-pty"),
        "slave did not receive bridged input"
    );
    assert_eq!(
        se_proc::pty_bridge::read_winsize(slave.as_raw_fd())?,
        (100, 30)
    );
    slave.write_all(b"from-slave\n")?;
    slave.flush()?;

    let got = client.join().map_err(|_| "client thread panicked")??;
    assert!(got.windows(10).any(|w| w == b"from-slave"));
    pump.join().map_err(|_| "pump thread panicked")?;
    assert!(
        disconnected.load(Ordering::Acquire),
        "viewer EOF must signal lifecycle disconnect"
    );
    Ok(())
}

#[test]
fn pump_drains_output_after_terminal_input_write_fails()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    // A read-only pipe makes the terminal input write fail deterministically.
    // Its buffered output remains readable when poll reports the hangup.
    let (reader, mut writer) = std::io::pipe()?;
    let master = File::from(std::os::fd::OwnedFd::from(reader));
    se_proc::pty_bridge::set_nonblocking(master.as_raw_fd())?;
    let (host, mut viewer) = UnixStream::pair()?;
    host.set_nonblocking(true)?;
    viewer.set_read_timeout(Some(Duration::from_secs(2)))?;
    write_test_frame(&mut viewer, PTY_BRIDGE_TAG_DATA, b"queued input")?;
    writer.write_all(b"ready")?;

    let pump = std::thread::spawn(move || {
        pump_loop(
            master,
            host,
            LauncherGuard(None),
            &AtomicBool::new(false),
            &AtomicBool::new(false),
            None,
        );
    });
    let mut bytes = Vec::new();
    assert_eq!(
        read_test_frame(&mut viewer, &mut bytes)?,
        Some(PTY_BRIDGE_TAG_DATA)
    );
    assert_eq!(bytes, b"ready");

    writer.write_all(b"tail")?;
    drop(writer);
    assert_eq!(
        read_test_frame(&mut viewer, &mut bytes)?,
        Some(PTY_BRIDGE_TAG_DATA)
    );
    assert_eq!(bytes, b"tail");
    assert_eq!(
        read_test_frame(&mut viewer, &mut bytes)?,
        Some(PTY_BRIDGE_TAG_EOF)
    );
    pump.join().map_err(|_| "pump thread panicked")?;
    Ok(())
}
