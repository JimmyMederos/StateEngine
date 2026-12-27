//! Native EOF controls that witness pending I/O before closing the peer.
use super::*;
use std::time::Duration;

type Check = Result<(), Box<dyn std::error::Error>>;

/// One connected owner-only pair: the server stream and its client peer.
fn pair() -> IpcNativeResult<(NativePipeStream, OwnedHandle)> {
    let mut entropy = [0; 16];
    se_state_files::fill_entropy(&mut entropy)
        .map_err(|e| error("allocate EOF control pipe name", io::Error::other(e)))?;
    let suffix: String = entropy.iter().map(|byte| format!("{byte:02x}")).collect();
    let name = std::ffi::OsString::from(format!(r"\\.\pipe\se-eof-review-{suffix}"));
    let reservation = NativePipeReservation::create(&name)?;
    Ok((
        NativePipeStream::new(
            reservation._server,
            IpcIoBound {
                deadline: Instant::now() + Duration::from_secs(10),
                cancelled: Arc::new(AtomicBool::new(false)),
            },
        )?,
        reservation._client,
    ))
}

fn event() -> io::Result<OwnedHandle> {
    // SAFETY: anonymous noninheritable event; ownership transfers immediately.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    // SAFETY: the successful event creation above transferred unique ownership to `raw`.
    unsafe { owned(raw, "create EOF control event") }.map_err(|error| error.source)
}

fn require_pending(result: i32) -> Check {
    if result != 0 {
        return Err("control operation completed before peer closure".into());
    }
    // SAFETY: the caller's ReadFile/WriteFile is the preceding native call.
    let code = unsafe { GetLastError() };
    if code != ERROR_IO_PENDING {
        return Err(format!("control did not witness pending I/O: {code}").into());
    }
    Ok(())
}

#[test]
fn peer_close_after_observed_pending_read_is_eof() -> Check {
    let (server, peer) = pair()?;
    let event = event()?;
    // SAFETY: zero initializes OVERLAPPED; event/buffer stay live through wait.
    let mut record: OVERLAPPED = unsafe { zeroed() };
    record.hEvent = event.as_raw_handle();
    let operation = ptr::from_mut(&mut record);
    let mut bytes = [0u8; 1];
    // SAFETY: retained connected handle, writable buffer and OVERLAPPED. Once
    // pending is witnessed, production wait drains it before any allocation drops.
    require_pending(unsafe {
        ReadFile(
            server.handle.as_raw_handle(),
            bytes.as_mut_ptr(),
            1,
            ptr::null_mut(),
            operation,
        )
    })?;
    drop(peer);
    // SAFETY: the pending read started above on this handle with this event.
    let result = unsafe {
        wait(
            server.handle.as_raw_handle(),
            operation,
            event.as_raw_handle(),
            true,
            &server.bound,
            10,
        )
    };
    assert_eq!(result?, 0);
    Ok(())
}

#[test]
fn peer_close_before_public_read_is_eof() -> Check {
    let (mut server, peer) = pair()?;
    drop(peer);
    assert_eq!(server.read(&mut [0u8; 1])?, 0);
    Ok(())
}

#[test]
fn closed_peer_public_write_still_fails() -> Check {
    let (mut server, peer) = pair()?;
    drop(peer);
    let result = server.write(b"payload");
    assert!(
        result.is_err(),
        "closed-peer write became success: {result:?}"
    );
    Ok(())
}

#[test]
fn peer_close_after_observed_pending_write_still_fails() -> Check {
    let (server, peer) = pair()?;
    let event = event()?;
    // SAFETY: zero initializes OVERLAPPED; event/buffer stay live through wait.
    let mut record: OVERLAPPED = unsafe { zeroed() };
    record.hEvent = event.as_raw_handle();
    let operation = ptr::from_mut(&mut record);
    // Larger than the private pipe's 64 KiB outbound buffer, with no peer read.
    let bytes = vec![b'x'; 128 * 1024];
    // SAFETY: retained connected handle and readable buffer/OVERLAPPED remain
    // live until production wait drains this exact pending write.
    require_pending(unsafe {
        WriteFile(
            server.handle.as_raw_handle(),
            bytes.as_ptr(),
            bytes.len() as u32,
            ptr::null_mut(),
            operation,
        )
    })?;
    drop(peer);
    // SAFETY: the pending write started above on this handle with this event.
    let result = unsafe {
        wait(
            server.handle.as_raw_handle(),
            operation,
            event.as_raw_handle(),
            false,
            &server.bound,
            10,
        )
    };
    assert!(
        result.is_err(),
        "pending closed-peer write became success: {result:?}"
    );
    Ok(())
}

#[test]
fn claim_witness_distinguishes_peer_eof_from_timeout() -> Check {
    let (server, peer) = pair()?;
    drop(peer);
    assert_eq!(server.wait_for_close(Duration::from_secs(5))?, 0);

    let (server, _peer) = pair()?;
    let bound = Duration::from_millis(40);
    let start = Instant::now();
    assert_eq!(
        server.wait_for_close(bound).err().map(|e| e.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    assert!(start.elapsed() >= bound && start.elapsed() < Duration::from_secs(5));
    Ok(())
}
