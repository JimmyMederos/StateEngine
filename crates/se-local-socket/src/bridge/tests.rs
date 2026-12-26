//! How a bridge ends: a failed worker releases both directions with its error,
//! while a clean close ends one direction and leaves the other working.
use super::*;
use std::{io::Read as _, sync::mpsc, thread, time::Duration};

type Check = io::Result<()>;

/// Run `check` on its own thread, so that a stuck bridge fails the test.
fn within_deadline(check: impl Future<Output = Check> + Send + 'static) -> Check {
    let (sender, finished) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let ran = tokio::runtime::Builder::new_current_thread()
            .build()
            .and_then(|runtime| runtime.block_on(check));
        if sender.send(ran).is_err() {
            eprintln!("bridge check exceeded its deadline");
        }
    })?;
    finished
        .recv_timeout(Duration::from_secs(10))
        .map_err(io::Error::other)?
}

/// Write more than every buffer on the way holds, until the bridge refuses.
async fn write_until_refused(bridge: &mut Bridge) -> io::Error {
    loop {
        if let Err(error) = bridge.write_all(&[7; BUFFER]).await {
            return error;
        }
    }
}

#[test]
fn failed_start_releases_a_full_pipe_on_current_thread() -> Check {
    within_deadline(async {
        let (incoming, mut writer) = duplex(BUFFER);
        let (outgoing, _from_host) = duplex(BUFFER);
        writer.write_all(&vec![0; BUFFER]).await?;
        let runtime = Handle::current();
        let first = thread::Builder::new().spawn(move || {
            assert!(runtime.block_on(writer.write_all(b"next")).is_err());
        })?;
        let bridge = Bridge {
            incoming,
            outgoing,
            ending: Arc::new(Ending::new()?),
        };
        let result = bridge
            .finish_start(first, Err(io::Error::other("worker start failed")))
            .await;
        assert!(matches!(result, Err(error) if error.to_string() == "worker start failed"));
        Ok(())
    })
}

/// The peer stays open and silent, so only the failed send can end the read.
#[test]
fn a_failed_send_wakes_the_reader_after_the_bytes_that_arrived() -> Check {
    within_deadline(async {
        let (client, mut server) = UnixStream::pair()?;
        server.write_all(b"last")?;
        client.shutdown(Shutdown::Write)?;
        let mut bridge = start(client).await?;
        let refused = write_until_refused(&mut bridge).await;
        let mut arrived = Vec::new();
        let ended = bridge.read_to_end(&mut arrived).await;
        assert_eq!(arrived, b"last");
        assert!(
            matches!(&ended, Err(error) if error.raw_os_error() == refused.raw_os_error()),
            "the read did not report the failed send {refused:?}: {ended:?}"
        );
        assert!(refused.raw_os_error().is_some(), "no cause: {refused:?}");
        drop(server);
        Ok(())
    })
}

/// The peer never reads, so an outbound worker left alone would stay blocked.
#[test]
fn a_failed_receive_is_no_clean_close_and_refuses_writes() -> Check {
    within_deadline(async {
        let (client, server) = UnixStream::pair()?;
        client.shutdown(Shutdown::Read)?;
        let mut bridge = start(client).await?;
        let refused = write_until_refused(&mut bridge).await;
        assert!(refused.raw_os_error().is_some(), "no cause: {refused:?}");
        let read = bridge.read(&mut [0; 8]).await;
        assert!(read.is_err(), "a failed receive read as a close: {read:?}");
        // Both workers let go of the socket while the host still holds the bridge.
        let drained = tokio::task::spawn_blocking(move || {
            let mut server = server;
            io::copy(&mut server, &mut io::sink())
        });
        let drained = drained.await.map_err(io::Error::other)?;
        assert!(
            match &drained {
                Ok(_) => true,
                Err(error) => matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ),
            },
            "the peer did not see the connection end: {drained:?}"
        );
        drop(bridge);
        Ok(())
    })
}

/// Read until the bridge reports an error; a clean end is the wrong answer.
async fn read_until_refused(bridge: &mut Bridge) -> io::Result<io::Error> {
    let mut buffer = vec![0; BUFFER];
    loop {
        match bridge.read(&mut buffer).await {
            Ok(0) => return Err(io::Error::other("a failed connection read as a close")),
            Ok(_) => {}
            Err(error) => return Ok(error),
        }
    }
}

/// A peer that never stops sending must not postpone the failure.
#[test]
fn a_failed_send_ends_the_reads_of_a_busy_peer() -> Check {
    within_deadline(async {
        let (client, mut server) = UnixStream::pair()?;
        client.shutdown(Shutdown::Write)?;
        let mut bridge = start(client).await?;
        let peer = thread::Builder::new()
            .spawn(move || while server.write_all(&[7; BUFFER]).is_ok() {})?;
        let refused = write_until_refused(&mut bridge).await;
        let ended = read_until_refused(&mut bridge).await?;
        assert_eq!(ended.raw_os_error(), refused.raw_os_error());
        assert!(refused.raw_os_error().is_some(), "no cause: {refused:?}");
        // Both workers released the socket, so the peer's writes ended too.
        peer.join().map_err(|_| io::Error::other("peer panicked"))
    })
}

/// Every byte is already waiting, so only the limit can end the receives.
#[test]
fn a_cancelled_receiver_takes_one_buffer_and_no_more() -> Check {
    let (client, mut server) = UnixStream::pair()?;
    server.write_all(b"firstsecond")?;
    let cancel = Arc::new(TransferCancel::new()?);
    let mut receiver = Transfer::new(Arc::new(client), Arc::clone(&cancel))?;
    cancel.cancel()?;
    let mut buffer = [0; 5];
    assert_eq!(receiver.receive(&mut buffer)?, Some(5));
    assert_eq!(&buffer, b"first");
    assert_eq!(receiver.receive(&mut buffer)?, None);
    Ok(())
}

#[test]
fn a_failure_outranks_a_clean_peer_close() -> Check {
    within_deadline(async {
        let (client, server) = UnixStream::pair()?;
        client.shutdown(Shutdown::Write)?;
        server.shutdown(Shutdown::Write)?;
        let mut bridge = start(client).await?;
        assert_eq!(bridge.read(&mut [0; 8]).await?, 0);
        let refused = write_until_refused(&mut bridge).await;
        let ended = read_until_refused(&mut bridge).await?;
        assert_eq!(ended.raw_os_error(), refused.raw_os_error());
        drop(server);
        Ok(())
    })
}

/// Stream adapters turn `WouldBlock` into a wait for a wake, and no worker is
/// left to send one.
#[test]
fn a_final_would_block_is_not_retryable_and_keeps_its_cause() -> Check {
    const WSAEWOULDBLOCK: i32 = 10035;
    within_deadline(async {
        let (client, server) = UnixStream::pair()?;
        let mut bridge = start(client).await?;
        bridge
            .ending
            .fail(io::Error::from_raw_os_error(WSAEWOULDBLOCK));
        let read = read_until_refused(&mut bridge).await?;
        let written = write_until_refused(&mut bridge).await;
        let flushed = bridge.flush().await.err();
        for error in [Some(read), Some(written), flushed] {
            let error = error.ok_or_else(|| io::Error::other("a dead bridge flushed"))?;
            assert_ne!(error.kind(), io::ErrorKind::WouldBlock);
            let cause = error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<io::Error>())
                .and_then(io::Error::raw_os_error);
            assert_eq!(cause, Some(WSAEWOULDBLOCK), "lost its cause: {error:?}");
        }
        drop(server);
        Ok(())
    })
}

/// A half-close towards a peer that already left is no failure.
#[test]
fn a_departed_peer_still_reads_as_a_clean_close() -> Check {
    within_deadline(async {
        let (client, mut server) = UnixStream::pair()?;
        let mut bridge = start(client).await?;
        server.write_all(b"last")?;
        drop(server);
        bridge.shutdown().await?;
        let mut arrived = Vec::new();
        bridge.read_to_end(&mut arrived).await?;
        assert_eq!(arrived, b"last");
        Ok(())
    })
}

#[test]
fn a_clean_peer_close_leaves_the_host_sending() -> Check {
    within_deadline(async {
        let (client, mut server) = UnixStream::pair()?;
        let mut bridge = start(client).await?;
        server.write_all(b"last")?;
        server.shutdown(Shutdown::Write)?;
        let mut arrived = Vec::new();
        bridge.read_to_end(&mut arrived).await?;
        assert_eq!(arrived, b"last");
        bridge.write_all(b"after").await?;
        bridge.shutdown().await?;
        let mut sent = Vec::new();
        server.read_to_end(&mut sent)?;
        assert_eq!(sent, b"after");
        Ok(())
    })
}
