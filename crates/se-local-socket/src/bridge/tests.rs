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
        drop(drained.await.map_err(io::Error::other)?);
        drop(bridge);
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
