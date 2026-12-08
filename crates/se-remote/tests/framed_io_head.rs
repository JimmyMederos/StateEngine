//! Author checks: the frame observer starts right after the HTTP Upgrade head,
//! even when that head and the first frame's bytes arrive in one read.
#![cfg(feature = "remote")]
use se_remote::transport_io::FramedIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
type Check = Result<(), Box<dyn std::error::Error>>;

const HEAD: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";

#[tokio::test]
async fn a_frame_coalesced_with_the_upgrade_head_is_followed_to_its_end() -> Check {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let mut io = FramedIo::new(client);
    // The head and a 16-byte binary frame's header arrive together.
    server
        .write_all(&[HEAD, &[0x82, 0x7e, 0x00, 0x10]].concat())
        .await?;
    let mut buffer = [0_u8; 1024];
    let first = io.read(&mut buffer).await?;
    assert_eq!(first, HEAD.len() + 4);
    // Its payload looks like an oversized frame header if the observer had
    // started mid-frame; the next frame then begins at the right byte.
    server
        .write_all(&[[0xff; 16].as_slice(), &[0x82, 0x01, 0x00]].concat())
        .await?;
    let mut rest = [0_u8; 19];
    io.read_exact(&mut rest).await?;
    Ok(())
}

#[tokio::test]
async fn an_oversized_frame_coalesced_with_the_upgrade_head_is_refused() -> Check {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let mut io = FramedIo::new(client);
    let mut header = vec![0x82, 0x7f];
    header.extend_from_slice(&(1_u64 << 40).to_be_bytes());
    server.write_all(&[HEAD, &header].concat()).await?;
    let mut buffer = [0_u8; 1024];
    let error = io
        .read(&mut buffer)
        .await
        .err()
        .ok_or("the oversized frame was not observed")?;
    assert_eq!(error.to_string(), "remote frame byte limit");
    Ok(())
}

#[tokio::test]
async fn a_bare_lf_head_also_ends_before_the_first_frame() -> Check {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let mut io = FramedIo::new(client);
    let mut header = b"HTTP/1.1 101 Switching Protocols\nUpgrade: websocket\n\n".to_vec();
    header.extend_from_slice(&[0x82, 0x7f]);
    header.extend_from_slice(&(1_u64 << 40).to_be_bytes());
    server.write_all(&header).await?;
    let mut buffer = [0_u8; 1024];
    assert!(io.read(&mut buffer).await.is_err());
    Ok(())
}
