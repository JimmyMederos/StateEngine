//! Hidden internal PTY bridge viewer (`se __pty-attach <dir>`).
//!
//! 100% safe Rust — delegates raw-mode termios, real-TTY winsize verification,
//! and SIGTERM/SIGHUP/SIGINT/SIGWINCH signal handling to `se_proc::pty_bridge`.
#![cfg(unix)]

use super::pty_bridge::{PTY_BRIDGE_HANDSHAKE_LEN, PTY_BRIDGE_SOCK_FILE, PTY_BRIDGE_TOKEN_FILE};
use se_types::{Result, SeError};
use std::{
    ffi::OsString,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
};

pub fn run(args: &[OsString]) -> Result<i32> {
    let dir = args
        .get(2)
        .ok_or_else(|| SeError::invalid("__pty-attach", "bridge directory path"))?;
    let dir_path = Path::new(dir);
    let token = read_token(dir_path)?;

    // Verify real TTY + nonzero winsize and enter raw mode BEFORE connecting
    // and sending the readiness handshake so non-TTY/broken terminals never
    // report false readiness.
    let (cols, rows) = se_proc::pty_bridge::require_tty_winsize(0)
        .map_err(|e| se_core::scope::unreadable("PTY attach TTY", &e.to_string()))?;
    let _raw = se_proc::pty_bridge::RawTerminal::enter(0)
        .map_err(|e| se_core::scope::unreadable("PTY attach raw mode", &e.to_string()))?;
    let signals = se_proc::pty_bridge::SignalPipe::install()
        .map_err(|e| se_core::scope::unreadable("PTY attach signals", &e.to_string()))?;

    let sock_path = dir_path.join(PTY_BRIDGE_SOCK_FILE);
    let mut stream = UnixStream::connect(&sock_path)
        .map_err(|e| se_core::scope::unreadable("PTY bridge socket", &e.to_string()))?;

    let mut hs = [0u8; PTY_BRIDGE_HANDSHAKE_LEN];
    hs[..32].copy_from_slice(&token);
    hs[32..34].copy_from_slice(&cols.to_be_bytes());
    hs[34..36].copy_from_slice(&rows.to_be_bytes());
    stream
        .write_all(&hs)
        .map_err(|e| se_core::scope::unreadable("PTY bridge handshake", &e.to_string()))?;

    se_proc::pty_bridge::run_tty_attach_loop(&mut stream, &signals)
        .map_err(|e| se_core::scope::unreadable("PTY attach loop", &e.to_string()))?;
    Ok(0)
}

fn read_token(dir: &Path) -> Result<[u8; 32]> {
    let token_path = dir.join(PTY_BRIDGE_TOKEN_FILE);
    let mut file = se_proc::pty_bridge::open_nofollow_readonly(&token_path)
        .map_err(|e| se_core::scope::unreadable("PTY bridge token", &e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| se_core::scope::unreadable("PTY bridge token metadata", &e.to_string()))?;
    let euid = se_proc::pty_bridge::current_euid();
    if !meta.is_file() || meta.uid() != euid || (meta.mode() & 0o077) != 0 {
        return Err(SeError::invalid(
            "PTY bridge token",
            "an owner-only 0600 regular file",
        ));
    }
    let mut hex = String::with_capacity(64);
    file.read_to_string(&mut hex)
        .map_err(|e| se_core::scope::unreadable("PTY bridge token read", &e.to_string()))?;
    decode_hex_32(hex.trim())
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 {
        return Err(SeError::invalid("PTY bridge token", "64 hex characters"));
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(SeError::invalid("PTY bridge token", "valid hex digit")),
    }
}
