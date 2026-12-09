#![cfg(unix)]

use se_harness::{Deadline, grapt_process::Control};
use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn std::error::Error>>;
const TIMEOUT: Duration = Duration::from_secs(5);
const CREDENTIAL: &[u8] = b"fixture:synthetic\n";
// Encoding of the throwaway fixture credential, as scanned on the wire.
const AUTHORIZATION: &str = "Basic Zml4dHVyZTpzeW50aGV0aWM=";
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Profile(PathBuf);

impl Profile {
    fn new() -> io::Result<Self> {
        let path = fs::canonicalize(std::env::temp_dir())?.join(format!(
            "se-grapt-control-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let profile = Self(path);
        profile.set_credential(CREDENTIAL)?;
        Ok(profile)
    }

    fn set_credential(&self, bytes: &[u8]) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.0.join("basic.credential"))?
            .write_all(bytes)
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("failed to clean Grapt control fixture: {error}");
        }
    }
}

struct Response {
    route: &'static str,
    status: &'static str,
    body: String,
    location: Option<String>,
}

impl Response {
    fn ok(route: &'static str, value: serde_json::Value) -> Self {
        Self::raw(route, "200 OK", value.to_string())
    }

    fn raw(route: &'static str, status: &'static str, body: String) -> Self {
        Self {
            route,
            status,
            body,
            location: None,
        }
    }
}

struct Server {
    address: String,
    thread: JoinHandle<io::Result<()>>,
}

impl Server {
    fn new(responses: Vec<Response>) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = format!("http://{}", listener.local_addr()?);
        listener.set_nonblocking(true)?;
        let thread = std::thread::spawn(move || {
            for response in responses {
                let stream = accept(&listener)?;
                exchange(stream, response)?;
            }
            Ok(())
        });
        Ok(Self { address, thread })
    }

    fn finish(self) -> Check {
        self.thread
            .join()
            .map_err(|_| "loopback fixture panicked")??;
        Ok(())
    }
}

fn accept(listener: &TcpListener) -> io::Result<TcpStream> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // BSD/macOS accepted sockets inherit the listener's O_NONBLOCK.
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                return Ok(stream);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
}

fn exchange(stream: TcpStream, response: Response) -> io::Result<()> {
    let mut reader = BufReader::new(&stream);
    let mut first = String::new();
    reader.read_line(&mut first)?;
    let expected = format!("GET {} HTTP/1.1", response.route);
    if first.trim_end() != expected {
        return Err(io::Error::other(format!(
            "expected request line {expected}"
        )));
    }

    let mut authorized = false;
    for line in reader.lines().take(32) {
        let line = line?;
        if line.is_empty() {
            if !authorized {
                return Err(io::Error::other("fixture did not receive authorization"));
            }
            let mut writer = &stream;
            let location = response
                .location
                .as_deref()
                .map(|url| format!("Location: {url}\r\n"))
                .unwrap_or_default();
            write!(
                writer,
                "HTTP/1.1 {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                response.status,
                location,
                response.body.len(),
                response.body,
            )?;
            return Ok(());
        }
        if let Some((name, value)) = line.split_once(':') {
            authorized |=
                name.eq_ignore_ascii_case("authorization") && value.trim() == AUTHORIZATION;
        }
    }
    Err(io::Error::other("incomplete loopback request"))
}

fn deadline() -> se_types::Result<Deadline> {
    Deadline::new(TIMEOUT, Arc::new(AtomicBool::new(false)))
}

#[tokio::test]
async fn healthy_current_and_legacy_services_can_prove_their_inventory_is_empty() -> Check {
    let profile = Profile::new()?;
    for prefix in ["grapt", "secode"] {
        let health = json!({"schema": format!("{prefix}.api.health.v1"), "ok": true});
        let server = Server::new(vec![
            Response::ok("/api/health", health),
            Response::ok("/api/session/active", json!({"data": {}})),
        ])?;
        let control = Control::open(&profile.0, &server.address)?;
        control.require_unprovisioned_idle(&deadline()?).await?;
        server.finish()?;
    }
    Ok(())
}

#[tokio::test]
async fn null_malformed_and_unauthorized_health_block_service_retirement() -> Check {
    let profile = Profile::new()?;
    for (status, body, expected) in [
        ("204 No Content", "", "health is empty"),
        ("200 OK", "null", "health is empty"),
        ("200 OK", "{partial", "Grapt control JSON"),
        (
            "401 Unauthorized",
            r#"{"message":"wrong credential"}"#,
            "HTTP 401",
        ),
    ] {
        let server = Server::new(vec![Response::raw("/api/health", status, body.to_owned())])?;
        let control = Control::open(&profile.0, &server.address)?;
        let error = control
            .require_unprovisioned_idle(&deadline()?)
            .await
            .err()
            .ok_or("invalid health allowed retirement")?;
        assert!(error.to_string().contains(expected), "{error}");
        server.finish()?;
    }
    Ok(())
}

#[tokio::test]
async fn retirement_requires_a_readable_empty_execution_inventory() -> Check {
    let profile = Profile::new()?;
    for (inventory, expected) in [
        (
            json!({"data": {"session": {"executionID": "active"}}}),
            "inventory is nonempty",
        ),
        (json!({"data": []}), "inventory is unreadable"),
        (json!({"data": null}), "inventory is unreadable"),
        (json!({"outcome": "ready"}), "inventory is unreadable"),
    ] {
        let server = Server::new(vec![
            Response::ok("/api/health", json!({"ok": true})),
            Response::ok("/api/session/active", inventory),
        ])?;
        let control = Control::open(&profile.0, &server.address)?;
        let error = control
            .require_unprovisioned_idle(&deadline()?)
            .await
            .err()
            .ok_or("unproved idle inventory allowed retirement")?;
        assert!(error.to_string().contains(expected), "{error}");
        server.finish()?;
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_status_read_preserves_numeric_identity_and_schema() -> Check {
    let profile = Profile::new()?;
    for prefix in ["grapt", "secode"] {
        let value = json!({
            "schema": format!("{prefix}.cli.service-status.v1"),
            "outcome": "ready",
            "serviceInstance": "instance",
            "generation": 7,
            "pid": 42
        });
        let server = Server::new(vec![Response::ok("/status", value.clone())])?;
        let control = Control::open(&profile.0, &server.address)?;
        let read = control.read(&["status"], &deadline()?).await?;
        assert_eq!(read, value);
        assert_eq!(read["generation"].as_u64(), Some(7));
        assert_eq!(read["pid"].as_u64(), Some(42));
        server.finish()?;
    }
    Ok(())
}

#[tokio::test]
async fn an_http_success_with_multiple_values_is_not_a_complete_status_receipt() -> Check {
    let profile = Profile::new()?;
    let server = Server::new(vec![Response::raw(
        "/status",
        "200 OK",
        "[1]\n{\"outcome\":\"ready\"}\n".into(),
    )])?;
    let control = Control::open(&profile.0, &server.address)?;
    assert!(control.read(&["status"], &deadline()?).await.is_err());
    server.finish()?;
    Ok(())
}

#[test]
fn missing_and_malformed_credentials_refuse_before_any_request() -> Check {
    let profile = Profile::new()?;
    let origin = "http://127.0.0.1:12345";
    fs::remove_file(profile.0.join("basic.credential"))?;
    assert!(Control::open(&profile.0, origin).is_err());
    for bytes in [
        &b""[..],
        &b"missing-delimiter"[..],
        &b":missing-user"[..],
        &b"missing-secret:"[..],
        &b"fixture:two\nlines"[..],
        &[0xff, b':', b'x'],
    ] {
        profile.set_credential(bytes)?;
        assert!(Control::open(&profile.0, origin).is_err());
    }
    let too_long = format!("fixture:{}", "x".repeat(512));
    profile.set_credential(too_long.as_bytes())?;
    assert!(Control::open(&profile.0, origin).is_err());
    profile.set_credential(CREDENTIAL)?;
    assert!(Control::open(&profile.0, origin).is_ok());
    Ok(())
}

#[tokio::test]
async fn bounded_http_error_preserves_provider_refusal_and_redacts_credential() -> Check {
    let profile = Profile::new()?;
    let server = Server::new(vec![Response::raw(
        "/api/health",
        "403 Forbidden",
        json!({"message":"synthetic was refused; session still live"}).to_string(),
    )])?;
    let control = Control::open(&profile.0, &server.address)?;
    let error = control
        .require_unprovisioned_idle(&deadline()?)
        .await
        .err()
        .ok_or("HTTP refusal was accepted")?
        .to_string();
    assert!(error.contains("HTTP 403"));
    assert!(error.contains("session still live"));
    assert!(error.contains("[credential]"));
    assert!(!error.contains("synthetic"));
    server.finish()?;
    Ok(())
}

#[tokio::test]
async fn oversized_http_error_cannot_supply_a_truncated_provider_receipt() -> Check {
    let profile = Profile::new()?;
    let server = Server::new(vec![Response::raw(
        "/api/health",
        "503 Service Unavailable",
        json!({"reason": "x".repeat(65536)}).to_string(),
    )])?;
    let control = Control::open(&profile.0, &server.address)?;
    let error = control
        .require_unprovisioned_idle(&deadline()?)
        .await
        .err()
        .ok_or("oversized error was accepted")?;
    assert!(error.to_string().contains("65536-byte bound"));
    server.finish()?;
    Ok(())
}

#[tokio::test]
async fn redirects_do_not_turn_an_unqualified_status_origin_into_success() -> Check {
    let profile = Profile::new()?;
    let target = TcpListener::bind(("127.0.0.1", 0))?;
    let target_url = format!("http://{}/api/health", target.local_addr()?);
    target.set_nonblocking(true)?;
    let stop_target = Arc::new(AtomicBool::new(false));
    let target_hits = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::clone(&stop_target);
    let hits_flag = Arc::clone(&target_hits);
    let target_thread = std::thread::spawn(move || -> io::Result<()> {
        let healthy = json!({"schema": "grapt.api.health.v1", "ok": true}).to_string();
        while !stop_flag.load(Ordering::Acquire) {
            match target.accept() {
                Ok((mut stream, _)) => {
                    hits_flag.fetch_add(1, Ordering::AcqRel);
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        healthy.len(),
                        healthy
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    });
    let server = Server::new(vec![Response {
        route: "/api/health",
        status: "307 Temporary Redirect",
        body: json!({"reason": "status moved unexpectedly"}).to_string(),
        location: Some(target_url),
    }])?;
    let control = Control::open(&profile.0, &server.address)?;
    let error = control
        .require_unprovisioned_idle(&deadline()?)
        .await
        .err()
        .ok_or("redirect was treated as health proof")?;
    assert!(error.to_string().contains("307"));
    server.finish()?;
    stop_target.store(true, Ordering::Release);
    target_thread
        .join()
        .map_err(|_| "redirect destination panicked")??;
    assert_eq!(target_hits.load(Ordering::Acquire), 0);
    Ok(())
}

#[test]
fn authenticated_control_requires_a_bare_origin() -> Check {
    let profile = Profile::new()?;
    for endpoint in [
        "https://127.0.0.1:12345",
        "http://127.0.0.1:12345/api",
        "http://127.0.0.1:12345?route=health",
        "http://127.0.0.1:12345#fragment",
        "http://fixture:synthetic@127.0.0.1:12345",
        "http://127.0.0.1:0",
        "http://localhost:12345",
    ] {
        assert!(Control::open(&profile.0, endpoint).is_err());
    }
    for endpoint in ["http://127.0.0.1:12345", "http://[::1]:12345/"] {
        assert!(Control::open(&profile.0, endpoint).is_ok());
    }
    Ok(())
}
