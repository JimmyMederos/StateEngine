//! Real loopback consumers protect credential routing and complete response reads.
#![cfg(feature = "listener")]
#[path = "../../test-support/directory.rs"]
mod cleanup_directory;
#[cfg(unix)]
use se_host::grapt_process::Images;
use se_host::{
    client::{ClientOptions, lease::Deadline},
    grapt_process::Control,
};
#[cfg(unix)]
use std::fs;
use std::{
    error::Error,
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
type Check = Result<(), Box<dyn Error + Send + Sync>>;
struct Profile(cleanup_directory::PrivateDirectory);
impl Profile {
    fn new() -> Result<Self, Box<dyn Error + Send + Sync>> {
        let p = cleanup_directory::private_case_directory().map_err(|error| error.to_string())?;
        let profile = p.join("profile");
        #[cfg(unix)]
        drop(se_proc::NativeStateFiles::create(&profile)?);
        #[cfg(windows)]
        create_private_profile(&profile)?;
        // The provider owns this root; its Windows layout excludes SYSTEM.
        let files = se_proc::NativeProfileFiles::open(&profile)?;
        let mut stage = files.create_staging(&profile)?;
        stage.file.write_all(b"review:synthetic-secret\n")?;
        drop(stage.file);
        files.publish_no_replace(&stage.path, &profile.join("basic.credential"))?;
        Ok(Self(p.cleanup_on_drop()))
    }
    fn control(&self, endpoint: &str) -> se_types::Result<Control> {
        Control::open(&self.0.join("profile"), endpoint)
    }
}
#[cfg(windows)]
fn create_private_profile(path: &std::path::Path) -> Check {
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(
            r#"$ErrorActionPreference = 'Stop'
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true, $false)
$rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
    $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
$acl.AddAccessRule($rule)
[System.IO.Directory]::CreateDirectory($env:SE_TEST_PROFILE_PATH, $acl) | Out-Null
"#,
        )
        .env("SE_TEST_PROFILE_PATH", path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "private profile creation failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}
fn deadline(ms: u64) -> se_types::Result<Deadline> {
    Deadline::from_options(&ClientOptions {
        expected_generation: None,
        timeout: Duration::from_millis(ms),
        cancelled: Arc::new(AtomicBool::new(false)),
    })
}
type Server = (
    String,
    std::thread::JoinHandle<Result<String, std::io::Error>>,
);
fn serve(response: Vec<u8>) -> Result<Server, std::io::Error> {
    let l = TcpListener::bind("127.0.0.1:0")?;
    let origin = format!("http://{}/", l.local_addr()?);
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept()?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut request = Vec::new();
        let mut b = [0; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if s.read(&mut b)? == 0 {
                break;
            }
            request.push(b[0]);
            if request.len() > 16384 {
                return Err(std::io::Error::other("request bound"));
            }
        }
        let _ = s.write_all(&response);
        Ok(String::from_utf8_lossy(&request).into_owned())
    });
    Ok((origin, t))
}
#[test]
fn refuse_credential_routing_suffixes_and_non_loopback_origins() -> Check {
    let p = Profile::new()?;
    for url in [
        "https://127.0.0.1:9/",
        "http://192.0.2.1:9/",
        "http://localhost:9/",
        "http://review:secret@127.0.0.1:9/",
        "http://127.0.0.1:9/api/",
        "http://127.0.0.1:9/?route=x",
        "http://127.0.0.1:9/#x",
    ] {
        assert!(p.control(url).is_err(), "accepted {url}");
    }
    Ok(())
}
#[tokio::test]
async fn exact_loopback_request_uses_private_basic_credential() -> Check {
    let p = Profile::new()?;
    let (origin, t) = serve(
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}".to_vec(),
    )?;
    let result = p
        .control(&origin)?
        .read(&["api", "health"], &deadline(3000)?)
        .await;
    let request = t.join().map_err(|_| "server panicked")??;
    assert!(result?["ok"].as_bool() == Some(true));
    assert!(request.starts_with("GET /api/health HTTP/1.1\r\n"));
    assert!(
        request
            .to_ascii_lowercase()
            .contains("authorization: basic cmv2awv3onn5bnrozxrpyy1zzwnyzxq=")
    );
    Ok(())
}
#[tokio::test]
async fn redirect_never_forwards_private_credential() -> Check {
    let p = Profile::new()?;
    let target = TcpListener::bind("127.0.0.1:0")?;
    target.set_nonblocking(true)?;
    let response = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{}/steal\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        target.local_addr()?
    );
    let (origin, t) = serve(response.into_bytes())?;
    let result = p
        .control(&origin)?
        .read(&["api", "health"], &deadline(3000)?)
        .await;
    t.join().map_err(|_| "server panicked")??;
    assert!(result.is_err(), "redirect became success");
    assert!(
        matches!(target.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock),
        "credential route followed redirect"
    );
    Ok(())
}
#[tokio::test]
async fn truncated_and_oversized_success_responses_refuse() -> Check {
    let p = Profile::new()?;
    let oversized = 8 * 1024 * 1024 + 1;
    let mut large =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {oversized}\r\nConnection: close\r\n\r\n")
            .into_bytes();
    large.push(b'"');
    large.extend(std::iter::repeat_n(b'a', oversized - 2));
    large.push(b'"');
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"ok\":true}".to_vec(),
        large,
    ] {
        let (origin, t) = serve(response)?;
        let result = p
            .control(&origin)?
            .read(&["api", "health"], &deadline(3000)?)
            .await;
        t.join().map_err(|_| "server panicked")??;
        assert!(result.is_err(), "incomplete response accepted");
    }
    Ok(())
}
#[tokio::test]
async fn authenticated_error_redacts_secret_from_public_reason() -> Check {
    let p = Profile::new()?;
    let body = r#"{"message":"synthetic-secret denied"}"#;
    let response = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (origin, t) = serve(response.into_bytes())?;
    let result = p
        .control(&origin)?
        .read(&["api", "health"], &deadline(3000)?)
        .await;
    t.join().map_err(|_| "server panicked")??;
    let error = match result {
        Err(error) => format!("{error:?}"),
        Ok(_) => panic!("refusal became success"),
    };
    assert!(
        !error.contains("synthetic-secret"),
        "secret in public error"
    );
    assert!(error.contains("[credential]"));
    Ok(())
}
#[cfg(unix)]
#[test]
fn selected_native_image_replacement_is_refused_before_reuse() -> Check {
    let p = Profile::new()?;
    let cli = p.0.join("secode");
    let server = p.0.join("secode-server");
    // Reuse a real native image that exists on every supported Unix platform.
    // A fresh copy has a new file identity even when its bytes are unchanged.
    let image = std::env::current_exe()?;
    fs::copy(&image, &cli)?;
    fs::copy(&image, &server)?;
    let mut selected = Images::open(&cli)?;
    selected.validate()?;
    let replacement = p.0.join("replacement");
    fs::copy(&image, &replacement)?;
    fs::rename(replacement, &server)?;
    assert!(selected.validate().is_err(), "replaced server image reused");
    Ok(())
}
