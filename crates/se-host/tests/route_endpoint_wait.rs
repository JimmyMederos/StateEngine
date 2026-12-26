#![cfg(feature = "listener")]
use se_host::{
    EndpointRoute, IpcEndpoint, client::endpoint, route_endpoint, route_endpoint_within,
};
use se_types::{Code, ErrorCommitted};
use std::{
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[path = "support/ipc_fixture.rs"]
mod fixture;
use fixture::{Check, Home};

fn create_protected_file(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let staged = path.with_extension("staged");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    fs::write(&staged, bytes)?;
    fs::rename(&staged, path)?;
    Ok(())
}

fn create_lock_file(dir: &Path) -> Result<fs::File, Box<dyn std::error::Error>> {
    let path = dir.join("runtime.lock");
    create_protected_file(&path, b"")?;
    Ok(fs::OpenOptions::new().read(true).write(true).open(&path)?)
}

fn expected_for(record: &se_host::EndpointRecord) -> Option<&IpcEndpoint> {
    if cfg!(unix) {
        Some(&record.address)
    } else {
        None
    }
}

#[test]
fn route_endpoint_waits_for_transient_lock_and_starts() -> Check {
    let home = Home::new()?;
    let record = home.record()?;
    let lock = create_lock_file(&home.0)?;
    lock.try_lock()?;
    let holder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        drop(lock);
    });
    let route = route_endpoint(&home.0, expected_for(&record))?;
    holder.join().map_err(|_| "lock holder panicked")?;
    assert!(matches!(route, EndpointRoute::Start { recovery: None }));
    Ok(())
}

#[test]
fn route_endpoint_returns_live_promptly_when_endpoint_appears() -> Check {
    let home = Home::new()?;
    let record = home.record()?;
    let encoded = endpoint::encode_endpoint(&record)?;
    let lock = create_lock_file(&home.0)?;
    lock.try_lock()?;
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = Arc::clone(&done);
    let endpoint_path = home.0.join("endpoint.json");
    let holder = std::thread::spawn(move || -> Result<(), String> {
        std::thread::sleep(Duration::from_millis(80));
        create_protected_file(&endpoint_path, encoded.as_bytes()).map_err(|e| e.to_string())?;
        let limit = Instant::now() + Duration::from_secs(5);
        while !done_bg.load(Ordering::Acquire) && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(lock);
        Ok(())
    });

    let started = Instant::now();
    let route = route_endpoint_within(&home.0, expected_for(&record), Duration::from_secs(5))?;
    let elapsed = started.elapsed();
    done.store(true, Ordering::Release);
    holder.join().map_err(|_| "lock holder panicked")??;

    let EndpointRoute::Live(observed) = route else {
        return Err("expected EndpointRoute::Live once endpoint.json appeared".into());
    };
    assert_eq!(observed, record);
    assert!(
        elapsed < Duration::from_secs(3),
        "route_endpoint_within waited too long after endpoint appeared: {elapsed:?}"
    );
    Ok(())
}

#[test]
fn route_endpoint_within_timeout_reports_uncommitted_state_conflict() -> Check {
    let home = Home::new()?;
    let record = home.record()?;
    let lock = create_lock_file(&home.0)?;
    lock.try_lock()?;

    let err = route_endpoint_within(&home.0, expected_for(&record), Duration::from_millis(60))
        .err()
        .ok_or("expected busy StateConflict while lock held past wait")?;
    drop(lock);

    assert_eq!(err.code(), Code::StateConflict);
    assert_eq!(err.committed(), ErrorCommitted::No);
    Ok(())
}

#[cfg(unix)]
#[test]
fn route_endpoint_within_mismatched_endpoint_refuses_immediately_uncommitted() -> Check {
    let home = Home::new()?;
    let record = home.record()?;
    let encoded = endpoint::encode_endpoint(&record)?;
    let lock = create_lock_file(&home.0)?;
    lock.try_lock()?;
    create_protected_file(&home.0.join("endpoint.json"), encoded.as_bytes())?;

    let other =
        IpcEndpoint::UnixSocket(se_types::NativePath::from_local(home.0.join("other.sock"))?);
    let started = Instant::now();
    let err = route_endpoint_within(&home.0, Some(&other), Duration::from_secs(5))
        .err()
        .ok_or("expected mismatch StateConflict")?;
    let elapsed = started.elapsed();
    drop(lock);

    assert_eq!(err.code(), Code::StateConflict);
    assert_eq!(err.committed(), ErrorCommitted::No);
    assert!(
        elapsed < Duration::from_secs(2),
        "mismatched endpoint should fail immediately, waited {elapsed:?}"
    );
    Ok(())
}
