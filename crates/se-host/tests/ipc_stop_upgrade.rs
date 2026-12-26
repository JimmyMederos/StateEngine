#![cfg(feature = "listener")]
#[path = "support/ipc_fixture.rs"]
mod fixture;
use fixture::*;
use se_host::{
    client::{BlockingIpcClient, endpoint, lease::ClientCredential},
    *,
};
use std::{
    fs,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

#[test]
#[ignore = "owned copied-image server, run only by the upgrade consumer"]
fn ipc_upgrade_server_fixture() -> Check {
    let root = std::env::var_os("SE_IPC_UPGRADE_JUDGE_HOME").ok_or("fixture admission absent")?;
    let record_path = std::path::Path::new(&root).join("endpoint");
    #[cfg(target_os = "linux")]
    if std::env::var_os("SE_IPC_CRASH_FIXTURE").is_some() {
        let mut record = Home::new()?.record()?;
        let path = record_path.with_extension("sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        record.address = IpcEndpoint::UnixSocket(se_types::NativePath::from_local(path)?);
        fs::write(
            record_path.with_extension("pending"),
            endpoint::encode_endpoint(&record)?.as_bytes(),
        )?;
        fs::rename(record_path.with_extension("pending"), &record_path)?;
        let (mut socket, _) = listener.accept()?;
        std::io::Read::read_exact(&mut socket, &mut [0])?;
        return Ok(());
    }
    let home = Home::new()?;
    let (rt, mut server, record) = listener(&home)?;
    fs::write(
        record_path.with_extension("pending"),
        endpoint::encode_endpoint(&record)?.as_bytes(),
    )?;
    fs::rename(record_path.with_extension("pending"), &record_path)?;
    let outcome = rt.block_on(async {
        // Operation verification must fail before sending its hello after the
        // running image was moved and replaced; it cannot gain stop's exemption.
        let first = tokio::time::timeout(
            Duration::from_secs(10),
            server.accept(Arc::new(AtomicBool::new(false))),
        )
        .await??;
        assert!(
            first.handshake().await.is_err(),
            "upgraded operation image was admitted"
        );
        let mut stop = tokio::time::timeout(
            Duration::from_secs(10),
            server.accept(Arc::new(AtomicBool::new(false))),
        )
        .await??
        .handshake()
        .await?;
        assert!(matches!(stop.input(), HandshakeInput::Stop(_)));
        stop.verify_owner_mac(&secret(1)?)?;
        stop.refuse(refusal()?).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    });
    server.close()?;
    outcome
}

fn copied_server(
    home: &Home,
    crash: bool,
) -> Result<(std::process::Child, EndpointRecord, std::path::PathBuf), Box<dyn std::error::Error>> {
    let image = home.0.join(if cfg!(windows) {
        "installed-host.exe"
    } else {
        "installed-host"
    });
    fs::copy(std::env::current_exe()?, &image)?;
    let mut command = Command::new(&image);
    if crash {
        command.env("SE_IPC_CRASH_FIXTURE", "1");
    }
    let child = command
        .args([
            "--exact",
            "ipc_upgrade_server_fixture",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("SE_IPC_UPGRADE_JUDGE_HOME", home.0.to_path_buf())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_executable()?;
    let mut child = child;
    let deadline = Instant::now() + Duration::from_secs(10);
    let path = home.0.join("endpoint");
    while !path.try_exists()? {
        if child.try_wait()?.is_some() || Instant::now() >= deadline {
            let output = child.wait_with_output()?;
            return Err(format!(
                "copied server failed before endpoint: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let record = endpoint::decode_endpoint(&fs::read(&path)?)?;
    assert_eq!(record.epoch.owner.fields().pid.get(), child.id());
    Ok((child, record, image))
}

#[cfg(target_os = "linux")]
#[test]
fn an_unreaped_server_is_unavailable_for_both_operation_and_stop() -> Check {
    use std::os::{fd::AsFd, unix::net::UnixStream};
    let home = Home::new()?;
    let (mut child, record, _) = copied_server(&home, true)?;
    let IpcEndpoint::UnixSocket(path) = &record.address else {
        return Err("expected a Unix socket".into());
    };
    let socket = UnixStream::connect(path.to_local()?)?;
    let owner = &record.epoch.owner;
    let limit = bound(Duration::from_secs(5));
    child.kill()?;
    // Keep the child unreaped until both proofs have inspected the same PID.
    let proof = (|| -> Check {
        loop {
            limit.remaining()?;
            if matches!(
                se_proc::read_process_until(
                    owner.fields().machine.clone(),
                    se_proc::ProcessId(child.id()),
                    limit.deadline
                )
                .map_err(|e| format!("{e:?}"))?,
                se_proc::ProcessRead::ExitedRecord { .. }
            ) {
                break;
            }
            std::thread::yield_now();
        }
        let refusal = se_proc::native_ipc::verify_ipc_stop_server(socket.as_fd(), owner, &limit)
            .err()
            .ok_or("stop accepted an unreaped server")?;
        assert_eq!(
            refusal.code,
            se_proc::native_ipc::IpcNativeErrorCode::PeerChanged
        );
        let error = NativeIpcPlatform
            .verify_server_bounded(socket.as_fd(), &record, &limit)
            .err()
            .ok_or("an exited peer was admitted")?;
        if error.code() != se_types::Code::IpcUnavailable {
            return Err(format!("expected endpoint recovery, got {error}").into());
        }
        Ok(())
    })();
    child.wait()?;
    proof
}

#[test]
fn stop_keeps_exact_process_proof_across_real_executable_replacement() -> Check {
    let home = Home::new()?;
    let (child, record, image) = copied_server(&home, false)?;
    fs::rename(&image, image.with_extension("previous"))?;
    fs::write(
        &image,
        b"a replacement image cannot inherit the old host's operation proof\n",
    )?;
    let operation = BlockingIpcClient::connect_authenticated(
        &record,
        ClientCredential::Machine(secret(1)?),
        nonzero(4096)?,
        &options(Duration::from_secs(5)),
    );
    let operation_refusal = operation
        .err()
        .map(|error| (error.code(), error.to_string()));
    let stop = BlockingIpcClient::stop(
        &record,
        &secret(1)?,
        se_types::IdempotencyKey::new("upgrade-stop-fixture")?,
        se_types::UnixMicros::new(1_800_000_000_000_000)?,
        &options(Duration::from_secs(5)),
    );
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "copied-image server failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let (code, refusal) =
        operation_refusal.ok_or("operation proof lost its image binding during upgrade")?;
    // The host an upgrade left running is named, with the way out: stop it.
    assert_eq!(code, se_types::Code::RuntimeIncompatible, "{refusal}");
    assert!(refusal.contains("se down"), "no recovery named: {refusal}");
    assert!(
        matches!(stop?.outcome, endpoint::RuntimeStopOutcome::Refused { .. }),
        "authenticated stop did not reach the typed runtime refusal"
    );
    assert_eq!(
        fs::read(&image)?,
        b"a replacement image cannot inherit the old host's operation proof\n"
    );
    Ok(())
}

#[path = "../../test-support/executable.rs"]
mod executable;
use executable::ExecutableCommand;
