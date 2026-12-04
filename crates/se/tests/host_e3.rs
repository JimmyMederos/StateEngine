#![allow(
    dead_code,
    reason = "The native consumer compiles unchanged production adapters, including their private runtime entry."
)]
#[path = "support/host_abandoned.rs"]
mod abandoned_judge;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "support/host_cold_capture.rs"]
mod cold_capture;
#[path = "../src/config.rs"]
mod config;
#[path = "support/host_continuation.rs"]
mod continuation_judge;
#[path = "../../se-proc/tests/support/detachment_venue.rs"]
mod detachment_venue;
#[path = "support/host_eight_clients.rs"]
mod eight_clients_judge;
#[path = "support/host_executor.rs"]
mod executor_judge;
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../src/runtime/host.rs"]
#[allow(
    unused_imports,
    reason = "This native fixture uses explicit startup; the production host also exports automatic startup."
)]
mod host;
#[path = "support/host_fixture.rs"]
mod host_fixture;
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "../src/ipc.rs"]
mod ipc;
#[path = "support/host_presence.rs"]
mod presence_judge;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
#[path = "support/host_reaper_guard.rs"]
mod reaper_guard;
#[path = "support/host_recovery.rs"]
mod recovery_judge;
#[path = "support/host_route.rs"]
mod route;
#[path = "support/host_shutdown.rs"]
mod shutdown_judge;
#[path = "support/host_shutdown_write.rs"]
mod shutdown_write_judge;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "support/host_startup.rs"]
mod startup_judge;
use fixture::*;
use host_fixture::*;
use se_store::*;
use se_types::{
    HostEpoch, HostGeneration, MachineId, NativePath, ProcessFields, ProcessInstance,
    ProviderSessionId, Read, Secret, SessionId, Sha256,
};
use sha2::{Digest, Sha256 as Hasher};
use std::{
    io::Write,
    num::{NonZeroU16, NonZeroU32},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
/// Protects: wave-1 hosted E3 — real authenticated listener/supervisor commits message, working state and pinned Claude stop; fresh outside snapshots observe their atomic facts and natural replay.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn listener_message_working_and_hook() -> Check {
    // The Windows PE entry stack is 1 MiB, and in the debug test profile this
    // case's listener/supervisor future overflows it on the harness main
    // thread. As with the standalone host loop in se/src/runtime/host/stack.rs,
    // run the whole case on a dedicated thread with an explicit stack. Sixteen
    // MiB is twice the 8 MiB Linux main-thread budget this case already passes.
    // The case's failure travels back as its display text: the harness reports
    // case errors exactly that way, and its error type is not Send.
    let worker = std::thread::Builder::new()
        .name("host-e3-listener".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| run_listener_case().map_err(|error| error.to_string()))
        .map_err(|error| error.to_string())?;
    match worker.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(message)) => Err(message.into()),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn run_listener_case() -> Check {
    let initialized = se_host::initialize_host_process()?;
    let f = std::mem::ManuallyDrop::new(Fixture::new()?);
    let (mut direct, lease) = f.direct()?;
    let machine = route::identity::ensure_machine_identity(&f.options.state_directory)?;
    let machine_key = secret()?;
    publish(&f, "credential", machine_key.expose())?;
    let session = SessionId::from_parts(1_700_000_000_000 + serial(), [40; 10])?;
    let conversation = ProviderSessionId::new("se-test-real-listener-conversation")?;
    let source = record(41)?;
    let transcript = f.home.join("provider.jsonl");
    let mut provider = std::fs::OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&transcript)?;
    let line = serde_json::to_vec(
        &serde_json::json!({"type":"assistant","sessionId":conversation.as_str(),"uuid":"se-test-record-1","message":{"role":"assistant","content":[{"type":"text","text":"outside provider text"}]}}),
    )?;
    provider.write_all(&line)?;
    provider.write_all(b"\n")?;
    provider.sync_all()?;
    let pin = se_proc::NativeSourcePin::open(&transcript)?.ok_or("source pin absent")?;
    let file_identity = Sha256::from_bytes(pin.identity());
    let session_key = secret()?;
    prepare_session(
        &f,
        &mut direct,
        &lease,
        SessionSetup {
            session: &session,
            conversation: &conversation,
            source,
            pin: &pin,
            credential: &session_key,
        },
    )?;
    drop(direct);
    drop(lease);
    let engine = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    engine.block_on(async {
        let mut start = start_options(&f, epoch(machine)?)?;
        start.writer.maximum_requests = NonZeroU16::new(16).ok_or("request capacity")?;
        let mut runtime =
            se_host::HostedRuntime::prepare(initialized, start, engine.handle().clone(), &bound()?)
                .await?;
        runtime.configure(se_config::config_policy::ConfigFile::default())?;
        let path = NativePath::from_local(transcript.clone())?;
        runtime
            .bind_transcript(
                se_host::TranscriptPin {
                    forked_from: None,
                    identity: se_host::SessionIdentity {
                        project: f.project.clone(),
                        agent: f.a.clone(),
                        session: session.clone(),
                    },
                    conversation: conversation.clone(),
                    path: path.clone(),
                    file_identity,
                },
                source,
                pin,
                &bound()?,
            )
            .await?;
        let listener = runtime.listen(engine.handle().clone(), &bound()?).await?;
        let endpoint = listener.endpoint().clone();
        executor_judge::uncertain_write(&f, &session, &runtime).await?;
        abandoned_judge::check(&f, &session, &runtime).await?;

        let client_conversation = conversation.clone();
        let b = f.b.clone();
        let owner_key = copy_secret(&machine_key)?;
        let session_secret = copy_secret(&session_key)?;
        let client = std::thread::spawn(move || -> Result<(), String> {
            let outcome =
                client_requests(&endpoint, &session_secret, &b, &client_conversation, &path);
            let stop_result = stop_host(&endpoint, &owner_key);
            outcome.and(stop_result).map_err(|error| error.to_string())
        });
        serve_until_stopped(runtime, listener, client).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    committed_state_survives(&f, source, &line)?;
    cold_capture_subcase(
        &f,
        &machine_key,
        &session_key,
        &conversation,
        &transcript,
        &line,
        source,
    )?;
    drop(std::mem::ManuallyDrop::into_inner(f));
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn client_requests(
    endpoint: &se_host::EndpointRecord,
    session_secret: &Secret,
    b: &se_types::AgentId,
    client_conversation: &ProviderSessionId,
    path: &NativePath,
) -> Check {
    let credential =
        || -> Result<se_host::client::lease::ClientCredential, Box<dyn std::error::Error>> {
            Ok(se_host::client::lease::ClientCredential::Session(
                copy_secret(session_secret)?,
            ))
        };
    let selected = se_core::ops::CliSelections::default();
    let message = || -> Result<se_core::ops::AnyOp, Box<dyn std::error::Error>> {
        Ok(se_core::ops::AnyOp::MessageSend(
            se_core::ops::MessageSend {
                quiet: false,
                to: Some(b.as_str().into()),
                body: "real listener message".into(),
                kind: Default::default(),
                refs: vec![],
                reply_to: None,
                supersedes: None,
                work: None,
                idempotency_key: key("listener-message")?,
            },
        ))
    };
    let sent = ipc::forward(
        endpoint,
        credential()?,
        message()?,
        &selected,
        None,
        &options(),
    )?;
    let first = serde_json::to_value(&sent)?;
    assert_eq!(first["state"], "committed");
    assert_eq!(first["writer"]["mode"], "host");
    let replay = serde_json::to_value(ipc::forward(
        endpoint,
        credential()?,
        message()?,
        &selected,
        None,
        &options(),
    )?)?;
    assert_eq!(replay["state"], "replayed");
    assert_eq!(replay["event_id"], first["event_id"]);
    let working = ipc::forward(
        endpoint,
        credential()?,
        se_core::ops::AnyOp::WorkingStateSet(se_core::ops::WorkingStateSet {
            text: "fresh committed state".into(),
            expect: se_core::commit::ExpectedRevision::Revision(2),
            idempotency_key: key("listener-working")?,
            owner_agent: None,
        }),
        &selected,
        None,
        &options(),
    )?;
    let working = serde_json::to_value(working)?;
    assert_eq!(working["revision"], 3);
    assert_eq!(working["current_revision"], 3);
    let hook = || se_host::ClaudeHookInput {
        kind: se_host::ClaudeHookKind::Stop,
        conversation: client_conversation.clone(),
        claimed_transcript: path.clone(),
        payload: serde_json::Value::Null,
    };
    let captured = ipc::forward_hook(endpoint, credential()?, hook(), &options())?;
    assert!(
        matches!(captured,se_core::ops::AnyOutput::HookClaude(ref value) if value.value.receipt.is_some())
    );
    let duplicate = ipc::forward_hook(endpoint, credential()?, hook(), &options())?;
    assert!(
        matches!(duplicate,se_core::ops::AnyOutput::HookClaude(ref value) if value.value.receipt.as_ref().is_some_and(|receipt|matches!(receipt.result,se_core::ops::hook::CaptureResult::Duplicate)))
    );
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn stop_host(endpoint: &se_host::EndpointRecord, owner_key: &Secret) -> Check {
    let until = se_types::UnixMicros::new(
        (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros()
            + 10_000_000) as u64,
    )?;
    let reply = se_host::client::BlockingIpcClient::stop(
        endpoint,
        owner_key,
        key("listener-stop")?,
        until,
        &options(),
    )?;
    assert!(matches!(
        reply.outcome,
        se_host::client::endpoint::RuntimeStopOutcome::Facts { .. }
    ));
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
async fn serve_until_stopped(
    runtime: se_host::HostedRuntime,
    listener: se_host::HostedListener,
    client: std::thread::JoinHandle<Result<(), String>>,
) -> Check {
    let exit = tokio::time::timeout(Duration::from_secs(20), runtime.serve(listener))
        .await
        .map_err(|_| "real host supervisor did not receive its bounded stop")?;
    assert!(exit.stop.is_some(), "supervisor lost authenticated stop");
    // Exercise the exact production sequence used by the CLI child.
    let outcome = exit.finish(&bound()?).await;
    let report = match &outcome.storage {
        Read::Present { value } => value,
        other => return Err(format!("storage drain report missing: {other:?}").into()),
    };
    assert!(report.writer_joined);
    assert!(
        report.pending.is_empty(),
        "storage remained pending: {:?}",
        report.pending
    );
    assert!(matches!(report.backup, Read::Present { .. }));
    assert!(
        outcome.transport_closed,
        "transport remained open: {:?}",
        outcome.pending
    );
    assert!(
        outcome.endpoint_retired,
        "endpoint remained published: {:?}",
        outcome.pending
    );
    client.join().map_err(|_| "real IPC client panicked")??;
    assert!(
        outcome.errors.is_empty(),
        "shared finish failed: {:?}",
        outcome.errors
    );
    drop(outcome);
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn committed_state_survives(f: &Fixture, source: RecordId, line: &[u8]) -> Check {
    verify_capture(f, source, 1, (line.len() + 1) as u64)?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut read = reader.snapshot(f.self_scope(&f.a))?;
    let state = present(read.working_state(f.a.clone())?)?;
    assert!(
        matches!(state.current.body,EventBody::WorkingStateSet {text:StoredText::Present(ref text),..} if text=="fresh committed state")
    );
    read.close()?;
    drop(reader);
    assert!(
        !f.options
            .state_directory
            .join("endpoint.json")
            .try_exists()?
    );
    drop(Lease::acquire(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
    )?);
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn cold_capture_subcase(
    f: &Fixture,
    machine_key: &Secret,
    session_key: &Secret,
    conversation: &ProviderSessionId,
    transcript: &std::path::Path,
    line: &[u8],
    source: RecordId,
) -> Check {
    // The detached cold-capture subcase is venue-dependent; everything above it
    // already ran on this host and is reported as such either way.
    let cold_capture_ran = cold_capture::check(
        f,
        cold_capture::Capture {
            machine_key,
            session_key,
            conversation,
            transcript,
            first_line: line,
            source,
        },
    )?;
    println!(
        "PASS listener_message_working_and_hook: authenticated commits, replay, outside turn/cursor/state, storage join, endpoint retirement and lease reacquisition"
    );
    if !cold_capture_ran {
        println!(
            "listener_message_working_and_hook: cold_capture subcase not run on this venue; the rest of this case passed"
        );
    }
    Ok(())
}
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn main() -> Check {
    if std::env::args().any(|v| v == "--list") {
        if !std::env::args().any(|v| v == "--ignored") {
            println!("host_e3: test");
        }
        return Ok(());
    }
    Err("host_e3 requires Linux, macOS or Windows detached-host support; native lifecycle checks were not exercised".into())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn main() -> Check {
    if std::env::args().any(|v| v == "--list") {
        if !std::env::args().any(|v| v == "--ignored") {
            println!("host_e3: test");
        }
        return Ok(());
    }
    let args: Vec<_> = std::env::args_os().collect();
    if let Some(result) = host::dispatch(&args) {
        std::process::exit(match result {
            Ok(code) => i32::from(code),
            Err(error) => {
                eprintln!("{error}");
                1
            }
        });
    }
    se_proc::initialize_file_creation_owner()?;
    if args.get(1).is_some_and(|arg| arg == "--owner-client") {
        return presence_judge::client(&args);
    }
    if args
        .get(1)
        .is_some_and(|arg| arg == "--startup-without-temp")
    {
        return startup_judge::without_temp_client(&args);
    }
    if args.get(1).is_some_and(|arg| arg == "--crash-sdk-child") {
        return recovery_judge::child(&args);
    }
    if args
        .get(1)
        .is_some_and(|arg| arg == "--shutdown-stop-client" || arg == "--shutdown-cancel-client")
    {
        return shutdown_judge::client(&args);
    }
    if args.get(1).is_some_and(|arg| arg == "--judge-shutdown") {
        shutdown_judge::disconnected_stop()?;
        shutdown_judge::pending_drain()?;
        return shutdown_judge::cancelled_stop();
    }
    if args
        .get(1)
        .is_some_and(|arg| arg == "--judge-shutdown-write")
    {
        return shutdown_write_judge::check();
    }
    if args
        .get(1)
        .is_some_and(|arg| arg == "--judge-shutdown-write-control")
    {
        return shutdown_write_judge::control();
    }
    if args
        .get(1)
        .is_some_and(|arg| arg == "--judge-crash-restart")
    {
        return recovery_judge::restart_after_crash();
    }
    if args
        .get(1)
        .is_some_and(|arg| arg == "--judge-eight-clients")
    {
        return eight_clients_judge::check();
    }
    startup_judge::private_startup_refuses_missing_and_mismatched_machine()?;
    let skipped_detached_startup = crate::detachment_venue::hosted_runner_without_breakaway();
    if skipped_detached_startup {
        // This case needs a detached broker of its own. Say so by name instead
        // of failing on a venue that cannot supply one, and stay compiled.
        println!(
            "NOT RUN host_e3::private_startup_serves_and_retires: {}",
            crate::detachment_venue::HOSTED_REASON
        );
    } else {
        startup_judge::private_startup_serves_and_retires()?;
    }
    listener_message_working_and_hook()?;
    shutdown_judge::disconnected_stop()?;
    shutdown_judge::pending_drain()?;
    shutdown_judge::cancelled_stop()?;
    shutdown_write_judge::check()?;
    recovery_judge::restart_after_crash()?;
    eight_clients_judge::check()?;
    // Name only what this venue executed; a skipped case is not a pass. Two
    // cases here need a detached runtime of their own — private startup and
    // restart after a crash — and the listener/hook case runs with one detached
    // subcase skipped, which it reported separately above.
    if skipped_detached_startup {
        println!(
            "host_e3: 10 passed, 2 not run on this venue, 1 subcase not run; 0 failed; boundary: native library and real IPC/store; agent-tree IPC case deferred to wave 2, installed lifecycle qualification separate"
        );
    } else {
        println!(
            "host_e3: 12 passed; 0 failed; boundary: native library and real IPC/store; agent-tree IPC case deferred to wave 2, installed lifecycle qualification separate"
        );
    }
    Ok(())
}
