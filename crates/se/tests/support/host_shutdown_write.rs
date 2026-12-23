use crate::*;
use se_host::client::{BlockingIpcClient, lease::ClientCredential};
use std::{future::Future, task::Poll};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const WRITE_KEY: &str = "write-admitted-before-stop";

/// Protects: the real supervisor must deliver an admitted write's committed
/// receipt (or typed committed-unavailable reply) before retiring its transport.
pub fn check() -> Check {
    run(false)
}

/// The same native consumer and readback assertions pass when the write replies
/// before stop, independently checking the regression's success path on base.
pub fn control() -> Check {
    run(true)
}

type WriteReply = se_types::Result<se_host::OperationOutput>;

struct IdleClient {
    close: std::sync::mpsc::SyncSender<()>,
    handle: std::thread::JoinHandle<Result<(), String>>,
    connected: tokio::sync::oneshot::Receiver<()>,
}

struct WriteClient {
    send: std::sync::mpsc::SyncSender<()>,
    handle: std::thread::JoinHandle<()>,
    connected: tokio::sync::oneshot::Receiver<()>,
    reply: tokio::sync::oneshot::Receiver<WriteReply>,
}

fn spawn_idle_client(
    endpoint: se_host::EndpointRecord,
    credential: &Secret,
) -> Result<IdleClient, Box<dyn std::error::Error>> {
    let (idle_ready, idle_connected) = tokio::sync::oneshot::channel();
    let (close_idle, idle_closed) = std::sync::mpsc::sync_channel(1);
    let idle_credential = copy_secret(credential)?;
    let idle = std::thread::spawn(move || -> Result<(), String> {
        let client = BlockingIpcClient::connect_authenticated(
            &endpoint,
            ClientCredential::Machine(idle_credential),
            NonZeroU32::new(1024 * 1024).ok_or("reply budget")?,
            &options(),
        )
        .map_err(|e| e.to_string())?;
        idle_ready.send(()).map_err(|_| "idle readiness closed")?;
        idle_closed
            .recv_timeout(Duration::from_secs(20))
            .map_err(|e| e.to_string())?;
        drop(client);
        Ok(())
    });
    Ok(IdleClient {
        close: close_idle,
        handle: idle,
        connected: idle_connected,
    })
}

fn spawn_write_client(
    f: &Fixture,
    endpoint: se_host::EndpointRecord,
    session_credential: &Secret,
    generation: se_types::Generation,
) -> Result<WriteClient, Box<dyn std::error::Error>> {
    let (ready, connected) = tokio::sync::oneshot::channel();
    let (send, sending) = std::sync::mpsc::sync_channel(1);
    let (replied, reply) = tokio::sync::oneshot::channel();
    let write_credential = copy_secret(session_credential)?;
    let call = ipc::operation(
        se_core::ops::AnyOp::MessageSend(se_core::ops::MessageSend {
            quiet: false,
            to: Some(f.b.as_str().into()),
            body: "committed while shutdown owns the reply".into(),
            kind: Default::default(),
            refs: vec![],
            reply_to: None,
            supersedes: None,
            work: None,
            idempotency_key: key(WRITE_KEY)?,
        }),
        &se_core::ops::CliSelections {
            project: Some(f.project.clone()),
            ..Default::default()
        },
        generation,
    )?;
    let writer = std::thread::spawn(move || {
        let result = (|| -> WriteReply {
            let mut client = BlockingIpcClient::connect_authenticated(
                &endpoint,
                ClientCredential::Session(write_credential),
                positive(1024 * 1024)
                    .map_err(|e| se_core::scope::unreadable("reply budget", &e.to_string()))?,
                &options(),
            )?;
            ready
                .send(())
                .map_err(|_| se_core::scope::unreadable("judge", "readiness receiver closed"))?;
            sending
                .recv_timeout(Duration::from_secs(10))
                .map_err(|e| se_core::scope::unreadable("judge", &e.to_string()))?;
            client.exchange(call, &options())
        })();
        let _ = replied.send(result);
    });
    Ok(WriteClient {
        send,
        handle: writer,
        connected,
        reply,
    })
}

async fn wait_for_admission_fence(
    f: &Fixture,
    router: &se_host::HostedRouter,
    generation: se_types::Generation,
    until: &se_host::client::lease::Deadline,
) -> Check {
    // Observe the real admission fence with a harmless metadata read. It
    // refuses synchronously after fencing; dropped queued reads have no
    // effects. Release SQLite immediately after observing the actual fence.
    loop {
        until.remaining()?;
        let mut probe = std::pin::pin!(router.execute_call(
            se_host::RoutedCall::Deferred {
                admitted: Box::new(se_host::HostedCall {
                    remote_credential: None,
                    input: se_host::HostedInput::Operation(Box::new(
                        se_core::ops::AnyOp::MetaVersion(se_core::ops::MetaVersion {})
                    )),
                    kernel: se_core::dispatch::Kernel::new(se_core::dispatch::CallFacts {
                        event: fixture::event()?,
                        message: fixture::message()?,
                        agent: fixture::agent()?,
                        profile_event: fixture::event()?,
                        notification_event: fixture::event()?,
                        notification_message: fixture::message()?,
                        occurred_at_us: 1_700_000_000_000_000,
                        door: Door::Cli,
                    })?,
                    admission: Admission {
                        generation: generation.get(),
                        ..f.owner_project()
                    },
                    terminal: se_core::admission::HumanTerminal::Refused {
                        reason: "metadata read".into()
                    },
                    selections: None,
                }),
                hook: None,
            },
            until
        ));
        if let Poll::Ready(Err(error)) =
            std::future::poll_fn(|cx| Poll::Ready(probe.as_mut().poll(cx))).await
        {
            assert!(
                error.to_string().contains("host admission"),
                "unexpected fence probe: {error}"
            );
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn verify_post_shutdown_write(
    f: &Fixture,
    committed: &se_store::CommitReceipt,
    write_reply: WriteReply,
    serial: bool,
) -> Check {
    // Check the final state from a newly opened outside reader after close.
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    let receipt = present(snapshot.operation_receipt(Actor::Agent(f.a.clone()), key(WRITE_KEY)?)?)?;
    assert_eq!(
        receipt.events, committed.events,
        "shutdown changed the original write identity"
    );
    let event = present(snapshot.event(receipt.primary_event.clone())?)?;
    assert!(
        matches!(event.body, EventBody::MessageSent { body: StoredText::Present(ref body), .. }
        if body == "committed while shutdown owns the reply")
    );
    snapshot.close()?;
    drop(reader);
    drop(Lease::acquire(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
    )?);
    if serial {
        assert!(
            write_reply.is_ok(),
            "serial control lost its normal receipt: {:?}",
            write_reply.as_ref().err()
        );
    }
    match write_reply {
        Ok(output) => {
            assert_eq!(output.value["state"], "committed");
            assert_eq!(output.value["idempotency_key"], WRITE_KEY);
            assert_eq!(
                output.value["event_id"],
                serde_json::to_value(&receipt.primary_event)?
            );
        }
        Err(error) => {
            assert_eq!(
                error.code().as_str(),
                "committed-response-unavailable",
                "shutdown lost a known committed write's reply: {error}"
            );
            let detail = serde_json::to_value(error.body.detail())?;
            assert_eq!(detail["detail"]["operation"], "message.send");
            assert_eq!(detail["detail"]["key"], WRITE_KEY);
            assert_eq!(
                detail["detail"]["committed_events"],
                serde_json::to_value(&receipt.events)?
            );
        }
    }
    Ok(())
}

fn prepare_write_session(f: &Fixture) -> Result<Secret, Box<dyn std::error::Error>> {
    let (mut direct, lease) = f.direct()?;
    let session = SessionId::from_parts(1_700_000_000_000 + fixture::serial(), [82; 10])?;
    let conversation = ProviderSessionId::new("shutdown-write-session")?;
    let session_credential = secret()?;
    let transcript = f.home.join("provider.jsonl");
    std::fs::write(&transcript, b"")?;
    let pin = se_proc::NativeSourcePin::open(&transcript)?.ok_or("session source absent")?;
    prepare_session(
        f,
        &mut direct,
        &lease,
        SessionSetup {
            session: &session,
            conversation: &conversation,
            source: record(83)?,
            pin: &pin,
            credential: &session_credential,
        },
    )?;
    drop((direct, lease));
    Ok(session_credential)
}

fn spawn_stop_client(
    endpoint: se_host::EndpointRecord,
    credential: &Secret,
) -> Result<
    std::thread::JoinHandle<Result<se_host::client::endpoint::RuntimeStopReply, String>>,
    Box<dyn std::error::Error>,
> {
    let stop_credential = copy_secret(credential)?;
    Ok(std::thread::spawn(move || -> Result<_, String> {
        let until = se_types::UnixMicros::new(
            (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_micros()
                + 10_000_000) as u64,
        )
        .map_err(|e| e.to_string())?;
        BlockingIpcClient::stop(
            &endpoint,
            &stop_credential,
            key("stop-with-admitted-write").map_err(|e| e.to_string())?,
            until,
            &options(),
        )
        .map_err(|e| e.to_string())
    }))
}

async fn wait_for_committed_receipt(
    f: &Fixture,
    until: &se_host::client::lease::Deadline,
) -> Result<se_store::CommitReceipt, Box<dyn std::error::Error>> {
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    loop {
        until.remaining()?;
        let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
        let receipt = snapshot.operation_receipt(Actor::Agent(f.a.clone()), key(WRITE_KEY)?)?;
        snapshot.close()?;
        match receipt {
            Read::Present { value } => return Ok(value),
            Read::Absent { .. } => tokio::time::sleep(Duration::from_millis(1)).await,
            other => return Err(format!("outside receipt unreadable: {other:?}").into()),
        }
    }
}

fn run(serial: bool) -> Check {
    let f = std::mem::ManuallyDrop::new(Fixture::new()?);
    println!("shutdown_write fixture={}", f.home.display());
    let session_credential = prepare_write_session(&f)?;
    let machine = route::identity::ensure_machine_identity(&f.options.state_directory)?;
    let credential = secret()?;
    publish(&f, "credential", credential.expose())?;
    let engine = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    engine.block_on(async {
        let mut runtime = se_host::HostedRuntime::prepare(
            se_host::initialize_host_process()?,
            start_options(&f, epoch(machine)?)?,
            engine.handle().clone(),
            &bound()?,
        )
        .await?;
        runtime.configure(se_config::config_policy::ConfigFile::default())?;
        let listener = runtime.listen(engine.handle().clone(), &bound()?).await?;
        let endpoint = listener.endpoint().clone();
        let generation = runtime.generation();
        let router = runtime.router()?;
        let slots = runtime.blocking_pool().foreground_admission();
        let idle_capacity = u32::try_from(slots.available_permits())?;
        assert!(idle_capacity > 0, "capture an idle foreground pool");
        let server = tokio::spawn(runtime.serve(listener));
        let idle = spawn_idle_client(endpoint.clone(), &credential)?;
        tokio::time::timeout(Duration::from_secs(10), idle.connected).await??;
        let mut writer = spawn_write_client(&f, endpoint.clone(), &session_credential, generation)?;
        tokio::time::timeout(Duration::from_secs(10), writer.connected).await??;
        let mut held = slots.clone().acquire_many_owned(idle_capacity).await?;
        let idle_count = Arc::strong_count(&slots);
        println!("shutdown_write idle foreground refs={idle_count}");
        writer.send.send(())?;
        // Step the actual FIFO foreground resource through native call admission,
        // planning, and submission. No executor/store/clock is substituted.
        queued(&slots, idle_count + 1, "native admission").await?;
        held = pass(&slots, held).await?;
        queued(&slots, idle_count + 2, "planning").await?;
        held = pass(&slots, held).await?;
        queued(&slots, idle_count + 2, "submission").await?;
        // An actual competing SQLite writer delays this accepted transaction
        // while the stop traverses both native proof and owner authentication.
        let competing = if serial {
            None
        } else {
            let database = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
            database.execute_batch("BEGIN IMMEDIATE")?;
            Some(database)
        };
        held = pass(&slots, held).await?;
        drop(held);
        let serial_reply = if serial {
            Some(tokio::time::timeout(Duration::from_secs(10), &mut writer.reply).await??)
        } else {
            None
        };
        let stopper = spawn_stop_client(endpoint, &credential)?;
        let until = bound()?;
        wait_for_admission_fence(&f, &router, generation, &until).await?;
        drop(router);
        if let Some(database) = competing {
            database.execute_batch("ROLLBACK")?;
            drop(database);
        }
        let committed = wait_for_committed_receipt(&f, &until).await?;
        let exit = tokio::time::timeout(Duration::from_secs(12), server).await??;
        assert!(
            exit.stop.is_some(),
            "supervisor lost the authenticated stop"
        );
        let outcome = exit.finish(&bound()?).await;
        writer.handle.join().map_err(|_| "write client panicked")?;
        let write_reply = match serial_reply {
            Some(value) => value,
            None => writer.reply.await?,
        };
        let stop_reply = stopper.join().map_err(|_| "stop client panicked")??;
        idle.close.send(())?;
        idle.handle.join().map_err(|_| "idle client panicked")??;
        assert!(matches!(
            stop_reply.outcome,
            se_host::client::endpoint::RuntimeStopOutcome::Facts { .. }
        ));
        assert!(
            outcome.transport_closed && outcome.endpoint_retired,
            "shutdown retained transport/endpoint: {:?}",
            outcome.pending
        );
        drop(outcome);
        verify_post_shutdown_write(&f, &committed, write_reply, serial)
    })?;
    drop(std::mem::ManuallyDrop::into_inner(f));
    println!(
        "PASS shutdown_write_reply serial={serial}: native admitted write delivered its committed identity before transport retirement with an idle peer; outside SQLite readback and lease reacquisition verified"
    );
    Ok(())
}

async fn queued(slots: &Arc<Semaphore>, minimum: usize, stage: &str) -> Check {
    let deadline = bound()?;
    while Arc::strong_count(slots) < minimum {
        deadline.remaining().map_err(|error| {
            format!(
                "{stage}: expected foreground refs >= {minimum}, observed {}: {error}",
                Arc::strong_count(slots)
            )
        })?;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    println!(
        "shutdown_write queued {stage}: refs={} minimum={minimum}",
        Arc::strong_count(slots)
    );
    Ok(())
}

async fn pass(
    slots: &Arc<Semaphore>,
    held: OwnedSemaphorePermit,
) -> Result<OwnedSemaphorePermit, Box<dyn std::error::Error>> {
    // Queue the complete held capacity behind the next real FIFO job, so a
    // second available slot cannot let a later stage bypass this control.
    let capacity = u32::try_from(held.num_permits())?;
    let mut next = std::pin::pin!(slots.clone().acquire_many_owned(capacity));
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx)))
            .await
            .is_pending(),
        "foreground FIFO permit was not held"
    );
    drop(held);
    Ok(tokio::time::timeout(Duration::from_secs(10), next).await??)
}
