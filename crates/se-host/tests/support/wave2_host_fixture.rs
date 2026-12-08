#![allow(
    dead_code,
    reason = "Shared public host fixtures exercise different admission and shutdown consumers."
)]
use se_host::{
    client::{ClientOptions, lease::Deadline},
    *,
};
use se_store::*;
use se_types::{
    AgentId, HostEpoch, HostGeneration, LifecycleId, MachineId, ProcessFields, ProcessInstance,
};
use std::{
    io::Write,
    num::{NonZeroU16, NonZeroU32},
    sync::Arc,
    time::Duration,
};
#[path = "../../../se-store/tests/support/store_fixture.rs"]
pub mod fixture;
pub use fixture::*;
#[path = "../../../se-store/tests/support/wave2_control_fixture.rs"]
pub mod process;
#[path = "../../../se-store/tests/support/capture_fixture.rs"]
pub mod session;
pub fn positive(n: u32) -> Result<NonZeroU32, Box<dyn std::error::Error>> {
    NonZeroU32::new(n).ok_or_else(|| "zero limit".into())
}
pub fn options() -> ClientOptions {
    ClientOptions {
        expected_generation: None,
        timeout: Duration::from_secs(20),
        cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }
}
pub fn bound() -> Result<Deadline, Box<dyn std::error::Error>> {
    Ok(Deadline::from_options(&options())?)
}
pub fn now() -> Result<i64, Box<dyn std::error::Error>> {
    Ok(i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros(),
    )?)
}
pub fn seed(f: &Fixture) -> Check {
    let (direct, lease) = f.direct()?;
    direct.close()?;
    drop(lease);
    let files = se_proc::NativeStateFiles::open(&f.options.state_directory)?;
    let mut staged = files.create_staging(&f.options.state_directory)?;
    staged.file.write_all(&[23; 32])?;
    staged.file.sync_all()?;
    drop(staged.file);
    files.publish_no_replace(&staged.path, &f.options.state_directory.join("credential"))?;
    Ok(())
}
pub fn direct(f: &Fixture) -> Result<(SqliteDirect, Arc<Lease>), Box<dyn std::error::Error>> {
    let lease = Lease::acquire(
        &f.options.state_directory,
        LeaseMode::DirectClient,
        Some(f.store.clone()),
    )?;
    Ok((
        present(SqliteFactory::open_direct(&f.options, &*lease)?)?,
        lease,
    ))
}
pub fn credential(
    session: &se_types::SessionId,
    purpose: &str,
    secret: &str,
    expires: i64,
    activates: i64,
) -> Result<EventBody<InputText>, Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    Ok(EventBody::CredentialIssued {
        credential: session::record()?,
        session: session.clone(),
        purpose: purpose.into(),
        secret_sha256: Sha256::digest(secret.as_bytes()).into(),
        expires_at_us: expires,
        activation_deadline_us: activates,
        expected: Expected::Absent,
    })
}
pub fn start(f: &Fixture) -> Result<HostStart, Box<dyn std::error::Error>> {
    start_channel_delay(f, se_store::CHANNEL_DELAY_US)
}
/// The epoch a judge's mail target must name: the same owner instance and
/// generation the fixture host starts under.
pub fn host_epoch() -> Result<HostEpoch, Box<dyn std::error::Error>> {
    let machine = MachineId::new("read-phase-native-consumer")?;
    #[cfg(any(target_os = "linux", windows))]
    let boot = se_proc::current_runtime_identity(machine.clone())
        .map_err(|e| format!("native runtime identity: {e:?}"))?
        .boot_id;
    #[cfg(target_os = "macos")]
    let boot = se_proc::observe_boot_id()?;
    let peer = se_proc::native_ipc::observe_ipc_self()?;
    Ok(HostEpoch {
        owner: ProcessInstance::from_observation(ProcessFields {
            machine,
            boot,
            pid: positive(peer.pid())?,
            started: peer.started().clone(),
            executable: peer.image().clone(),
            argv_sha256: se_types::Sha256::from_bytes([0; 32]),
        })?,
        generation: HostGeneration::new(1)?,
    })
}
/// The wave2 host start on a shortened channel delayed-status threshold,
/// for the in-process judges that would otherwise wait out real time.
pub fn start_channel_delay(
    f: &Fixture,
    channel_delay_us: i64,
) -> Result<HostStart, Box<dyn std::error::Error>> {
    Ok(HostStart {
        state_directory: f.options.state_directory.clone(),
        channel_delay_us,
        epoch: host_epoch()?,
        kind: se_host::HostKind::Standalone,
        writer: WriterOptions {
            maximum_requests: NonZeroU16::new(4).ok_or("maximum requests")?,
            queue_requests: NonZeroU16::new(16).ok_or("queue requests")?,
            resident_bytes: positive(1024 * 1024)?,
            group_bytes: positive(1024 * 1024)?,
        },
        limits: se_host::HostLimits {
            sessions: positive(2)?,
            active_connections: positive(2)?,
            preauth_connections: positive(2)?,
            parked_mail_waits: positive(2)?,
            resident_queue_bytes: positive(1024 * 1024)?,
            session_notice_ids: positive(16)?,
            aggregate_notice_ids: positive(32)?,
            response_bytes: positive(1024 * 1024)?,
            blocking_jobs: positive(2)?,
        },
    })
}
/// Real TCP to the published listener; no private HTTP dispatcher is called.
pub async fn rpc(
    port: u16,
    bearer: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body =
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    let raw = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    stream.write_all(raw.as_bytes()).await?;
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(25),
        stream.take(1_048_577).read_to_end(&mut bytes),
    )
    .await??;
    if bytes.len() > 1_048_576 {
        return Err("HTTP response exceeded bound".into());
    }
    let split = bytes
        .windows(4)
        .position(|b| b == b"\r\n\r\n")
        .ok_or("HTTP framing absent")?;
    let head = std::str::from_utf8(&bytes[..split])?;
    let mut body = &bytes[split + 4..];
    let mut decoded = Vec::new();
    if head
        .lines()
        .any(|line| line.eq_ignore_ascii_case("transfer-encoding: chunked"))
    {
        loop {
            let end = body
                .windows(2)
                .position(|b| b == b"\r\n")
                .ok_or("chunk size absent")?;
            let count = usize::from_str_radix(
                std::str::from_utf8(&body[..end])?
                    .split(';')
                    .next()
                    .ok_or("size")?,
                16,
            )?;
            body = &body[end + 2..];
            if count == 0 {
                break;
            }
            if body.len() < count + 2 || &body[count..count + 2] != b"\r\n" {
                return Err("truncated chunk".into());
            }
            decoded.extend_from_slice(&body[..count]);
            body = &body[count + 2..];
        }
        body = &decoded;
    }
    Ok(serde_json::from_slice(body)?)
}
pub fn require(ok: bool, reason: impl Into<String>) -> Check {
    if ok {
        Ok(())
    } else {
        Err(reason.into().into())
    }
}

/// Poll both public consumers on the caller's supplied runtime; no Tokio macro
/// feature or replacement executor is needed by the independent test.
pub async fn join<A: std::future::Future, B: std::future::Future>(
    a: A,
    b: B,
) -> (A::Output, B::Output) {
    use std::{future::poll_fn, task::Poll};
    let mut a = Box::pin(a);
    let mut b = Box::pin(b);
    let mut left = None;
    let mut right = None;
    poll_fn(move |cx| {
        if left.is_none()
            && let Poll::Ready(value) = a.as_mut().poll(cx)
        {
            left = Some(value);
        }
        if right.is_none()
            && let Poll::Ready(value) = b.as_mut().poll(cx)
        {
            right = Some(value);
        }
        match (left.take(), right.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                left = a;
                right = b;
                Poll::Pending
            }
        }
    })
    .await
}

/// A store-only unresolved old session, with no claim of a real native child.
pub async fn old_stop_unproved(f: &Fixture, writer: &SqliteClient) -> Check {
    let old = session::session()?;
    let mut identity = process::identity(&f.a)?;
    identity.session = Some(old.clone());
    let receipt = writer
        .submit(f.batch(
            f.owner_project(),
            Some(fixture::request(&format!(
                "fixture-wave2_host_fixture-235-{}",
                serial()
            ))?),
            vec![
                session::prepared(f, &old, &f.a),
                process::registration(&identity, ProcessState::Starting),
            ],
        )?)?
        .await?;
    writer
        .submit(f.batch(
            f.owner_project(),
            Some(fixture::request(&format!(
                "fixture-wave2_host_fixture-245-{}",
                serial()
            ))?),
            vec![
                process::transition(
                    &identity,
                    1,
                    ProcessState::Starting,
                    ProcessState::StopRequested,
                    receipt.primary_event.clone(),
                )?,
                process::transition(
                    &identity,
                    2,
                    ProcessState::StopRequested,
                    ProcessState::StopUnproved,
                    receipt.primary_event,
                )?,
            ],
        )?)?
        .await?;
    Ok(())
}

/// A prepared fixture host under its real loopback listener: the actual
/// writer, reader and protected state directory, with no lifecycle launched.
pub async fn prepared_host(
    f: &Fixture,
    rt: &tokio::runtime::Runtime,
) -> Result<HostedRuntime, Box<dyn std::error::Error>> {
    let mut host = HostedRuntime::prepare(
        initialize_host_process()?,
        start(f)?,
        rt.handle().clone(),
        &bound()?,
    )
    .await?;
    configure_private_listener(&mut host)?;
    // Publication is what admits a commit: an unfenced, Ready runtime.
    host.listen(rt.handle().clone(), &bound()?).await?;
    Ok(host)
}

/// Close a judge's fixture host and release its exclusive store lease, so the
/// fixture directory can be removed after the assertions have returned.
pub async fn release_host(f: &Fixture, mut host: HostedRuntime) -> Check {
    host.drain_storage(&bound()?).await?;
    drop(host);
    drop(Lease::acquire(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
    )?);
    Ok(())
}

/// The process options a judge's real coordinator opens under. The test binary
/// stands in for the helper executable; no lifecycle is ever launched.
pub fn coordinator_options() -> Result<se_host::ProcessOptions, Box<dyn std::error::Error>> {
    Ok(se_host::ProcessOptions {
        helper_executable: se_types::NativePath::from_local(std::env::current_exe()?)?,
        linux_delegation: se_proc::LinuxDelegation::CurrentScope,
        maximum_sessions: 2,
        restore_deadline_ms: 20_000,
        stop_grace_ms: None,
    })
}

/// A mail target for the fixture agent's own session under the fixture host's
/// epoch and generation, which is what the coordinator's admission names.
pub fn mail_target(
    f: &Fixture,
    session: &se_types::SessionId,
) -> Result<se_core::ops::mail::MailTarget, Box<dyn std::error::Error>> {
    Ok(se_core::ops::mail::MailTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
        session: session.clone(),
        epoch: host_epoch()?,
        generation: 1,
        fingerprint: [7; 32],
    })
}

fn mail_kernel() -> Result<se_core::dispatch::Kernel, Box<dyn std::error::Error>> {
    Ok(se_core::dispatch::Kernel::new(
        se_core::dispatch::CallFacts {
            event: event()?,
            message: message()?,
            agent: agent()?,
            profile_event: event()?,
            notification_event: event()?,
            notification_message: message()?,
            occurred_at_us: 1_700_000_000_000_000,
            door: se_store::Door::Cli,
        },
    )?)
}

/// The store admits 1..64 events per atomic batch; a judge's batch obeys it.
const MAX_BATCH: usize = 64;

/// Seed `count` mail notices whose reserved mail is delivered and read, so
/// every notice is resolved while none of its effect is settled: the backlog
/// that outgrew a reader's single bounded notice page. A reservation may only
/// name the running host's own epoch, so this seeds through the host's writer
/// and reader. Returns the notice effects in reservation order.
pub async fn resolved_notice_backlog(
    f: &Fixture,
    target: &se_core::ops::mail::MailTarget,
    count: usize,
    writer: &se_store::SqliteClient,
    reader: &se_store::SqliteReader,
) -> Result<Vec<se_store::RecordId>, Box<dyn std::error::Error>> {
    use se_core::{
        commit::{Cx, OpStep},
        ops::mail::{ReserveNotice, reserve_notice_bounded},
    };
    let session = target.session.clone();
    let activation = f.batch(
        f.owner_project(),
        Some(request(&format!("backlog-activation-{}", serial()))?),
        vec![
            session::prepared(f, &session, &f.a),
            session::activated(&session)?,
        ],
    )?;
    writer.submit(activation)?.await?;
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session);
    let recipient = Actor::Agent(f.a.clone());
    let project = f.admission(Scope::Project(f.project.clone()), recipient.clone());
    let mut effects = Vec::with_capacity(count);
    let mut mails = Vec::with_capacity(count);
    for index in 0..count {
        let mail = message()?;
        let sent = f.send(
            Actor::Human(f.owner.clone()),
            recipient.clone(),
            mail.clone(),
            "resolved backlog mail",
            &format!("backlog-send-{index}"),
        )?;
        let sent = writer.submit(sent)?.await?;
        let effect = session::record()?;
        let step = {
            let mut read = reader.snapshot(scope.clone())?;
            reserve_notice_bounded(
                &mail_kernel()?,
                &mut Cx {
                    read: &mut read,
                    admission: &scope.admission,
                },
                ReserveNotice {
                    target: target.clone(),
                    key: request(&format!("backlog-reserve-{index}"))?.key,
                    notice_id: session::record()?,
                    effect_id: effect,
                },
                32,
            )?
        };
        let OpStep::Commit { batch, .. } = step else {
            return Err(format!("round {index} reserved no mail").into());
        };
        writer.submit(batch)?.await?;
        let delivered = f.batch(
            project.clone(),
            None,
            vec![EventBody::MessageDelivered {
                message: mail.clone(),
                recipient: recipient.clone(),
                evidence: sent.primary_event,
            }],
        )?;
        writer.submit(delivered)?.await?;
        effects.push(effect);
        mails.push(mail);
    }
    // Resolve the backlog only after every notice exists: a reservation folds
    // the notices it already resolved into its own batch, which would collapse
    // the multi-page backlog this judge exists to measure.
    for chunk in mails.chunks(MAX_BATCH) {
        let bodies = chunk
            .iter()
            .map(|mail| EventBody::MessageRead {
                message: mail.clone(),
                recipient: recipient.clone(),
            })
            .collect();
        let batch = f.batch(project.clone(), None, bodies)?;
        writer.submit(batch)?.await?;
    }
    Ok(effects)
}

/// An adopted observed provider session: its own provider transcript, a fresh
/// protected identity and the preparation an owner adoption commits before it
/// binds. Returns the binding, its capture source, the native pin and the
/// protected metadata path a real retirement must delete.
#[allow(
    clippy::type_complexity,
    reason = "One adopted binding tuple is clearer than a named struct here."
)]
pub fn observed_adoption(
    f: &Fixture,
    agent: &se_types::AgentId,
    round: u64,
) -> Result<
    (
        se_host::TranscriptPin,
        se_store::RecordId,
        se_proc::NativeSourcePin,
        std::path::PathBuf,
    ),
    Box<dyn std::error::Error>,
> {
    let directory = f.home.join(format!("observed-{round}"));
    std::fs::create_dir_all(&directory)?;
    let path = directory.join("transcript.jsonl");
    std::fs::write(&path, b"")?;
    let pin = se_proc::NativeSourcePin::open(&path)?.ok_or("native source absent")?;
    let id = session::session()?;
    let source = session::record()?;
    let (mut direct, lease) = direct(f)?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request(&format!("observed-adoption-{round}"))?),
            vec![
                EventBody::SessionPrepared {
                    session: id.clone(),
                    agent: agent.clone(),
                    provider: se_store::Provider::Claude,
                    surface: Some(se_store::SessionSurface::Observed),
                    native_ref: format!("provider-{round}"),
                    consent: se_store::Consent::Capture,
                    generation: 1,
                    expected: Expected::Absent,
                },
                session::activated(&id)?,
                session::source(source, &id, &pin.identity(), Expected::Absent),
            ],
        )?,
        &*lease,
    )?;
    direct.close()?;
    drop(lease);
    Ok((
        se_host::TranscriptPin {
            forked_from: None,
            identity: se_host::SessionIdentity {
                project: f.project.clone(),
                agent: agent.clone(),
                session: id.clone(),
            },
            conversation: se_types::ProviderSessionId::new(format!("provider-{round}"))?,
            path: se_types::NativePath::from_local(path.clone())?,
            file_identity: se_types::Sha256::from_bytes(pin.identity()),
        },
        source,
        pin,
        f.options
            .state_directory
            .join("transcripts")
            .join(format!("{id}.json")),
    ))
}

/// Bind and retain the actual fixture listener; no released port probe can race startup.
pub fn configure_private_listener(host: &mut HostedRuntime) -> Check {
    host.configure(se_config::config_policy::ConfigFile::default())?;
    host.bind_loopback()?;
    Ok(())
}
