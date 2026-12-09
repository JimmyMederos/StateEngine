use super::{Step, checked_phase, close_read, plan};
use crate::client::{BlockingIpcClient, lease::ClientCredential, lease::Deadline};
pub(crate) use crate::runtime::test_support::fixture;
use crate::runtime::test_support::{
    self as support, bound, options, positive, session as session_fixture, start,
};
use crate::runtime::*;
use crate::{AuthorizedConnection, EndpointRecord, HandshakeInput, RawOperation};
use fixture::*;
use se_core::{admission::read_scope, commit::Cx, ops::CliSelections};
use se_store::*;
use se_types::{IdempotencyKey, Read, Secret};
use sha2::{Digest, Sha256};
use std::{num::NonZeroU32, sync::Arc, time::Duration};

fn full_budget(reader: &SqliteReader, boundary: &str) -> Check {
    let first = reader
        .read_phase()
        .map_err(|e| format!("{boundary}: first reader: {e}"))?;
    let second = reader
        .clone()
        .read_phase()
        .map_err(|e| format!("{boundary}: second reader: {e}"))?;
    assert_eq!(
        reader
            .read_phase()
            .err()
            .ok_or("third reader admitted")?
            .code,
        StoreErrorCode::Backpressure,
        "{boundary}: the production reader must have exactly two slots"
    );
    first.close()?;
    second.close()?;
    Ok(())
}
fn seed(
    f: &Fixture,
    purpose: &str,
    secret: &[u8],
) -> Result<(se_types::SessionId, RecordId), Box<dyn std::error::Error>> {
    support::seed(f)?;
    let (mut direct, lease) = support::direct(f)?;
    let session = session_fixture::session()?;
    let credential = session_fixture::record()?;
    let now = support::now()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("finite-host-phase-session")?),
            vec![
                session_fixture::prepared(f, &session, &f.a),
                EventBody::CredentialIssued {
                    credential,
                    session: session.clone(),
                    purpose: purpose.into(),
                    secret_sha256: Sha256::digest(secret).into(),
                    expires_at_us: now + 300_000_000,
                    activation_deadline_us: now + 60_000_000,
                    expected: Expected::Absent,
                },
                session_fixture::activated(&session)?,
                EventBody::CredentialActivated {
                    credential,
                    session: session.clone(),
                    expected: revision(1)?,
                    first_request: Some(session_fixture::record()?),
                },
            ],
        )?,
        &*lease,
    )?;
    direct.close()?;
    Ok((session, credential))
}

/// Protects: real native owner/session handshakes and operation admission, and
/// the actual planner's owned commit plan, release this same capacity-2 reader
/// before network completion or writer submission. No separate reader budget,
/// store double or production pause hook can hide a leaked transaction.
#[test]
fn finite_host_phases_return_both_slots_before_network_and_commit() -> Check {
    let initialized = initialize_host_process()?;
    let f = Fixture::new()?;
    seed(&f, "session", &[17; 32])?;
    let engine = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    engine.block_on(async {
        let mut host =
            HostedRuntime::prepare(initialized, start(&f)?, engine.handle().clone(), &bound()?)
                .await?;
        let mut listener = host.listen(engine.handle().clone(), &bound()?).await?;
        let context = host.admission_context();
        let reader = &host.execution.reader;
        full_budget(reader, "before handshake")?;
        for owner in [true, false] {
            let endpoint = listener.endpoint().clone();
            let client = phase_client(endpoint, owner);
            let call = admit_and_plan(&mut listener, &context, reader, &f, owner, client).await?;
            commit_phase(reader, &host, &f, call).await?;
        }
        let (closed, retired) = listener.finish_transport(&host.blocking_pool()).await;
        closed.and(retired)?;
        let report = host.drain_storage(&bound()?).await?;
        assert!(report.writer_joined && report.pending.is_empty());
        assert!(matches!(report.backup, Read::Present { .. }));
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}

fn phase_client(
    endpoint: EndpointRecord,
    owner: bool,
) -> std::thread::JoinHandle<Result<(), String>> {
    std::thread::spawn(move || -> Result<(), String> {
        let secret =
            Secret::new(vec![if owner { 23 } else { 17 }; 32]).map_err(|e| e.to_string())?;
        let authority = if owner {
            ClientCredential::Machine(secret)
        } else {
            ClientCredential::Session(secret)
        };
        BlockingIpcClient::connect_authenticated(
            &endpoint,
            authority,
            NonZeroU32::new(4096).ok_or("reply cap")?,
            &options(),
        )
        .map(drop)
        .map_err(|e| e.to_string())
    })
}

async fn admit_and_plan(
    listener: &mut HostedListener,
    context: &AdmissionContext,
    reader: &SqliteReader,
    f: &Fixture,
    owner: bool,
    client: std::thread::JoinHandle<Result<(), String>>,
) -> Result<HostedCall, Box<dyn std::error::Error>> {
    let mut pending = listener
        .accept(options().cancelled)
        .await?
        .handshake()
        .await?;
    let grant = context.handshake(&mut pending)?;
    full_budget(reader, "after handshake, before network finish")?;
    let HandshakeInput::Call(hello) = pending.input() else {
        return Err("operation hello required".into());
    };
    let metadata = || -> Result<_, Box<dyn std::error::Error>> {
        Ok(crate::runtime::admission::OperationMetadata {
            selections: Some(serde_json::to_value(CliSelections {
                project: Some(f.project.clone()),
                agent: owner.then(|| f.a.to_string()),
                ..CliSelections::default()
            })?),
            presence: None,
        })
    };
    assert!(
        context
            .operation(
                pending.peer(),
                &hello.authority,
                None,
                &grant,
                RawOperation {
                    name: "unknown.operation".into(),
                    arguments: serde_json::json!({}),
                    key: None
                },
                metadata()?
            )
            .is_err()
    );
    full_budget(reader, "after refused operation")?;
    let key = IdempotencyKey::new(if owner {
        "phase-owner"
    } else {
        "phase-session"
    })?;
    let input = se_core::ops::WorkingStateSet {
        text: key.to_string(),
        expect: if owner {
            se_core::commit::ExpectedRevision::Absent(se_core::commit::AbsentRevision::Absent)
        } else {
            se_core::commit::ExpectedRevision::Revision(1)
        },
        idempotency_key: key.clone(),
        owner_agent: None,
    };
    let call = context.operation(
        pending.peer(),
        &hello.authority,
        None,
        &grant,
        RawOperation {
            name: "working_state.set".into(),
            arguments: serde_json::to_value(input)?,
            key: Some(key),
        },
        metadata()?,
    )?;
    full_budget(reader, "after operation, before network finish")?;
    let connection = pending
        .finish(AuthorizedConnection { _private: () }, positive(4096)?)
        .await?;
    client.join().map_err(|_| "native client panicked")??;
    drop(connection);
    Ok(call)
}

async fn commit_phase(
    reader: &SqliteReader,
    host: &HostedRuntime,
    f: &Fixture,
    call: HostedCall,
) -> Check {
    let planned = plan(checked_phase(reader, host.generation())?, call, None, None)?;
    full_budget(reader, "after plan return with owned plan still alive")?;
    let Step::Commit { batch, then } = planned.step else {
        return Err("write plan required".into());
    };
    full_budget(reader, "pre-commit, before actual writer submission")?;
    let feed = &host.execution.atlas.records;
    let feed_scope = crate::atlas_runtime::record_fence::RecordFeedScope {
        project: f.project.clone(),
        root: se_types::code::RootId::from_parts(1, [2; 10])?,
        epoch: se_types::code::CacheEpoch::from_parts(1, [3; 10])?,
    };
    let ticket = feed.ticket()?.ok_or("unexpected pending core write")?;
    assert!(feed.mark_current(feed_scope.clone(), ticket)?);
    let identity = crate::runtime::WriteIdentity {
        operation: "working_state.set",
        natural_key: None,
        key: batch.request.as_ref().map(|request| request.key.clone()),
        natural_events: Vec::new(),
    };
    let receipt = crate::runtime::submit::measured(&host.execution, batch, &identity, &bound()?)
        .await?
        .0;
    assert!(
        !feed.is_current(&feed_scope, Some(ticket))?,
        "the actual hosted write must clear record freshness before a later query snapshot"
    );
    assert!(
        !feed.mark_current(feed_scope, ticket)?,
        "a feed built from the preceding core snapshot cannot restore freshness"
    );
    // The real retained writer observer must leave a coalesced event,
    // even though no Atlas maintenance waiter existed at submission.
    tokio::time::timeout(Duration::from_secs(1), feed.changed()).await?;
    assert_eq!(feed.interests()?, vec![f.project.clone()]);
    let mut read =
        checked_phase(reader, host.generation())?.into_snapshot(read_scope(&planned.admission))?;
    let result = planned.kernel.committed(
        then,
        receipt,
        &mut Cx {
            read: &mut read,
            admission: &planned.admission,
        },
    );
    close_read(result, read.close())?;
    full_budget(reader, "after committed continuation")?;
    Ok(())
}

#[test]
fn loopback_disconnect_returns_mail_capacity_and_shutdown_bounds_stalled_http() -> Check {
    let f = Fixture::new()?;
    let secret = "fixture-session-bearer-0123456789";
    let (session, credential) = seed(&f, crate::MCP_BEARER_PURPOSE, secret.as_bytes())?;
    let engine = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    engine.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(&f)?,
            engine.handle().clone(),
            &bound()?,
        )
        .await?;
        let listener = host.listen(engine.handle().clone(), &bound()?).await?;
        let reader = host.execution.reader.clone();
        let context = host.admission_context();
        let (project, agent) = (f.project.clone(), f.a.clone());
        let checked = async {
            // A separate read pin occupies one of the host's two reader slots.
            host.blocking_pool()
                .run_owned(&bound()?, move || {
                    let occupied = reader
                        .read_phase()
                        .map_err(|e| se_core::store_error::store_error(&e))?;
                    let result = context.mail_page_for_active_external(
                        &project, &agent, &session, credential, None,
                    );
                    close_read(result.map(drop), occupied.close())
                })
                .await?;
            exercise_loopback(host.router()?, secret).await
        }
        .await;
        let (closed, retired) = listener.finish_transport(&host.blocking_pool()).await;
        let drain = host.drain_storage(&bound()?).await;
        closed.and(retired)?;
        let drain = drain?;
        assert!(drain.writer_joined && drain.pending.is_empty());
        checked
    })
}

async fn exercise_loopback(router: HostedRouter, secret: &str) -> Check {
    use tokio::io::AsyncWriteExt;
    let http = crate::HttpListener::bind(None)?;
    let port = http.port();
    let (shutdown, watch) = tokio::sync::watch::channel(None);
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let limit = Duration::from_secs(3);

    let opts = options();
    let cancelled = Deadline::from_options(&opts)?;
    opts.cancelled
        .store(true, std::sync::atomic::Ordering::Release);
    let active = Arc::new(std::sync::Mutex::new(Some(
        Arc::clone(&slots).try_acquire_owned()?,
    )));
    let result = router
        .next_mail(
            Arc::new(Secret::new(secret.as_bytes().to_vec())?),
            None,
            Arc::clone(&active),
            &cancelled,
        )
        .await;
    if result.is_ok() || slots.available_permits() != 1 {
        return Err("cancelled mail request retained its active permit or returned a page".into());
    }

    let address = (std::net::Ipv4Addr::LOCALHOST, port);
    let mut client = tokio::net::TcpStream::connect(address).await?;
    let (socket, listener_permit) = http.accept().await?;
    drop(listener_permit);
    let permit = Arc::clone(&slots).try_acquire_owned()?;
    let mut connection = std::pin::pin!(crate::http::connection(
        router.clone(),
        socket,
        port,
        permit,
        watch.clone(),
    ));
    let request = format!(
        "GET /stateengine/mail/next_change HTTP/1.1\r\n\
         Host: localhost:{port}\r\nAuthorization: Bearer {secret}\r\n\r\n"
    );
    let parked = async {
        client.write_all(request.as_bytes()).await?;
        Ok::<_, Box<dyn std::error::Error>>(Arc::clone(&slots).acquire_owned().await?)
    };
    let permit = tokio::select! {
        biased;
        result = connection.as_mut() => {
            result?;
            return Err("mail connection closed before the client disconnected".into());
        }
        result = tokio::time::timeout(limit, parked) => result??,
    };
    drop(client);
    tokio::time::timeout(limit, connection).await??;

    let mut client = tokio::net::TcpStream::connect(address).await?;
    let (socket, listener_permit) = http.accept().await?;
    drop(listener_permit);
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\n\
         Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{"
    );
    client.write_all(request.as_bytes()).await?;
    tokio::time::timeout(limit, socket.readable()).await??;
    let mut connection =
        std::pin::pin!(crate::http::connection(router, socket, port, permit, watch));
    let stalled = std::future::poll_fn(|cx| {
        use std::future::Future;
        std::task::Poll::Ready(connection.as_mut().poll(cx).is_pending())
    })
    .await;
    if !stalled {
        return Err("partial HTTP body did not stall the connection".into());
    }
    shutdown.send_replace(Some(bound()?));
    tokio::time::timeout(limit, &mut connection).await??;
    if slots.available_permits() != 1 {
        return Err("HTTP shutdown retained the active connection permit".into());
    }
    Ok(())
}
