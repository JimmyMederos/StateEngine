//! Real host capture bindings, protected metadata, native locks and original clocks.
use super::*;
use crate::client::ClientOptions;
use crate::runtime::test_support as support;
use crate::*;
use se_store::*;
use se_types::{NativePath, ProviderSessionId, Sha256};
use std::{
    future::Future,
    sync::atomic::AtomicBool,
    task::Poll,
    time::{Duration, Instant},
};
use support::{session, *};

type BoundSource = (TranscriptPin, RecordId, se_proc::NativeSourcePin);

fn deadline(timeout: Duration, cancelled: Arc<AtomicBool>) -> se_types::Result<Deadline> {
    Deadline::from_options(&ClientOptions {
        timeout,
        cancelled,
        expected_generation: None,
    })
}

/// Protects: sibling retirement waiting cannot renew an expired/cancelled request or delete its recovery metadata; a subsequent exact retry succeeds.
#[test]
fn queued_retirement_preserves_original_expiry_and_cancellation() -> Check {
    scenario("deadline")?;
    scenario("cancelled")
}

/// Protects: serialization never turns a real external directory lock into successful retirement, and the original recovery file survives a failed attempt.
#[test]
fn genuine_native_custody_failure_retains_metadata_and_allows_repair() -> Check {
    scenario("native-lock")
}

/// Protects: retirement still verifies the original project/agent/session in the protected file rather than deleting drifted metadata.
#[test]
fn changed_metadata_identity_is_refused_without_deleting_the_file() -> Check {
    scenario("identity")
}

fn scenario(case: &str) -> Check {
    let f = std::mem::ManuallyDrop::new(Fixture::new()?);
    seed(&f)?;
    let sources = vec![adopted(&f, &f.a, 0)?.0, adopted(&f, &f.b, 1)?.0];
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    rt.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(&f)?,
            rt.handle().clone(),
            &bound()?,
        )
        .await?;
        let capture = host.capture_handle();
        let identities = sources
            .iter()
            .map(|(p, _, _)| p.identity.clone())
            .collect::<Vec<_>>();
        for (binding, source, pin) in sources {
            capture.bind(binding, source, pin, &bound()?).await?;
        }
        let paths = [
            f.options
                .state_directory
                .join("transcripts")
                .join(format!("{}.json", identities[0].session)),
            f.options
                .state_directory
                .join("transcripts")
                .join(format!("{}.json", identities[1].session)),
        ];
        let before = [std::fs::read(&paths[0])?, std::fs::read(&paths[1])?];
        let result: Check = async {
            match case {
                "deadline" | "cancelled" => {
                    expired_case(&host, &capture, &paths, &before, &identities, case).await?;
                }
                "native-lock" => native_lock_case(&capture, &paths, &before, &identities).await?,
                "identity" => identity_case(&capture, &paths, &before, &identities).await?,
                _ => return Err("unknown retirement control".into()),
            }
            assert!(!paths[0].try_exists()? && !paths[1].try_exists()?);
            Ok(())
        }
        .await;
        // No provider or listener is launched by this host-level fixture.
        // Close its real writer and lease even when the assertion is returned.
        drop(capture);
        let drained = host.drain_storage(&bound()?).await?;
        assert!(
            drained.writer_joined && drained.pending.is_empty(),
            "fixture writer did not drain"
        );
        drop(host);
        drop(Lease::acquire(
            &f.options.state_directory,
            LeaseMode::Host,
            Some(f.store.clone()),
        )?);
        result
    })?;
    drop(std::mem::ManuallyDrop::into_inner(f));
    Ok(())
}

/// Protects: a session whose final capture has settled leaves no protected
/// transcript metadata behind, so sequential adoptions cannot overflow the
/// inventory the next host start has to list.
#[test]
fn settled_sessions_leave_no_metadata_for_the_next_start() -> Check {
    let f = std::mem::ManuallyDrop::new(Fixture::new()?);
    seed(&f)?;
    // An adoption is registered before the host takes its exclusive lease.
    let mut adoptions = Vec::new();
    for round in 0..5 {
        adoptions.push(adopted(&f, &f.a, round)?);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    let result: Check = rt.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(&f)?,
            rt.handle().clone(),
            &bound()?,
        )
        .await?;
        let capture = host.capture_handle();
        // More sequential adoptions than this host admits bound at once.
        for ((binding, source, pin), path) in adoptions {
            let identity = binding.identity.clone();
            capture.bind(binding, source, pin, &bound()?).await?;
            assert!(
                path.try_exists()?,
                "a bound adoption left no transcript metadata to settle"
            );
            capture.retire(identity, true, &bound()?).await?;
            assert!(
                !path.try_exists()?,
                "a settled adoption still owns its transcript metadata"
            );
        }
        let report = host.restore_transcripts(&bound()?).await?;
        assert!(
            report.unavailable.is_empty(),
            "settled adoptions made the transcript inventory unavailable"
        );
        drop(capture);
        host.drain_storage(&bound()?).await?;
        drop(host);
        drop(Lease::acquire(
            &f.options.state_directory,
            LeaseMode::Host,
            Some(f.store.clone()),
        )?);
        Ok(())
    });
    result?;
    drop(std::mem::ManuallyDrop::into_inner(f));
    Ok(())
}

type Adopted = std::result::Result<(BoundSource, std::path::PathBuf), Box<dyn std::error::Error>>;

/// One adopted session: its own provider transcript, a fresh protected identity
/// and the session registration an owner adoption commits before binding.
fn adopted(f: &Fixture, agent: &se_types::AgentId, round: u64) -> Adopted {
    let directory = f.home.join(format!("adopted-{round}"));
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
            Some(fixture::request(id.as_str())?),
            vec![
                session::prepared(f, &id, agent),
                session::activated(&id)?,
                session::source(source, &id, &pin.identity(), Expected::Absent),
                EventBody::SessionEnded {
                    session: id.clone(),
                    expected: revision(2)?,
                    reason: InputText::Inline("settled".into()),
                    final_turn: None,
                    final_cursor: None,
                },
            ],
        )?,
        &*lease,
    )?;
    direct.close()?;
    drop(lease);
    let metadata = f
        .options
        .state_directory
        .join("transcripts")
        .join(format!("{}.json", id));
    Ok((
        (
            TranscriptPin {
                forked_from: None,
                identity: SessionIdentity {
                    project: f.project.clone(),
                    agent: agent.clone(),
                    session: id,
                },
                conversation: ProviderSessionId::new(format!("provider-{}", agent.as_str()))?,
                path: NativePath::from_local(path.clone())?,
                file_identity: Sha256::from_bytes(pin.identity()),
            },
            source,
            pin,
        ),
        metadata,
    ))
}

async fn expired_case(
    host: &HostedRuntime,
    capture: &CaptureHandle,
    paths: &[std::path::PathBuf; 2],
    before: &[Vec<u8>; 2],
    identities: &[SessionIdentity],
    case: &str,
) -> Check {
    // Occupy the real host's native-work admission. Poll the
    // first retirement through its actual queue point before
    // starting the sibling, without replacing I/O or its clock.
    let pool = host.blocking_pool().foreground_admission();
    let held = pool
        .clone()
        .acquire_many_owned(u32::try_from(pool.available_permits())?)
        .await?;
    let first_bound = bound()?;
    let mut first = std::pin::pin!(capture.retire(identities[0].clone(), true, &first_bound));
    let pending =
        std::future::poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx).is_pending())).await;
    assert!(
        pending,
        "native admission did not hold the first retirement"
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let second_bound = deadline(Duration::from_millis(150), cancelled.clone())?;
    let mut second = std::pin::pin!(capture.retire(identities[1].clone(), true, &second_bound));
    let pending =
        std::future::poll_fn(|cx| Poll::Ready(second.as_mut().poll(cx).is_pending())).await;
    assert!(pending, "sibling did not queue behind held native work");
    if case == "cancelled" {
        cancelled.store(true, std::sync::atomic::Ordering::Release);
    }
    let now = Instant::now();
    let error = second
        .await
        .err()
        .ok_or("queued retirement ignored its original bound")?;
    assert!(
        now.elapsed() < Duration::from_secs(2),
        "retirement renewed its admission clock"
    );
    assert_eq!(
        error.code(),
        if case == "cancelled" {
            se_types::Code::Cancelled
        } else {
            se_types::Code::DeadlineExceeded
        }
    );
    assert_eq!(
        std::fs::read(&paths[1])?,
        before[1],
        "unadmitted retirement removed recovery metadata"
    );
    drop(held);
    first.await?;
    assert!(!paths[0].try_exists()?);
    capture
        .retire(identities[1].clone(), true, &bound()?)
        .await?;
    Ok(())
}

async fn native_lock_case(
    capture: &CaptureHandle,
    paths: &[std::path::PathBuf; 2],
    before: &[Vec<u8>; 2],
    identities: &[SessionIdentity],
) -> Check {
    let directory = std::fs::File::open(paths[0].parent().ok_or("metadata directory")?)?;
    directory.try_lock()?;
    let error = capture
        .retire(identities[0].clone(), true, &bound()?)
        .await
        .err()
        .ok_or("external native custody collision became successful retirement")?;
    assert_ne!(
        error.code(),
        se_types::Code::DeadlineExceeded,
        "external lock was treated as sibling queue waiting"
    );
    assert_eq!(std::fs::read(&paths[0])?, before[0]);
    drop(directory);
    capture
        .retire(identities[0].clone(), true, &bound()?)
        .await?;
    capture
        .retire(identities[1].clone(), true, &bound()?)
        .await?;
    Ok(())
}

async fn identity_case(
    capture: &CaptureHandle,
    paths: &[std::path::PathBuf; 2],
    before: &[Vec<u8>; 2],
    identities: &[SessionIdentity],
) -> Check {
    let mut drift: serde_json::Value = serde_json::from_slice(&before[0])?;
    drift["agent"] = serde_json::to_value(&identities[1].agent)?;
    let bytes = serde_json::to_vec(&drift)?;
    std::fs::write(&paths[0], &bytes)?;
    assert!(
        capture
            .retire(identities[0].clone(), true, &bound()?)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&paths[0])?, bytes);
    std::fs::write(&paths[0], &before[0])?;
    capture
        .retire(identities[0].clone(), true, &bound()?)
        .await?;
    capture
        .retire(identities[1].clone(), true, &bound()?)
        .await?;
    Ok(())
}
