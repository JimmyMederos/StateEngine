//! Real pinned source, host writer and public read model under a held source lock.
use super::*;
use crate::client::ClientOptions;
use crate::runtime::test_support as support;
use crate::*;
use se_core::{
    admission::HumanTerminal,
    ops::{AnyOp, HookClaude, HookEvent},
};
use se_store::*;
use se_types::{NativePath, ProviderSessionId, SessionId, Sha256};
use serde_json::{Value, json};
use std::{sync::mpsc, time::Instant};
use support::session;
use support::*;

// Each source-lock race remains concurrent inside its fixture scenario.
static LISTENER: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn busy_stop_retries_and_publishes_completed_text_without_shutdown() -> Check {
    scenario("released")
}
#[test]
fn exhausted_busy_stop_records_one_visible_failure_and_later_capture_recovers() -> Check {
    scenario("held")
}
#[test]
fn busy_session_start_remains_read_only() -> Check {
    scenario("session-start")
}

struct HookSource {
    session: SessionId,
    conversation: ProviderSessionId,
    path: NativePath,
}

fn seed_hook_source(
    f: &Fixture,
) -> std::result::Result<(se_proc::NativeSourcePin, RecordId, HookSource), Box<dyn std::error::Error>>
{
    let session = session::session()?;
    let conversation = ProviderSessionId::new(format!("provider-{}", f.a.as_str()))?;
    let path = f.home.join("transcript.jsonl");
    std::fs::write(
        &path,
        format!(
            "{}\n",
            json!({"type":"assistant", "sessionId":conversation.as_str(), "uuid":"finished-reply", "message":{"role":"assistant", "content":"completed while host stays live"}})
        ),
    )?;
    let pin = se_proc::NativeSourcePin::open(&path)?.ok_or("native source absent")?;
    let source = se_core::ops::process_commit::session_credential_id(&session, "capture-source")?;
    let (mut direct, lease) = direct(f)?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(fixture::request("hook-source")?),
            vec![
                session::prepared(f, &session, &f.a),
                session::activated(&session)?,
                session::source(source, &session, &pin.identity(), Expected::Absent),
            ],
        )?,
        &*lease,
    )?;
    let own = f.self_scope(&f.a).admission;
    let note = EventBody::WorkingStateSet {
        agent: f.a.clone(),
        text: InputText::Inline("Parser half done".into()),
        expected: Expected::Absent,
    };
    let request = Some(fixture::request("hook-note")?);
    direct.append(f.batch(own, request, vec![note])?, &*lease)?;
    direct.close()?;
    drop(lease);
    Ok((
        pin,
        source,
        HookSource {
            session,
            conversation,
            path: NativePath::from_local(path)?,
        },
    ))
}

fn hook_call(f: &Fixture, hook: &HookSource, case: &str, payload: Value) -> RoutedCall {
    let mut admission = f.self_scope(&f.a).admission;
    admission.session = Some(hook.session.clone());
    RoutedCall::Deferred {
        admitted: Box::new(HostedCall {
            remote_credential: None,
            input: HostedInput::Operation(Box::new(AnyOp::HookClaude(HookClaude {
                event: HookEvent::Stop,
            }))),
            kernel: Kernel::read_only(),
            admission: admission.clone(),
            terminal: HumanTerminal::Refused {
                reason: "hook is not a human terminal".into(),
            },
            selections: None,
        }),
        hook: Some(Box::new(ClaudeHookInput {
            kind: if case == "session-start" {
                ClaudeHookKind::SessionStart
            } else {
                ClaudeHookKind::Stop
            },
            conversation: hook.conversation.clone(),
            claimed_transcript: hook.path.clone(),
            payload,
        })),
    }
}

fn hook_deadline(case: &'static str) -> se_types::Result<Deadline> {
    Deadline::from_options(&ClientOptions {
        timeout: if case == "released" {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(300)
        },
        ..options()
    })
}

fn held_history(f: &Fixture, execution: &ExecutionContext, hook: &HookSource) -> Check {
    let mut read = execution.reader.snapshot(f.self_scope(&f.a))?;
    let history = read.history(
        HistoryQuery {
            agent: Some(f.a.clone()),
            session: Some(hook.session.clone()),
            kinds: vec![EventKind::CaptureFailed],
            families: vec![],
            transcript: TranscriptFilter::All,
            since: None,
            direction: HistoryDirection::OldestFirst,
        },
        budget(20, 100_000, None)?,
    )?;
    assert_eq!(
        history.items().len(),
        1,
        "terminal busy capture did not record capture.failed while the host remained live"
    );
    read.close()?;
    Ok(())
}

/// Only a shortened or reopened conversation has lost something, and telling
/// it writes nothing.
async fn session_start_answers(f: &Fixture, hook: &HookSource, router: &HostedRouter) -> Check {
    for (source, told) in [("startup", false), ("compact", true), ("resume", true)] {
        let call = hook_call(f, hook, "session-start", json!({"source":source}));
        let output = router.execute_call(call, &bound()?).await?.output;
        let se_core::ops::AnyOutput::HookClaude(value) = output else {
            return Err("wrong session-start output".into());
        };
        let text = value.value.stdout;
        assert_eq!(text.contains("Parser half done"), told, "{source}: {text}");
        assert_eq!(text.is_empty(), !told, "{source}: {text}");
    }
    Ok(())
}

async fn hook_consumer(
    f: &Fixture,
    hook: &HookSource,
    execution: &ExecutionContext,
    router: &HostedRouter,
    release: &mpsc::Sender<()>,
    case: &'static str,
) -> Check {
    let call = || hook_call(f, hook, case, json!({}));
    let short = || hook_deadline(case);
    let started = Instant::now();
    let first = router.execute_call(call(), &short()?).await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "hook renewed its finite budget"
    );
    if case == "held" {
        held_history(f, execution, hook)?;
    }
    if case == "session-start" {
        assert_eq!(
            first
                .err()
                .ok_or("busy SessionStart wrote a result")?
                .code(),
            se_types::Code::StoreBusy
        );
    } else {
        let first = first?;
        if case == "held" {
            assert_ne!(
                first.output.exit_code(),
                0,
                "explicit JSON hook capture failure returned success"
            );
        } else {
            assert_eq!(first.output.exit_code(), 0);
        }
        let se_core::ops::AnyOutput::HookClaude(value) = first.output else {
            return Err("wrong hook output".into());
        };
        assert!(value.value.stdout.is_empty());
        if case == "held" {
            assert!(value.value.failure.is_some());
            assert!(matches!(value.value.captured, Read::Unreadable { .. }));
            let repeated = router.execute_call(call(), &short()?).await?;
            let se_core::ops::AnyOutput::HookClaude(repeated) = repeated.output else {
                return Err("wrong repeated output".into());
            };
            assert!(repeated.value.failure.is_some());
        } else {
            assert!(value.value.failure.is_none());
            assert!(started.elapsed() >= Duration::from_millis(100));
        }
    }
    let mut read = execution.reader.snapshot(f.self_scope(&f.a))?;
    let turns = read.turns(f.a.clone(), budget(20, 100_000, None)?)?;
    assert_eq!(turns.items().len(), usize::from(case == "released"));
    let history = read.history(
        HistoryQuery {
            agent: Some(f.a.clone()),
            session: Some(hook.session.clone()),
            kinds: vec![EventKind::CaptureFailed],
            families: vec![],
            transcript: TranscriptFilter::All,
            since: None,
            direction: HistoryDirection::OldestFirst,
        },
        budget(20, 100_000, None)?,
    )?;
    assert_eq!(
        history.items().len(),
        usize::from(case == "held"),
        "failure receipt missing, duplicated, or SessionStart wrote"
    );
    read.close()?;
    if case != "released" {
        release.send(())?;
    }
    if case == "session-start" {
        Box::pin(session_start_answers(f, hook, router)).await?;
    }
    if case == "held" {
        let recovered = router.execute_call(call(), &bound()?).await?;
        let se_core::ops::AnyOutput::HookClaude(value) = recovered.output else {
            return Err("wrong recovery output".into());
        };
        assert!(value.value.failure.is_none());
        let mut read = execution.reader.snapshot(f.self_scope(&f.a))?;
        assert_eq!(
            read.turns(f.a.clone(), budget(20, 100_000, None)?)?
                .items()
                .len(),
            1
        );
        read.close()?;
    }
    Ok(())
}

fn scenario(case: &'static str) -> Check {
    let _listener = LISTENER
        .lock()
        .map_err(|_| "hook fixture listener lock poisoned")?;
    let initialized = initialize_host_process()?;
    let f = Fixture::new()?;
    seed(&f)?;
    let (pin, source, hook) = seed_hook_source(&f)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    rt.block_on(async {
        let mut host =
            HostedRuntime::prepare(initialized, start(&f)?, rt.handle().clone(), &bound()?).await?;
        configure_private_listener(&mut host)?;
        let capture = host.capture_handle();
        capture
            .bind(
                TranscriptPin {
                    forked_from: None,
                    identity: SessionIdentity {
                        project: f.project.clone(),
                        agent: f.a.clone(),
                        session: hook.session.clone(),
                    },
                    conversation: hook.conversation.clone(),
                    path: hook.path.clone(),
                    file_identity: Sha256::from_bytes(pin.identity()),
                },
                source,
                pin,
                &bound()?,
            )
            .await?;
        let execution = host.execution_context();
        let stop = host.local_stop();
        let listener = host.listen(rt.handle().clone(), &bound()?).await?;
        let router = host.router()?;
        let source_pin = capture.sources.get(&hook.session)?;
        let (locked, observed) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let holder = std::thread::spawn(move || -> std::result::Result<(), String> {
            let _guard = source_pin.lock().map_err(|e| e.to_string())?;
            locked.send(()).map_err(|e| e.to_string())?;
            if case == "released" {
                std::thread::sleep(Duration::from_millis(150));
            } else {
                released
                    .recv_timeout(Duration::from_secs(10))
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        observed.recv_timeout(Duration::from_secs(2))?;
        let consumer = async {
            let result = hook_consumer(&f, &hook, &execution, &router, &release, case).await;
            if case != "released" {
                let _ = release.send(());
            }
            stop.request();
            result
        };
        let (exit, result) = futures_util::future::join(host.serve(listener), consumer).await;
        holder
            .join()
            .map_err(|_| "source holder panicked")?
            .map_err(|e| format!("source holder: {e}"))?;
        drop(router);
        drop(capture);
        drop(execution);
        let report = exit.finish(&bound()?).await;
        assert!(
            report.transport_closed && report.endpoint_retired,
            "hook fixture did not close"
        );
        result
    })
}
