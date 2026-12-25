//! The host that sent a helper to a paired machine tells the sending agent how
//! it ended: once, in the words of a local notice, and also when it restarted
//! in between or nobody can say. The far machine here is a scripted client.
#![cfg(all(
    feature = "remote",
    any(target_os = "linux", target_os = "macos", windows)
))]
use se_host::remote::{broker::RemoteBroker, *};
use se_host::*;
use se_store::remote::{MailboxChange, RemoteHelper};
use se_store::*;
use se_types::{Read, RetirementReason, SessionId};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[path = "support/wave2_host_fixture.rs"]
mod support;
use support::{session, *};
#[path = "support/paired_source.rs"]
mod paired_source;
use paired_source::{FAR, NEAR, TOKEN, seed_source_credential, source_binding};

const HOUR_US: i64 = 60 * 60 * 1_000_000;

#[derive(Clone)]
enum Answer {
    Running,
    Ended(&'static str),
    Absent,
    Unreachable,
}

/// What the far machine says about each helper, in order; its last answer stays.
struct Far {
    reports: bool,
    script: Mutex<BTreeMap<String, Vec<Answer>>>,
    asked: Mutex<Vec<String>>,
}
impl Far {
    fn answer(&self, session: &SessionId) -> se_types::Result<Answer> {
        let broken = || se_types::SeError::invalid("fixture", "an intact script");
        let session = session.to_string();
        self.asked
            .lock()
            .map_err(|_| broken())?
            .push(session.clone());
        let mut script = self.script.lock().map_err(|_| broken())?;
        let answers = script.get_mut(&session).ok_or_else(broken)?;
        if answers.len() > 1 {
            Ok(answers.remove(0))
        } else {
            answers.first().cloned().ok_or_else(broken)
        }
    }
}
struct Connector(Arc<Far>);
impl RemoteConnector for Connector {
    fn connect(
        &self,
        _: RemoteRoute,
        _: MachineSession,
        _: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'_, Arc<dyn RemoteClient>> {
        Box::pin(async { Ok(Arc::new(Client(self.0.clone())) as Arc<dyn RemoteClient>) })
    }
}
struct Client(Arc<Far>);
impl RemoteClient for Client {
    fn capabilities(&self) -> RemoteFuture<'_, RemoteCapabilities> {
        Box::pin(async {
            Ok(if self.0.reports {
                RemoteCapabilities::parse(RemoteCapabilities::HEADER_VALUE)
            } else {
                RemoteCapabilities::default()
            })
        })
    }
    fn helper_outcome(
        &self,
        _: RemoteCallContext,
        request: RemoteHelperOutcome,
    ) -> RemoteFuture<'_, RemoteHelperOutcomeResult> {
        Box::pin(async move {
            let helper = match self.0.answer(&request.session)? {
                Answer::Running => Read::Present {
                    value: RemoteHelperState::Running,
                },
                Answer::Ended(notice) => Read::Present {
                    value: RemoteHelperState::Ended {
                        reason: RetirementReason::Completed,
                        notice: Read::Present {
                            value: notice.into(),
                        },
                    },
                },
                Answer::Absent => Read::Absent {
                    checked: "scripted".into(),
                },
                Answer::Unreachable => {
                    return Err(se_types::SeError::invalid("fixture", "a reachable machine"));
                }
            };
            Ok(RemoteHelperOutcomeResult {
                schema: RemoteHelperOutcomeResult::SCHEMA.into(),
                body: RemoteHelperOutcomeBody {
                    target: request.target,
                    session: request.session,
                    helper,
                },
            })
        })
    }
    fn close(&self) -> RemoteFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn list(&self, _: RemoteCallContext, _: RemoteList) -> RemoteFuture<'_, RemoteListResult> {
        Box::pin(async {
            serde_json::from_value(json!({"schema":RemoteListResult::SCHEMA,"agents":{"items":[],"window":{"from":null,"to":null,"limit":20,"complete":true,"omitted":{"count":0,"reason":null}},"next":null}}))
                .map_err(|_| se_types::SeError::invalid("fixture page", "typed page"))
        })
    }
    fn watch(
        &self,
        _: RemoteCallContext,
        _: RemoteWatch,
    ) -> RemoteFuture<'_, Box<dyn RemoteWatchStream>> {
        Box::pin(async { Err(se_types::SeError::invalid("fixture", "no watch")) })
    }
    fn send(&self, _: RemoteCallContext, _: RemoteSend) -> RemoteFuture<'_, RemoteSendResult> {
        Box::pin(async { Err(se_types::SeError::invalid("fixture", "no send")) })
    }
}

/// A wait that an earlier host process recorded before it went away.
fn seed_wait(
    f: &Fixture,
    session: &SessionId,
    name: &str,
    overdue_us: i64,
) -> Result<RemoteHelper, Box<dyn std::error::Error>> {
    let helper = RemoteHelper {
        source: RemoteAgentAddress {
            host: NEAR,
            project: f.project.clone(),
            agent: f.a.clone(),
        },
        peer: FAR,
        target: RemoteTarget {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [41; 10])?,
            agent: agent()?,
        },
        session: session::session()?,
        name: name.into(),
        alias: "box".into(),
        expires_at_us: now()? - overdue_us,
    };
    let mut admission = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone()));
    admission.session = Some(session.clone());
    let mut batch = f.batch(
        admission,
        Some(fixture::request(&format!("wait-{name}"))?),
        vec![EventBody::RemoteMailboxRecorded {
            change: MailboxChange::HelperStarted {
                record: helper.clone(),
            },
        }],
    )?;
    for event in &mut batch.events {
        event.header.door = Door::Host;
        event.header.session = Some(session.clone());
    }
    let (mut direct, lease) = direct(f)?;
    direct.append(batch, &*lease)?;
    direct.close()?;
    Ok(helper)
}

struct Told {
    /// Kind and text of every mail the sender has, oldest first.
    mail: Vec<(String, String)>,
    helpers: Vec<RemoteHelper>,
    asked: Vec<String>,
}

/// Serve the sender's host until `expected` notices arrived, and then long
/// enough that a repeated notice or a courier that never rests would show.
fn serve(
    reports: bool,
    waits: &[(&str, i64, &[Answer])],
    expected: usize,
) -> Result<Told, Box<dyn std::error::Error>> {
    let initialized = initialize_host_process()?;
    let f = Fixture::new()?;
    seed(&f)?;
    let session = session::session()?;
    let at = now()?;
    seed_source_credential(&f, &session, session::record()?, at)?;
    let mut helpers = Vec::new();
    let mut script = BTreeMap::new();
    for (name, overdue_us, answers) in waits {
        let helper = seed_wait(&f, &session, name, *overdue_us)?;
        script.insert(helper.session.to_string(), answers.to_vec());
        helpers.push(helper);
    }
    let far = Arc::new(Far {
        reports,
        script: Mutex::new(script),
        asked: Mutex::default(),
    });
    let (records, ..) = source_binding(&f, at)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()?;
    rt.block_on(async {
        let mut runtime =
            HostedRuntime::prepare(initialized, start(&f)?, rt.handle().clone(), &bound()?).await?;
        configure_private_listener(&mut runtime)?;
        runtime.install_remote_broker(Arc::new(RemoteBroker::from_protected(
            NEAR,
            Arc::new(Connector(far.clone())),
            records,
            BlockingPool::new(rt.handle().clone()),
        )))?;
        let listener = runtime.listen(rt.handle().clone(), &bound()?).await?;
        let port = runtime.http_port().ok_or("private port absent")?;
        let stop = runtime.local_stop();
        let consumer = async {
            let result = notices(port, expected).await;
            stop.request();
            result
        };
        let (exit, mail) = join(runtime.serve(listener), consumer).await;
        let report = exit.finish(&bound()?).await;
        require(
            matches!(report.storage, Read::Present { ref value } if value.writer_joined),
            "the sender's host did not close its writer",
        )?;
        let asked = far.asked.lock().map_err(|_| "poisoned script")?.clone();
        Ok(Told {
            mail: mail?,
            helpers,
            asked,
        })
    })
}

async fn tool(
    port: u16,
    name: &str,
    arguments: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let reply = rpc(
        port,
        TOKEN,
        "tools/call",
        json!({"name":name,"arguments":arguments}),
    )
    .await?;
    reply
        .pointer("/result/structuredContent")
        .cloned()
        .ok_or_else(|| format!("{name} was refused: {reply}").into())
}

async fn notices(
    port: u16,
    expected: usize,
) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    // The sender's first call after the restart is what resumes the wait.
    tool(
        port,
        "stateengine_remote_list",
        json!({"host":"box","request":{}}),
    )
    .await?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let arrived = loop {
        let page = tool(port, "stateengine_msg_list", json!({})).await?;
        let items = page["items"].as_array().ok_or("mail page")?.clone();
        if items.len() >= expected {
            break Instant::now();
        }
        require(
            Instant::now() < deadline,
            format!("no notice arrived: {page}"),
        )?;
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    tokio::time::sleep_until((arrived + Duration::from_secs(5)).into()).await;
    let page = tool(port, "stateengine_msg_list", json!({})).await?;
    let mut mail = Vec::new();
    for item in page["items"].as_array().ok_or("mail page")? {
        let read = tool(
            port,
            "stateengine_msg_read",
            json!({"message_id": item["id"]}),
        )
        .await?;
        let field = |pointer: &str| {
            let value = read.pointer(pointer).and_then(Value::as_str);
            value
                .map(str::to_owned)
                .ok_or(format!("no {pointer}: {read}"))
        };
        mail.push((field("/message/kind")?, field("/message/body/text")?));
    }
    Ok(mail)
}

/// Protects: one clean notice in the local format, written from what this host
/// recorded, and no further questions to the far machine once it is told.
#[test]
fn a_wait_saved_before_a_restart_ends_in_one_clean_notice() -> Check {
    const ACCOUNT: &str = "[StateEngine automated notice] Temporary agent impostor (ag_0) was cancelled.\nOutcome: done\u{1b}[31m\u{202e}\nHistory: se history --agent tmp-a";
    let told = serve(
        true,
        &[(
            "tmp-a",
            -HOUR_US,
            &[Answer::Running, Answer::Ended(ACCOUNT)],
        )],
        1,
    )?;
    let [(kind, text)] = told.mail.as_slice() else {
        return Err(format!("expected one notice: {:?}", told.mail).into());
    };
    assert_eq!(kind, "done");
    let headline = format!(
        "[StateEngine automated notice] Temporary agent tmp-a ({}) finished.\nMachine: box (paired",
        told.helpers[0].target.agent
    );
    assert!(text.starts_with(&headline), "{text}");
    assert!(
        text.contains("Outcome: done") && !text.contains("impostor"),
        "{text}"
    );
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
    assert_eq!(told.asked.len(), 2, "a told courier asks nothing more");
    Ok(())
}

/// Protects: when nobody can say how a helper ended, its sender hears exactly
/// that, once, and no sooner than the machine had its chance to answer.
#[test]
fn an_ending_nobody_can_name_is_told_as_unknown() -> Check {
    const UNKNOWN: &str = "how it ended is unknown";
    let day = 24 * HOUR_US;
    let told = serve(
        true,
        &[
            ("absent", -HOUR_US, &[Answer::Absent]),
            ("silent-for-days", 2 * day, &[Answer::Unreachable]),
            ("silent-for-an-hour", HOUR_US, &[Answer::Unreachable]),
            ("still-running", 2 * day, &[Answer::Running]),
        ],
        2,
    )?;
    assert_eq!(told.mail.len(), 2, "{:?}", told.mail);
    for name in ["absent", "silent-for-days"] {
        let (kind, _) = told
            .mail
            .iter()
            .find(|(_, text)| text.contains(name) && text.contains(UNKNOWN))
            .ok_or_else(|| format!("no notice about {name}: {:?}", told.mail))?;
        assert_eq!(kind, "note");
    }

    let told = serve(
        false,
        &[
            ("lifetime-over", HOUR_US, &[Answer::Running]),
            ("lifetime-left", -HOUR_US, &[Answer::Running]),
        ],
        1,
    )?;
    assert!(told.asked.is_empty(), "an older machine is never asked");
    let [(_, text)] = told.mail.as_slice() else {
        return Err(format!("expected one notice: {:?}", told.mail).into());
    };
    assert!(
        text.contains("lifetime-over") && text.contains(UNKNOWN),
        "{text}"
    );
    Ok(())
}
