//! What waits for approval here, read and answered from the Owner's paired
//! machine over a real connection: only by the Owner, only within the pairing's
//! current scope, and never by a guess when a host cannot report it.
#![cfg(all(
    feature = "remote",
    any(target_os = "linux", target_os = "macos", windows)
))]
use se_core::ops::PendingApprovalView;
use se_host::{
    client::lease::Deadline,
    remote::{auth::VerifiedLocalOwner, keys::ProtectedCredential, session::RevokeGrant, *},
    *,
};
use se_remote::client::ClientConnector;
use se_store::{remote::GrantRecord, *};
use se_types::{
    AgentId, IdempotencyKey, ProjectId, SeError, SessionId,
    approval::{ApprovalGrant, RedactedToolRequest},
};
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
#[path = "support/paired_destination.rs"]
mod paired_destination;
#[path = "support/wave2_host_fixture.rs"]
mod support;
use paired_destination::*;
use support::*;

type R<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SOURCE: RemoteHostId = RemoteHostId(se_types::Sha256::from_bytes([0x55; 32]));

/// One answer as it reached this host's approval queue.
#[derive(Clone, Debug, PartialEq)]
struct Answered {
    id: String,
    exact_id: bool,
    of: Option<(ProjectId, AgentId)>,
    approve: bool,
    reason: Option<String>,
}
#[derive(Default)]
struct Queue {
    waiting: Mutex<Vec<PendingApprovalView>>,
    answered: Mutex<Vec<Answered>>,
    lists: AtomicUsize,
}
impl Queue {
    fn lists(&self) -> usize {
        self.lists.load(Ordering::Relaxed)
    }
    /// Let `waiting` wait here, and return what did.
    fn hold(&self, waiting: Vec<PendingApprovalView>) -> R<Vec<PendingApprovalView>> {
        let mut held = self.waiting.lock().map_err(|_| "poisoned queue")?;
        Ok(std::mem::replace(&mut *held, waiting))
    }
    fn answered(&self) -> R<Vec<Answered>> {
        Ok(self.answered.lock().map_err(|_| "poisoned queue")?.clone())
    }
    fn answer(&self, decision: &OwnerDecision<'_>) -> se_types::Result<PendingApprovalView> {
        let broken = || SeError::invalid("approval", "a pending approval of this agent");
        let mut answered = self.answered.lock().map_err(|_| broken())?;
        answered.push(Answered {
            id: decision.target.into(),
            exact_id: decision.exact_id,
            of: decision.project.cloned().zip(decision.agent.cloned()),
            approve: decision.approve,
            reason: decision.reason.map(str::to_owned),
        });
        let mut waiting = self.waiting.lock().map_err(|_| broken())?;
        let at = waiting
            .iter()
            .position(|view| view.approval_id == decision.target);
        Ok(waiting.remove(at.ok_or_else(broken)?).compact())
    }
}
struct Custody(Arc<Queue>);
impl CustodyExecutor for Custody {
    fn list_approvals(
        &self,
        _: Option<&ProjectId>,
        _: Option<&ProjectId>,
    ) -> se_types::Result<Vec<PendingApprovalView>> {
        let waiting = self.0.waiting.lock();
        self.0.lists.fetch_add(1, Ordering::Relaxed);
        waiting
            .map(|waiting| waiting.clone())
            .map_err(|_| SeError::invalid("fixture", "an intact queue"))
    }
    fn decide_approval<'a>(
        &'a self,
        decision: OwnerDecision<'a>,
        _: &'a Deadline,
    ) -> HostFuture<'a, PendingApprovalView> {
        Box::pin(async move { self.0.answer(&decision) })
    }
    fn execute<'a>(
        &'a self,
        _: se_core::ports::CustodyPlan,
        _: Admission,
        _: &'a Deadline,
    ) -> HostFuture<'a, se_core::ops::AnyOutput> {
        Box::pin(async { Err(SeError::invalid("fixture", "approvals only")) })
    }
    fn shutdown<'a>(&'a self, _: &'a Deadline) -> HostFuture<'a, CustodyShutdown> {
        Box::pin(async {
            Ok(CustodyShutdown {
                complete: true,
                pending: Vec::new(),
            })
        })
    }
}

/// One agent with one waiting approval.
struct Worker {
    target: RemoteTarget,
    approval: String,
}
impl Worker {
    fn new(n: u8) -> R<Self> {
        Ok(Self {
            target: RemoteTarget {
                project: ProjectId::from_parts(1_700_000_010_000, [n; 10])?,
                agent: AgentId::from_parts(1_700_000_010_001, [n; 10])?,
            },
            approval: format!("apr_{n:016x}"),
        })
    }
    fn waiting(&self) -> PendingApprovalView {
        PendingApprovalView {
            approval_id: self.approval.clone(),
            project_id: self.target.project.clone(),
            agent_id: self.target.agent.clone(),
            agent_name: "worker".into(),
            provider: se_types::Provider::Acp,
            tool: "Bash".into(),
            summary: "command: make".into(),
            summary_complete: true,
            request: Some(RedactedToolRequest {
                raw_input: Some(json!({"command": "make"})),
                ..RedactedToolRequest::default()
            }),
            request_complete: true,
            grant: Some(ApprovalGrant::ONE_CALL),
            requested_at: "2026-01-01T00:00:00Z".into(),
            requested_at_us: 1_767_225_600_000_000,
        }
    }
    fn answer(&self, approve: bool) -> RemoteApprovalDecide {
        RemoteApprovalDecide {
            target: self.target.clone(),
            approval_id: self.approval.clone(),
            approve,
            reason: (!approve).then(|| "not now".into()),
            option_id: None,
            form_response: None,
        }
    }
    fn answered(&self, approve: bool) -> Answered {
        let RemoteTarget { project, agent } = self.target.clone();
        Answered {
            id: self.approval.clone(),
            exact_id: true,
            of: Some((project, agent)),
            approve,
            reason: (!approve).then(|| "not now".into()),
        }
    }
}

struct Far {
    first: Worker,
    second: Worker,
    /// Its project is the coordination home, which no pairing reaches.
    chief: Worker,
    wide: Pairing,
    narrow: Pairing,
    reader: Pairing,
}
struct Pairing {
    grant: GrantRecord,
    secret: Arc<FixedSecret>,
}
fn seed_far(f: &Fixture, host: RemoteHostId) -> R<Far> {
    let (first, second, chief) = (Worker::new(1)?, Worker::new(2)?, Worker::new(3)?);
    let pairing = |seed: u8, targets: &[&Worker], verbs: &[RemoteVerb]| -> R<Pairing> {
        let secret = Arc::new(FixedSecret::new(seed));
        let scope = RemoteScope {
            targets: targets.iter().map(|worker| worker.target.clone()).collect(),
            verbs: verbs.to_vec(),
        };
        let grant = make_grant(f, seed, host, SOURCE, secret.digest, scope, now()?)?;
        Ok(Pairing { grant, secret })
    };
    let wide = pairing(40, &[], &[RemoteVerb::List, RemoteVerb::Send])?;
    let narrow = pairing(50, &[&first], &[RemoteVerb::List, RemoteVerb::Send])?;
    let reader = pairing(60, &[], &[RemoteVerb::List])?;
    let (mut store, lease) = direct(f)?;
    for (worker, name) in [(&first, "first"), (&second, "second")] {
        let root = f.options.state_directory.join(name);
        std::fs::create_dir_all(&root)?;
        register_project(f, &mut store, &lease, &worker.target.project, name, &root)?;
    }
    store.append(
        f.batch(
            owner_of(f, &chief),
            Some(fixture::request("chief-home")?),
            vec![EventBody::CoordinationHomeCreated {
                home: chief.target.project.clone(),
                owner: f.owner.clone(),
                name: "Chief of Staff".into(),
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    for worker in [&first, &second, &chief] {
        store.append(
            f.batch(
                owner_of(f, worker),
                Some(fixture::request(&worker.approval)?),
                vec![
                    EventBody::PrincipalRegistered {
                        principal: Actor::Agent(worker.target.agent.clone()),
                        kind: PrincipalKind::Agent,
                        name: "worker".into(),
                        role: "worker".into(),
                        owner: f.owner.clone(),
                        ephemeral: None,
                        created_by: None,
                        expected: Expected::Absent,
                    },
                    process::default_profile(&worker.target.agent),
                ],
            )?,
            &*lease,
        )?;
    }
    for (pairing, tag) in [(&wide, "wide"), (&narrow, "narrow"), (&reader, "reader")] {
        insert_grant(f, &mut store, &lease, &pairing.grant, tag)?;
    }
    store.close()?;
    Ok(Far {
        first,
        second,
        chief,
        wide,
        narrow,
        reader,
    })
}
fn owner_of(f: &Fixture, worker: &Worker) -> Admission {
    f.admission(
        Scope::Project(worker.target.project.clone()),
        Actor::Human(f.owner.clone()),
    )
}

struct Near {
    connector: ClientConnector,
    older: ClientConnector,
    route: RemoteRoute,
}
impl Near {
    async fn connect(&self, pairing: &Pairing) -> R<Arc<dyn RemoteClient>> {
        self.connect_as(pairing, machine_session(&pairing.grant)?)
            .await
    }
    /// A connection whose own machine believes in the scope of `session`.
    async fn connect_as(
        &self,
        pairing: &Pairing,
        session: MachineSession,
    ) -> R<Arc<dyn RemoteClient>> {
        let route = self.route.clone();
        let secret = pairing.secret.clone();
        Ok(self.connector.connect(route, session, secret).await?)
    }
}
fn device() -> RemoteCallContext {
    RemoteCallContext::human_device()
}
fn everything() -> RemoteApprovalList {
    RemoteApprovalList::default()
}
fn ids(listed: &RemoteApprovalListResult) -> Vec<&str> {
    listed
        .approvals
        .iter()
        .map(|view| view.approval_id.as_str())
        .collect()
}
fn refused<T>(result: se_types::Result<T>, because: &str) -> Check {
    match result {
        Ok(_) => Err(format!("not refused; expected: {because}").into()),
        Err(error) if error.to_string().contains(because) => Ok(()),
        Err(error) => Err(format!("refused for another reason than {because}: {error}").into()),
    }
}

/// Protects: an Owner sees each waiting approval whole and answers exactly one
/// by its ID; what no pairing may reach stays hidden and unanswerable.
async fn owner_reads_and_answers(near: &Near, far: &Far, queue: &Queue) -> Check {
    let client = near.connect(&far.wide).await?;
    let listed = client.approvals(device(), everything()).await?;
    assert_eq!(ids(&listed), [&*far.first.approval, &*far.second.approval]);
    assert_eq!(listed.approvals[0], far.first.waiting());
    assert_eq!((listed.omitted_requests, listed.omitted_approvals), (0, 0));

    let compact = RemoteApprovalList {
        targets: vec![far.second.target.clone()],
        compact: true,
    };
    let listed = client.approvals(device(), compact).await?;
    assert_eq!(listed.approvals, [far.second.waiting().compact()]);

    let hidden = client
        .decide_approval(device(), far.chief.answer(true))
        .await;
    refused(hidden, "outside the machine session's scope")?;
    assert!(queue.answered()?.is_empty());

    let denied = client
        .decide_approval(device(), far.second.answer(false))
        .await?;
    assert_eq!(denied.decision, RemoteApprovalDecision::Denied);
    assert_eq!(denied.approval, far.second.waiting().compact());
    assert_eq!(denied.attribution.source, None);
    assert_eq!(queue.answered()?, [far.second.answered(false)]);
    let again = client
        .decide_approval(device(), far.second.answer(true))
        .await;
    refused(again, "a pending approval of this agent")?;
    client.close().await?;
    Ok(())
}

/// Protects: a list packed to its limit is still one the asking machine takes.
/// It measures the whole reply, so two requests of some 65 KiB, or two long
/// summaries in a compact list, are never refused as too large.
async fn packed_lists_stay_inside_their_limit(near: &Near, far: &Far, queue: &Queue) -> Check {
    let client = near.connect(&far.wide).await?;
    let mut kept = None;
    for compact in [false, true] {
        let request = RemoteApprovalList {
            compact,
            ..everything()
        };
        let limit = request.max_bytes();
        // Two approvals that make the reply `size` bytes long.
        let packed = |size: usize| -> R<Vec<PendingApprovalView>> {
            let mut views = [far.first.waiting(), far.second.waiting()];
            let pad = |views: &mut [PendingApprovalView; 2], bytes: [usize; 2]| {
                for (view, bytes) in views.iter_mut().zip(bytes) {
                    let text = "x".repeat(bytes);
                    if compact {
                        view.summary = text;
                    } else if let Some(request) = &mut view.request {
                        request.raw_input = Some(json!(text));
                    }
                }
            };
            pad(&mut views, [0, 0]);
            let bare = RemoteApprovalListResult {
                schema: RemoteApprovalListResult::SCHEMA.into(),
                body: RemoteApprovalListBody {
                    approvals: views
                        .iter()
                        .map(|view| {
                            if compact {
                                view.compact()
                            } else {
                                view.clone()
                            }
                        })
                        .collect(),
                    omitted_requests: 0,
                    omitted_approvals: 0,
                },
            };
            let spare = size - serde_json::to_vec(&bare)?.len();
            pad(&mut views, [spare / 2, spare - spare / 2]);
            Ok(views.into())
        };
        for size in [limit - 64].into_iter().chain(limit - 1..=limit + 8) {
            let before = queue.hold(packed(size)?)?;
            kept.get_or_insert(before);
            let listed = client.approvals(device(), request.clone()).await?;
            let bytes = serde_json::to_vec(&listed)?.len();
            assert!(bytes <= limit, "compact {compact}: {bytes} of {limit}");
            if size == limit - 64 {
                assert_eq!(bytes, size, "compact {compact}: both fit whole");
            }
        }
    }

    // `se remote approve` finds an approval in the compact list, so whatever a
    // full list shows must be there, wherever the last one ends.
    for pad in 0..6 {
        let waiting = (0..400).map(|n| PendingApprovalView {
            approval_id: format!("apr_{n:016x}"),
            summary: "s".repeat(pad),
            ..far.second.waiting()
        });
        queue.hold(waiting.collect())?;
        let full = client.approvals(device(), everything()).await?;
        assert!(full.omitted_approvals > 0, "the full list has to overflow");
        let compact = RemoteApprovalList {
            compact: true,
            ..everything()
        };
        let compact = client.approvals(device(), compact).await?;
        assert!(
            ids(&compact).starts_with(&ids(&full)),
            "summaries of {pad}: {} shown, {} found",
            full.approvals.len(),
            compact.approvals.len()
        );
    }
    queue.hold(kept.unwrap_or_default())?;
    client.close().await?;
    Ok(())
}

/// Protects: the far host checks its own current grant, whatever scope the
/// asking machine claims for itself.
async fn scope_is_the_far_hosts_own(near: &Near, far: &Far, queue: &Queue) -> Check {
    let answered = queue.answered()?;
    let mut forged = machine_session(&far.narrow.grant)?;
    forged.scope.targets.clear();
    let client = near.connect_as(&far.narrow, forged).await?;
    let listed = client.approvals(device(), everything()).await?;
    assert_eq!(ids(&listed), [&*far.first.approval]);
    let foreign = client
        .decide_approval(device(), far.second.answer(true))
        .await;
    refused(foreign, "outside the machine session's scope")?;
    client.close().await?;

    let mut forged = machine_session(&far.reader.grant)?;
    forged.scope.verbs.push(RemoteVerb::Send);
    let client = near.connect_as(&far.reader, forged).await?;
    let listed = client.approvals(device(), everything()).await?;
    assert_eq!(ids(&listed), [&*far.first.approval]);
    let unasked = client
        .decide_approval(device(), far.first.answer(true))
        .await;
    refused(unasked, "does not permit this operation")?;
    client.close().await?;
    assert_eq!(queue.answered()?, answered);
    Ok(())
}

/// Protects: no agent of either machine reads or answers an approval, even over
/// the Owner's widest pairing.
async fn agents_are_refused(near: &Near, far: &Far, queue: &Queue) -> Check {
    let (answered, lists) = (queue.answered()?, queue.lists());
    let source = RemoteSourceSession {
        host: SOURCE,
        project: far.first.target.project.clone(),
        agent: far.first.target.agent.clone(),
        session: SessionId::from_parts(1_700_000_020_000, [7; 10])?,
        generation: se_types::Generation::new(1)?,
        parent: None,
    };
    let agent = || {
        RemoteCallContext::from_verified_source(source.clone(), Arc::new(AtomicBool::new(false)))
    };
    let client = near.connect(&far.wide).await?;
    let read = client.approvals(agent(), everything()).await;
    refused(read, "only the Owner reads and answers approvals")?;
    for approve in [true, false] {
        let answer = client
            .decide_approval(agent(), far.first.answer(approve))
            .await;
        refused(answer, "only the Owner reads and answers approvals")?;
    }
    assert_eq!((queue.answered()?, queue.lists()), (answered, lists));

    // How a helper ended is told to the agent that sent it, and to nobody else.
    let outcome = RemoteHelperOutcome {
        target: far.first.target.clone(),
        session: SessionId::from_parts(1_700_000_020_001, [8; 10])?,
    };
    let told = client.helper_outcome(device(), outcome).await;
    refused(told, "only the agent that started a helper")?;
    client.close().await?;
    Ok(())
}

/// Protects: a host that never named the capability is not asked, so its queue
/// reads as unsupported, not as empty, and the connection stays good.
async fn an_older_host_is_not_asked(near: &Near, far: &Far, queue: &Queue) -> Check {
    let (answered, lists) = (queue.answered()?, queue.lists());
    let client = near
        .older
        .connect(
            near.route.clone(),
            machine_session(&far.wide.grant)?,
            far.wide.secret.clone(),
        )
        .await?;
    let unsupported = se_remote::approvals_unsupported().to_string();
    refused(client.approvals(device(), everything()).await, &unsupported)?;
    let answer = client
        .decide_approval(device(), far.first.answer(true))
        .await;
    refused(answer, &unsupported)?;
    assert_eq!((queue.answered()?, queue.lists()), (answered, lists));
    let agents = RemoteList {
        targets: vec![far.first.target.clone()],
        cursor: None,
        limit: 20,
        budget: 32_768,
    };
    let listed = client.list(device(), agents).await?;
    assert_eq!(listed.agents.items().len(), 1);
    client.close().await?;
    Ok(())
}

#[test]
fn only_the_paired_owner_reads_and_answers_what_waits_here() -> Check {
    let initialized = initialize_host_process()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(run(initialized, rt.handle().clone()))
}

async fn run(initialized: HostProcessInitialization, handle: tokio::runtime::Handle) -> Check {
    let f = Fixture::new()?;
    seed(&f)?;
    let state = f.options.state_directory.clone();
    let owner = VerifiedLocalOwner::from_native(
        &f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        &se_core::admission::HumanTerminal::OutsideAgentTree,
    )?;
    let files: Arc<dyn StateFiles> = Arc::new(se_host::state_files::Files::open(&state)?);
    let key = state.join("remote-keys").join("host");
    let key = Arc::new(ProtectedCredential::initialize(&owner, files.clone(), key)?);
    let host = RemoteHostId(se_types::Sha256::from_bytes(key.credential_sha256()));
    let far = seed_far(&f, host)?;
    let queue = Arc::new(Queue::default());
    *queue.waiting.lock().map_err(|_| "poisoned queue")? = [&far.first, &far.second, &far.chief]
        .map(Worker::waiting)
        .to_vec();

    let mut runtime =
        HostedRuntime::prepare(initialized, start(&f)?, handle.clone(), &bound()?).await?;
    let local = runtime.listen(handle, &bound()?).await?;
    let (_, activity) = tokio::sync::watch::channel(0);
    runtime.install_custody(Arc::new(Custody(queue.clone())), activity)?;
    let stop = runtime.local_stop();
    let remote = start_remote_listener(&f, &runtime, &owner, files, key, host)?;
    let connector = |names_capabilities| {
        ClientConnector::new(Arc::new(LoopbackPeer {
            security: remote.security.clone(),
            names_capabilities,
        }))
    };
    let near = Near {
        connector: connector(true),
        older: connector(false),
        route: RemoteRoute {
            forward: None,
            address: remote.addr,
            host,
        },
    };
    let consumer = async {
        let result: Check = async {
            owner_reads_and_answers(&near, &far, &queue).await?;
            scope_is_the_far_hosts_own(&near, &far, &queue).await?;
            agents_are_refused(&near, &far, &queue).await?;
            an_older_host_is_not_asked(&near, &far, &queue).await?;
            packed_lists_stay_inside_their_limit(&near, &far, &queue).await?;

            let client = near.connect(&far.wide).await?;
            let revoke = RevokeGrant {
                grant: far.wide.grant.grant.clone(),
                expected_revision: far.wide.grant.authority_revision,
                key: IdempotencyKey::new("revoke-wide")?,
            };
            let answered = queue.answered()?;
            remote.security.revoke(owner, revoke).await?;
            let read = client.approvals(device(), everything()).await;
            require(read.is_err(), "a revoked pairing read approvals")?;
            let answer = client
                .decide_approval(device(), far.first.answer(true))
                .await;
            require(answer.is_err(), "a revoked pairing answered an approval")?;
            assert_eq!(queue.answered()?, answered);
            Ok(())
        }
        .await;
        let _ = remote.stop_tx.send(true);
        stop.request();
        result
    };
    let (exit, result) = join(runtime.serve(local), consumer).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), remote.task).await;
    let _ = exit.finish(&bound()?).await;
    result
}
