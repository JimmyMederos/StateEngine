//! The owner Node import runs end to end through the real hosted writer: a
//! valid synthetic history persists and reads back honestly, a malformed
//! registry row refuses cleanly without touching the store, signed or
//! pre-epoch timestamps never persist, and a repeat import stays idempotent.
#![cfg(all(feature = "import", feature = "listener"))]

use se_core::ops::{ImportReceipt, store_import::ImportFamilyReceipt};
use se_host::{
    client::{BlockingIpcClient, ClientOptions, lease::ClientCredential, lease::Deadline},
    *,
};
use se_store::*;
use se_types::{AgentId, EventId, HumanId, IdempotencyKey, MessageId, ProjectId, Read, Secret};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
#[path = "support/wave2_host_fixture.rs"]
mod support;
use support::*;

/// The import host's only native capability: the current owner's safe default
/// provider profile for adopted agents. It runs no launches and holds no
/// lifecycles, so its shutdown is trivially complete.
struct ImportCustody;

impl CustodyExecutor for ImportCustody {
    fn execute<'a>(
        &'a self,
        _: se_core::ports::CustodyPlan,
        _: Admission,
        _: &'a Deadline,
    ) -> HostFuture<'a, se_core::ops::AnyOutput> {
        Box::pin(async {
            Err(se_types::SeError::invalid(
                "fixture",
                "the import host has no launch custody",
            ))
        })
    }
    fn shutdown<'a>(&'a self, _: &'a Deadline) -> HostFuture<'a, CustodyShutdown> {
        Box::pin(async {
            Ok(CustodyShutdown {
                complete: true,
                pending: Vec::new(),
            })
        })
    }
    fn import_profiles(&self) -> se_types::Result<Vec<Profile>> {
        Ok(vec![Profile {
            provider_settings: Default::default(),
            provider: Provider::Claude,
            harness: None,
            model: None,
            permission: PermissionProfile::WorkspaceWrite,
            named_profile: "default".into(),
            effort: None,
            external: false,
        }])
    }
}

/// One throwaway retained Node source copy; every identity and byte is
/// synthetic, and the layout mirrors a real Node data directory.
struct NodeSource {
    root: PathBuf,
    registry: PathBuf,
    events: PathBuf,
    messages: PathBuf,
    project: ProjectId,
    agent_a: AgentId,
    agent_b: AgentId,
    human: HumanId,
    owner: HumanId,
    message: MessageId,
}

fn node_source(f: &Fixture) -> Result<NodeSource, Box<dyn std::error::Error>> {
    let root = f.home.join("node-source");
    let state = root.join(".stateengine");
    fs::create_dir_all(&state)?;
    let project = ProjectId::from_parts(1_700_000_000_000 + serial(), [7; 10])?;
    let agent_a = agent()?;
    let agent_b = agent()?;
    let human = HumanId::from_parts(1_700_000_000_000 + serial(), [8; 10])?;
    let message = message()?;
    // The floor directory name is the exact slug/digest pair discovery derives
    // from the project ID spelling.
    let text = project.as_str();
    let slug: String = text
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let slug: String = slug.chars().take(40).collect();
    let suffix = se_types::hex_lower(&Sha256::digest(text.as_bytes()));
    let floor = state.join(format!("{slug}-{}", &suffix[..16]));
    fs::create_dir_all(floor.join("seats"))?;
    let repo = root.join("repo");
    fs::create_dir(&repo)?;
    let registry = state.join("projects.jsonl");
    write_registry(&registry, &project, f.owner.as_str(), &repo)?;
    write_humans(
        &state.join("humans.jsonl"),
        f.owner.as_str(),
        human.as_str(),
    )?;
    let events = floor.join("events.jsonl");
    write_ledger(&events, f.owner.as_str(), &agent_a, &agent_b)?;
    let messages = floor.join("seats").join("messages.jsonl");
    write_messages(
        &messages,
        message.as_str(),
        agent_a.as_str(),
        agent_b.as_str(),
    )?;
    Ok(NodeSource {
        root,
        registry,
        events,
        messages,
        project,
        agent_a,
        agent_b,
        human,
        owner: f.owner.clone(),
        message,
    })
}

fn write_registry(
    path: &Path,
    project: &ProjectId,
    owner: &str,
    repo: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let registration = json!({
        "project_id": project.as_str(),
        "revision": 1,
        "record_type": "project-registration",
        "owner_human_id": owner,
        "repo_root": repo.to_str().ok_or("non-UTF8 fixture root")?,
        "name": "Synthetic Import Project",
        "schema_version": 1,
        "ts": "2024-01-10T09:00:00.000Z",
    });
    fs::write(path, format!("{registration}\n")).map_err(Into::into)
}

fn write_humans(path: &Path, owner: &str, human: &str) -> Result<(), Box<dyn std::error::Error>> {
    let owner_row = json!({
        "record_type": "human-minted",
        "schema_version": 1,
        "human_id": owner,
        "display_name": "Synthetic Legacy Owner",
        "created_at": "2024-01-09T09:00:00.000Z",
    });
    let historical_row = json!({
        "record_type": "human-minted",
        "schema_version": 1,
        "human_id": human,
        "display_name": "Synthetic Historical Human",
        "created_at": "2024-01-09T09:30:00.000Z",
    });
    fs::write(path, format!("{owner_row}\n{historical_row}\n")).map_err(Into::into)
}

fn write_ledger(
    path: &Path,
    owner: &str,
    agent_a: &AgentId,
    agent_b: &AgentId,
) -> Result<(), Box<dyn std::error::Error>> {
    let created = |agent_id: &AgentId, name: &str| {
        json!({
            "type": "agent.created",
            "agent_id": agent_id.as_str(),
            "agent_name": name,
            "agent_role": "tester",
            "actor_type": "human",
            "actor_id": owner,
            "owner_human_id": owner,
            "origin_model": "synthetic-model",
            "description": "throwaway fixture agent",
            "created_by": owner,
            "permissions": {"can_create": false},
        })
    };
    let alpha = json!({"schema_version": 1, "seq": 1, "txn_id": "txn-alpha", "ts": "2024-01-11T10:00:00.000Z", "events": [created(agent_a, "Synthetic Worker A")]});
    let beta = json!({"schema_version": 1, "seq": 2, "txn_id": "txn-beta", "ts": "2024-01-12T10:00:00.000Z", "events": [created(agent_b, "Synthetic Worker B")]});
    let gamma = json!({
        "schema_version": 1,
        "seq": 3,
        "txn_id": "txn-gamma",
        "ts": "2024-01-13T10:00:00.000Z",
        "events": [{
            "type": "decision.proposed",
            "actor_type": "human",
            "actor_id": owner,
            "decision_id": "dec_00000000-0000-7000-8000-000000000001",
            "title": "Synthetic retired decision",
        }],
    });
    fs::write(path, format!("{alpha}\n{beta}\n{gamma}\n")).map_err(Into::into)
}

fn write_messages(
    path: &Path,
    message: &str,
    from: &str,
    to: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mail = json!({
        "record_type": "message",
        "msg_id": message,
        "ts": "2024-01-14T10:00:00.000Z",
        "from_seat": from,
        "to_seat": to,
        "kind": "note",
        "body": "synthetic imported note",
        "refs": [],
    });
    fs::write(path, format!("{mail}\n")).map_err(Into::into)
}

/// The machine credential fixture plus the current owner principal an import
/// adopts; both are prerequisites of a real hosted owner import.
fn seed_owner(f: &Fixture) -> Check {
    seed(f)?;
    let (mut d, lease) = direct(f)?;
    d.append(
        f.batch(
            f.owner_project(),
            Some(request("history-import-owner")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Human(f.owner.clone()),
                kind: PrincipalKind::Human,
                owner: f.owner.clone(),
                created_by: None,
                name: "Synthetic Import Owner".into(),
                role: "project owner".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    d.close()?;
    Ok(())
}

/// One real embedded host with its loopback IPC endpoint and the import
/// custody installed; every test exchanges through the native client.
struct ImportHost {
    rt: tokio::runtime::Runtime,
    endpoint: EndpointRecord,
    stop: LocalStop,
    task: Option<tokio::task::JoinHandle<HostServeExit>>,
}

impl ImportHost {
    fn start(f: &Fixture) -> Result<Self, Box<dyn std::error::Error>> {
        let initialized = initialize_host_process()?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let (endpoint, stop, task) = rt.block_on(async {
            let mut runtime =
                HostedRuntime::prepare(initialized, start(f)?, rt.handle().clone(), &bound()?)
                    .await?;
            let listener = runtime.listen(rt.handle().clone(), &bound()?).await?;
            let endpoint = listener.endpoint().clone();
            let (_, activity) = tokio::sync::watch::channel(0);
            runtime.install_custody(Arc::new(ImportCustody), activity)?;
            let stop = runtime.local_stop();
            let task = tokio::spawn(runtime.serve(listener));
            Ok::<_, Box<dyn std::error::Error>>((endpoint, stop, task))
        })?;
        Ok(Self {
            rt,
            endpoint,
            stop,
            task: Some(task),
        })
    }

    /// One owner `store.import_node` exchange; the host runs the real import.
    fn import(&self, source: &NodeSource, key: &str) -> Result<ImportReceipt, se_types::SeError> {
        let options = ClientOptions {
            expected_generation: Some(self.endpoint.generation),
            timeout: Duration::from_secs(60),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let mut connection = BlockingIpcClient::connect_authenticated(
            &self.endpoint,
            ClientCredential::Machine(Secret::new(vec![23; 32])?),
            positive(1_048_576)
                .map_err(|_| se_types::SeError::invalid("reply budget", "a positive bound"))?,
            &options,
        )?;
        let idempotency_key = IdempotencyKey::new(key)?;
        let envelope = IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: self.endpoint.generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request: IpcRequest::Operation(RawOperation {
                name: "store.import_node".into(),
                arguments: json!({
                    "from_node": source.root.to_str().ok_or_else(|| {
                        se_types::SeError::invalid("Node source path", "a UTF-8 fixture root")
                    })?,
                    "source_owner": source.owner.as_str(),
                    "human_mappings": [],
                    "idempotency_key": idempotency_key.as_str(),
                }),
                key: Some(idempotency_key),
            }),
        };
        let output = connection.exchange(envelope, &options)?;
        if output.schema != "se.import/v1" {
            return Err(se_types::SeError::invalid(
                "import output family",
                &output.schema,
            ));
        }
        serde_json::from_value(output.value)
            .map_err(|e| se_types::SeError::invalid("import receipt", &e.to_string()))
    }

    /// Stop the host, join its serve loop and prove the cleanup report.
    fn finish(mut self) -> Check {
        self.stop.request();
        let task = self
            .task
            .take()
            .ok_or("the import host serve task is missing")?;
        let exit = self.rt.block_on(task)?;
        let report = self.rt.block_on(exit.finish(&bound()?));
        require(
            report.transport_closed && report.endpoint_retired,
            "import host cleanup incomplete",
        )
    }
}

fn source_scope(f: &Fixture, source: &NodeSource) -> ReadScope {
    ReadScope {
        admission: f.admission(
            Scope::Project(source.project.clone()),
            Actor::Human(f.owner.clone()),
        ),
        visibility: Visibility::Owner,
    }
}

fn owner_snapshot(
    f: &Fixture,
    scope: ReadScope,
) -> Result<SqliteSnapshot, Box<dyn std::error::Error>> {
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    Ok(reader.snapshot(scope)?)
}

fn history_query() -> HistoryQuery {
    HistoryQuery {
        agent: None,
        session: None,
        kinds: vec![],
        families: vec![],
        transcript: TranscriptFilter::All,
        since: None,
        direction: HistoryDirection::OldestFirst,
    }
}

fn all_events(
    snapshot: &mut SqliteSnapshot,
) -> Result<Vec<StoredEvent>, Box<dyn std::error::Error>> {
    let mut events = Vec::new();
    let mut after = None;
    loop {
        let page = snapshot.history(history_query(), budget(100, 1_048_576, after.take())?)?;
        events.extend(page.items().iter().cloned());
        match page.next() {
            Some(next) => after = Some(next.clone()),
            None => break,
        }
    }
    Ok(events)
}

/// The adopted projections plus the full stored events of both read scopes,
/// so a repeat import can be proven not to duplicate or rewrite a single
/// event and its one new registry binding can be inspected.
struct AdoptedState {
    projects: usize,
    principals: usize,
    project_events: Vec<StoredEvent>,
    registry_events: Vec<StoredEvent>,
}

fn event_ids(events: &[StoredEvent]) -> Vec<EventId> {
    events
        .iter()
        .map(|event| event.header.event.clone())
        .collect()
}

fn adopted_state(
    f: &Fixture,
    source: &NodeSource,
) -> Result<AdoptedState, Box<dyn std::error::Error>> {
    let mut project = owner_snapshot(f, source_scope(f, source))?;
    let projects = project
        .projects(budget(100, 1_048_576, None)?)
        .map_err(|e| e.to_string())?;
    let principals = project
        .principals(budget(100, 1_048_576, None)?)
        .map_err(|e| e.to_string())?;
    let counts = (projects.items().len(), principals.items().len());
    let project_events = all_events(&mut project)?;
    project.close()?;
    let registry = ReadScope {
        admission: f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        visibility: Visibility::Owner,
    };
    let mut registry = owner_snapshot(f, registry)?;
    let registry_events = all_events(&mut registry)?;
    registry.close()?;
    Ok(AdoptedState {
        projects: counts.0,
        principals: counts.1,
        project_events,
        registry_events,
    })
}

fn family<'a>(receipt: &'a ImportReceipt, name: &str) -> Result<&'a ImportFamilyReceipt, String> {
    receipt
        .families
        .iter()
        .find(|family| family.family == name)
        .ok_or_else(|| format!("the receipt omits the {name} family"))
}

/// The receipt of a valid synthetic import: one run, honest family counts,
/// and no omitted leaf reported present.
fn assert_receipt(receipt: &ImportReceipt) -> Check {
    require(
        receipt.complete,
        "the synthetic import reported incompleteness",
    )?;
    require(
        receipt.originals_retained,
        "the import did not retain its original source",
    )?;
    require(
        !receipt.import_id.is_empty(),
        "the import receipt lost its run identity",
    )?;
    require(
        receipt.resume.is_empty(),
        "a source without sessions reported resume facts",
    )?;
    let registry = family(receipt, "projects")?;
    require(
        registry.state == "present" && registry.imported == 1,
        format!("the registry did not import exactly one registration: {registry:?}"),
    )?;
    let owners = family(receipt, "owners")?;
    require(
        owners.state == "present" && owners.imported == 1 && owners.duplicate == 1,
        format!("the owners family miscounted its rows: {owners:?}"),
    )?;
    let agents = family(receipt, "agents")?;
    require(
        agents.state == "present" && agents.read == 3 && agents.imported == 3,
        format!("the ledger did not import all three source rows: {agents:?}"),
    )?;
    let messages = family(receipt, "messages")?;
    require(
        messages.state == "present" && messages.imported == 1,
        format!("the message did not import: {messages:?}"),
    )?;
    for name in ["profiles", "working_state", "turns"] {
        let absent = family(receipt, name)?;
        require(
            absent.state == "absent",
            format!("an omitted source leaf was not reported absent: {absent:?}"),
        )?;
    }
    Ok(())
}

/// Protects: a valid synthetic Node history imports through the real hosted
/// writer, and every adopted identity, the message and the default profiles
/// read back exactly as recorded.
#[test]
fn a_valid_synthetic_node_import_persists_and_reads_back_honestly() -> Check {
    let f = Fixture::new()?;
    seed_owner(&f)?;
    let source = node_source(&f)?;
    let host = ImportHost::start(&f)?;
    let outcome = (|| -> Check {
        let receipt = host.import(&source, "history-import-first")?;
        assert_receipt(&receipt)?;

        let mut snapshot = owner_snapshot(&f, source_scope(&f, &source))?;
        let project = present(
            snapshot
                .project(source.project.clone())
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let EventBody::ProjectRegistered { name, .. } = &project.current.body else {
            return Err("the imported project is not registered".into());
        };
        require(
            name == "Synthetic Import Project",
            "the project name did not survive the import",
        )?;
        for (principal, name) in [
            (Actor::Agent(source.agent_a.clone()), "Synthetic Worker A"),
            (Actor::Agent(source.agent_b.clone()), "Synthetic Worker B"),
            (
                Actor::Human(source.human.clone()),
                "Synthetic Historical Human",
            ),
        ] {
            let record = present(
                snapshot
                    .principal(principal.clone())
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let EventBody::PrincipalRegistered { name: saved, .. } = &record.current.body else {
                return Err("an imported principal is not registered".into());
            };
            require(saved == name, "a principal name did not survive the import")?;
        }
        let mail = present(
            snapshot
                .message(source.message.clone())
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        require(
            mail.sender == Actor::Agent(source.agent_a.clone())
                && mail.recipient == Actor::Agent(source.agent_b.clone())
                && mail.kind == "note"
                && mail.quiet,
            "the imported message lost its recorded attribution",
        )?;
        match &mail.body {
            StoredText::Present(text) => require(
                text == "synthetic imported note",
                "the imported message body changed",
            )?,
            StoredText::Erased { .. } => return Err("a fresh import erased its own body".into()),
        }
        for agent in [&source.agent_a, &source.agent_b] {
            require(
                present(snapshot.profile(agent.clone()).map_err(|e| e.to_string())?).is_ok(),
                "an adopted agent did not receive the owner's default profile",
            )?;
        }
        // Only the payload-bearing retention witnesses the decision itself;
        // the owner and correspondence markers of the same family carry no bytes.
        let retired = all_events(&mut snapshot)?
            .into_iter()
            .filter(|event| {
                matches!(
                    &event.body,
                    EventBody::LegacyRetained {
                        family,
                        bytes: Some(_),
                        ..
                    } if *family == ImportFamily::Decisions
                )
            })
            .count();
        require(
            retired == 1,
            "the fixture's retired decision was not retained exactly once as inert history",
        )?;
        snapshot.close()?;
        Ok(())
    })();
    host.finish()?;
    outcome
}

/// Protects: a malformed registry row refuses the whole import with its exact
/// subject, and no project or import bookkeeping reaches the store.
#[test]
fn a_malformed_registry_row_refuses_cleanly_without_touching_the_store() -> Check {
    let f = Fixture::new()?;
    seed_owner(&f)?;
    let source = node_source(&f)?;
    let valid = fs::read_to_string(&source.registry)?;
    let malformed = format!("{valid}{{not json\n{valid}");
    fs::write(&source.registry, malformed)?;
    let host = ImportHost::start(&f)?;
    let outcome = (|| -> Check {
        let error = host
            .import(&source, "history-import-malformed")
            .err()
            .ok_or("a malformed registry row was accepted")?;
        let text = error.to_string();
        require(
            text.contains("Node project registry"),
            format!("the registry refusal does not name its source: {text}"),
        )?;
        require(
            text.contains("source-malformed-json"),
            format!("the registry refusal does not name the row code: {text}"),
        )?;
        let mut snapshot = owner_snapshot(&f, source_scope(&f, &source))?;
        let projects = snapshot
            .projects(budget(100, 1_048_576, None)?)
            .map_err(|e| e.to_string())?;
        require(
            !projects.items().iter().any(|record| {
                matches!(
                    &record.current.body,
                    EventBody::ProjectRegistered { project, .. } if *project == source.project
                )
            }),
            "the refused import adopted the source project",
        )?;
        let recorded = all_events(&mut snapshot)?
            .into_iter()
            .filter(|event| event.header.door == Door::Import)
            .count();
        require(
            recorded == 0,
            format!("the refused import committed {recorded} import events"),
        )?;
        snapshot.close()?;
        let registry_scope = ReadScope {
            admission: f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            visibility: Visibility::Owner,
        };
        let mut registry = owner_snapshot(&f, registry_scope)?;
        let started = all_events(&mut registry)?
            .into_iter()
            .filter(|event| event.header.door == Door::Import)
            .count();
        require(
            started == 0,
            format!("the refused import started {started} import runs"),
        )?;
        registry.close()?;
        Ok(())
    })();
    host.finish()?;
    outcome
}

/// Protects: a signed or pre-epoch ledger timestamp is refused at the row
/// boundary; the run stays honest and no negative instant is persisted.
#[test]
fn a_signed_or_pre_epoch_timestamp_is_refused_without_persisting() -> Check {
    let f = Fixture::new()?;
    seed_owner(&f)?;
    let source = node_source(&f)?;
    fs::remove_file(&source.messages)?;
    let poisoned = json!({
        "schema_version": 1,
        "seq": 1,
        "txn_id": "txn-poisoned",
        "ts": "1969-12-31T23:59:59Z",
        "events": [{
            "type": "agent.created",
            "agent_id": source.agent_a.as_str(),
            "agent_name": "Synthetic Worker A",
            "agent_role": "tester",
            "actor_type": "human",
            "actor_id": source.owner.as_str(),
            "owner_human_id": source.owner.as_str(),
        }],
    });
    fs::write(&source.events, format!("{poisoned}\n"))?;
    let host = ImportHost::start(&f)?;
    let outcome = (|| -> Check {
        let receipt = host.import(&source, "history-import-poisoned")?;
        require(
            !receipt.complete,
            "the poisoned ledger reported a complete import",
        )?;
        let agents = family(&receipt, "agents")?;
        require(
            agents.state == "present" && agents.unreadable == 1 && agents.imported == 0,
            format!("the poisoned row was not refused at the row boundary: {agents:?}"),
        )?;
        let mut snapshot = owner_snapshot(&f, source_scope(&f, &source))?;
        require(
            matches!(
                snapshot
                    .principal(Actor::Agent(source.agent_a.clone()))
                    .map_err(|e| e.to_string())?,
                Read::Absent { .. }
            ),
            "the poisoned ledger registered its agent",
        )?;
        for event in all_events(&mut snapshot)? {
            require(
                event.header.occurred_at_us >= 0,
                "a negative occurred_at_us was persisted",
            )?;
        }
        snapshot.close()?;
        Ok(())
    })();
    host.finish()?;
    outcome
}

/// Protects: a repeat import under a distinct request key really reruns the
/// importer and its checkpoint resume without duplicating a single projected
/// event; it binds exactly one new registry-scope request event, and the
/// same-key retry answered from the request record adds nothing in either
/// scope. Receipts, run identity, adopted projections and the retained
/// message never move.
#[test]
fn a_repeat_import_is_idempotent_without_duplicating_events() -> Check {
    let f = Fixture::new()?;
    seed_owner(&f)?;
    let source = node_source(&f)?;
    let host = ImportHost::start(&f)?;
    let outcome = (|| -> Check {
        let first = host.import(&source, "history-import-repeat-first")?;
        require(first.complete, "the first import was incomplete")?;
        let before = adopted_state(&f, &source)?;

        let second = host.import(&source, "history-import-repeat-second")?;
        require(second.complete, "the repeat import reported incompleteness")?;
        let first_families = serde_json::to_value(&first.families).map_err(|e| e.to_string())?;
        let second_families = serde_json::to_value(&second.families).map_err(|e| e.to_string())?;
        require(
            first_families == second_families,
            format!("the repeat import changed the family receipts: {second_families}"),
        )?;
        require(
            second.import_id == first.import_id,
            "the same source produced a second run identity",
        )?;

        let after = adopted_state(&f, &source)?;
        require(
            (after.projects, after.principals) == (before.projects, before.principals),
            "the repeat import changed the adopted projections",
        )?;
        require(
            event_ids(&after.project_events) == event_ids(&before.project_events),
            format!(
                "the repeat import changed the project-scope event history: {} events before, {} after",
                before.project_events.len(),
                after.project_events.len()
            ),
        )?;
        let registry_before = event_ids(&before.registry_events);
        let registry_after = event_ids(&after.registry_events);
        require(
            registry_after.len() == registry_before.len() + 1
                && registry_after.starts_with(&registry_before),
            format!(
                "the repeat import changed the registry-scope event history: {} events before, {} after",
                registry_before.len(),
                registry_after.len()
            ),
        )?;
        let bound = &after.registry_events[registry_before.len()];
        let request_binding = match &bound.body {
            EventBody::LegacyRetained { legacy_id, .. } => legacy_id.starts_with("request:"),
            _ => false,
        };
        require(
            request_binding,
            "the extra registry event is not a request: legacy retention binding",
        )?;

        let third = host.import(&source, "history-import-repeat-second")?;
        require(third.complete, "the same-key retry reported incompleteness")?;
        let final_state = adopted_state(&f, &source)?;
        require(
            event_ids(&final_state.project_events) == event_ids(&after.project_events),
            "the same-key retry changed the project-scope event history",
        )?;
        require(
            event_ids(&final_state.registry_events) == event_ids(&after.registry_events),
            "the same-key retry changed the registry-scope event history",
        )?;

        let mut snapshot = owner_snapshot(&f, source_scope(&f, &source))?;
        let mail = present(
            snapshot
                .message(source.message.clone())
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        require(
            mail.sender == Actor::Agent(source.agent_a.clone()),
            "the repeat import changed the retained message",
        )?;
        snapshot.close()?;
        Ok(())
    })();
    host.finish()?;
    outcome
}
