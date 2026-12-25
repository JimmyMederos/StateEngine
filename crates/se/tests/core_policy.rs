#![allow(
    dead_code,
    reason = "The real native fixture is shared across consumers."
)]
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
use se_core::{
    admission::HumanTerminal,
    commit::{Cx, OpStep},
    dispatch::{CallFacts, Kernel},
    ops::{AgentCreate, AgentRename, AnyOp, ConfigSet},
    ports::Then,
};
use se_store::*;
use se_types::IdempotencyKey;
use std::{
    path::Path,
    process::{Command, Output},
    sync::Arc,
};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;
fn setup() -> Outcome<(Fixture, SqliteDirect, Arc<Lease>)> {
    se_proc::initialize_file_creation_owner()?;
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    store.append(
        f.batch(
            f.owner_project(),
            Some(fixture::request(&format!(
                "fixture-core_policy-29-{}",
                serial()
            ))?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Human(f.owner.clone()),
                kind: PrincipalKind::Human,
                owner: f.owner.clone(),
                created_by: None,
                name: "Owner".into(),
                role: "owner".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    store.append(
        f.batch(
            f.owner_project(),
            Some(fixture::request(&format!(
                "fixture-core_policy-profile-{}",
                serial()
            ))?),
            vec![EventBody::ProfileSaved {
                agent: f.a.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Codex,
                    model: None,
                    permission: PermissionProfile::WorkspaceWrite,
                    harness: None,
                    named_profile: "workspace-write".into(),
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    Ok((f, store, lease))
}
fn kernel() -> Outcome<Kernel> {
    kernel_with(se_config::config_policy::ConfigFile::default())
}
fn kernel_with(configuration: se_config::config_policy::ConfigFile) -> Outcome<Kernel> {
    Ok(Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: 1_700_000_000_000_000,
        door: Door::Cli,
    })?
    .with_configuration(configuration)?)
}
fn plan(
    f: &Fixture,
    store: &SqliteDirect,
    kernel: &Kernel,
    op: AnyOp,
) -> Outcome<(AtomicBatch, Then)> {
    let admission = f.owner_project();
    let mut snapshot = store.snapshot(f.scoped(Visibility::Owner))?;
    let step = kernel.plan(
        op,
        &mut Cx {
            read: &mut snapshot,
            admission: &admission,
        },
        &HumanTerminal::OutsideAgentTree,
    );
    snapshot.close()?;
    match step? {
        OpStep::Commit { batch, then } => Ok((batch, then)),
        _ => Err("expected a real keyed commit plan".into()),
    }
}
fn continued(
    f: &Fixture,
    store: &SqliteDirect,
    kernel: &Kernel,
    then: Then,
    receipt: CommitReceipt,
) -> Outcome<se_types::Result<se_core::ops::AnyOutput>> {
    let admission = f.owner_project();
    let mut snapshot = store.snapshot(f.scoped(Visibility::Owner))?;
    let result = kernel.committed(
        then,
        receipt,
        &mut Cx {
            read: &mut snapshot,
            admission: &admission,
        },
    );
    snapshot.close()?;
    Ok(result)
}
fn receipt_case(family: &str) -> Check {
    let (f, mut store, lease) = setup()?;
    let key = IdempotencyKey::new(format!("receipt-{family}"))?;
    let op = match family {
        "agent" => AnyOp::AgentCreate(AgentCreate {
            provider_settings: Default::default(),
            harness: None,
            name: "receipt-agent".into(),
            provider: None,
            model: None,
            profile: None,
            idempotency_key: key.clone(),
            role: None,
            external: false,
            temporary: false,
            idle_ttl_seconds: None,
            can_create: false,
        }),
        "config" => AnyOp::ConfigSet(ConfigSet {
            key: format!("agent.{}.can-create", f.a),
            value: "true".into(),
            idempotency_key: key.clone(),
        }),
        "rename" => AnyOp::AgentRename(AgentRename {
            agent: f.a.to_string(),
            name: "receipt-agent-two".into(),
            idempotency_key: key.clone(),
        }),
        _ => return Err("unknown receipt family".into()),
    };
    let kernel = kernel()?;
    let (batch, then) = plan(&f, &store, &kernel, op.clone())?;
    let receipt = store.append(batch, &*lease)?;
    let head = store.info()?.head;
    let value = serde_json::to_value(continued(&f, &store, &kernel, then, receipt.clone())??)?;
    assert_eq!(value["idempotency_key"], key.as_str());
    assert_eq!(value["event_id"], receipt.primary_event.as_str());
    for fault in ["wrong-key", "missing-key", "missing-primary-member"] {
        let (_, then) = plan(&f, &store, &kernel, op.clone())?;
        let mut mixed = receipt.clone();
        match fault {
            "wrong-key" => mixed.request_key = Some(IdempotencyKey::new("another-call")?),
            "missing-key" => mixed.request_key = None,
            "missing-primary-member" => mixed.events.clear(),
            _ => return Err("unknown continuation fault".into()),
        }
        let error = continued(&f, &store, &kernel, then, mixed)?
            .err()
            .ok_or_else(|| format!("{family}: accepted {fault} continuation"))?;
        assert_eq!(
            error.code().as_str(),
            "source-unreadable",
            "{family}/{fault}: {error}"
        );
        assert_eq!(
            store.info()?.head,
            head,
            "continuation advanced durable history"
        );
    }
    store.close()?;
    Ok(())
}

/// Protects: two-event agent registration keeps its original key and refuses mismatched or incomplete continuations.
#[test]
fn agent_receipt_uses_the_original_request() -> Check {
    receipt_case("agent")
}
/// Protects: security-setting continuations keep request provenance after deduplicating the common receipt check.
#[test]
fn config_receipt_uses_the_original_request() -> Check {
    receipt_case("config")
}
/// Protects: rename receipts keep the original request, resolve the target through the saved identity and refuse mismatched or incomplete continuations.
#[test]
fn rename_receipt_uses_the_original_request() -> Check {
    receipt_case("rename")
}

fn clean(command: &mut Command) {
    for name in [
        "SE_HOME",
        "SE_PROJECT",
        "SE_CONFIG",
        "SE_LOG",
        "SE_SESSION",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
    ] {
        command.env_remove(name);
    }
}
fn command(home: &Path, project: &str, key: &str, args: &[String]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
    clean(&mut command);
    command
        .arg("--json")
        .arg("--home")
        .arg(home)
        .args(["--project", project, "--key", key])
        .args(args);
    command
}
fn json(output: &Output) -> Outcome<serde_json::Value> {
    Ok(serde_json::from_slice(&output.stdout).map_err(|error| {
        format!(
            "CLI JSON: {error}; stdout={}; stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?)
}

/// Protects: delegation settings need the owner outside every StateEngine
/// agent tree, not a terminal. An owner pipe, as the owner's own standalone
/// agent would run it, commits; a managed seat's session marker refuses first.
#[test]
fn can_create_needs_owner_ancestry_not_a_terminal() -> Check {
    let (f, store, _lease) = setup()?;
    let head = store.info()?.head;
    let args = vec![
        "config".into(),
        "set".into(),
        format!("agent.{}.can-create", f.a),
        "true".into(),
    ];
    let home = &f.options.state_directory;
    let mut seat = command(home, f.project.as_str(), "refused-seat", &args);
    seat.env("SE_SESSION", "ses_fixture-managed-seat");
    let output = seat.output()?;
    assert_eq!(output.status.code(), Some(1), "seat exit: {output:?}");
    assert_eq!(json(&output)?["code"], "owner-required");
    assert_eq!(store.info()?.head, head, "refused seat committed effects");
    assert!(
        !home.join("endpoint.json").try_exists()?,
        "refused call started a host"
    );
    let output = command(home, f.project.as_str(), "accepted-pipe", &args).output()?;
    assert!(output.status.success(), "owner pipe refused: {output:?}");
    let value = json(&output)?;
    assert_eq!(value["state"], "committed");
    let mut snapshot = store.snapshot(f.scoped(Visibility::Owner))?;
    let receipt = present(snapshot.operation_receipt(
        Actor::Human(f.owner.clone()),
        IdempotencyKey::new("accepted-pipe")?,
    )?)?;
    assert_eq!(value["event_id"], receipt.primary_event.as_str());
    assert!(matches!(
        present(snapshot.grant(
            Actor::Agent(f.a.clone()),
            GrantKey::AgentCanCreate(f.a.clone())
        )?)?
        .current
        .body,
        EventBody::GrantRecorded { active: true, .. }
    ));
    let delegation_op = AnyOp::DelegationSet(se_core::ops::DelegationSet {
        setting: se_core::ops::DelegationSetting::Allow,
        value: "claude".into(),
    });
    assert!(delegation_op.requires_owner()?);
    assert!(!delegation_op.requires_human_terminal()?);
    snapshot.close()?;
    store.close()?;
    Ok(())
}

/// Protects: a managed seat changes only its own safe settings; can-create
/// needs the owner but no terminal; a bypass profile still needs the terminal.
#[test]
fn config_keys_admit_seats_owners_and_terminals_by_tier() -> Check {
    let (f, store, _lease) = setup()?;
    let mut configuration = se_config::config_policy::ConfigFile::default();
    configuration.profiles.insert(
        "unrestricted".into(),
        se_config::config_policy::Profile {
            bypass: true,
            ..Default::default()
        },
    );
    let kernel = kernel_with(configuration)?;
    let seat_scope = f.self_scope(&f.a);
    let mut seat = seat_scope.admission.clone();
    seat.session = Some(se_types::SessionId::from_parts(1_700_000_000_000, [9; 10])?);
    let owner = f.owner_project();
    let refused = HumanTerminal::Refused {
        reason: "no console".into(),
    };
    let cases = [
        (&seat, "model", f.a.clone(), "other-model", None),
        (&seat, "reasoning_effort", f.a.clone(), "high", None),
        (
            &seat,
            "can-create",
            f.a.clone(),
            "true",
            Some("owner-required"),
        ),
        (
            &seat,
            "base_url",
            f.a.clone(),
            "http://127.0.0.1:9",
            Some("owner-required"),
        ),
        (&seat, "model", f.b.clone(), "other-model", Some("")),
        (&owner, "can-create", f.a.clone(), "true", None),
        (&owner, "profile", f.a.clone(), "default", None),
        (
            &owner,
            "profile",
            f.a.clone(),
            "unrestricted",
            Some("human-terminal-required"),
        ),
    ];
    for (index, (admission, field, agent, value, refusal)) in cases.into_iter().enumerate() {
        let scope = match admission.actor {
            Actor::Human(_) => f.scoped(Visibility::Owner),
            _ => seat_scope.clone(),
        };
        let mut snapshot = store.snapshot(scope)?;
        let planned = kernel.plan(
            AnyOp::ConfigSet(ConfigSet {
                key: format!("agent.{agent}.{field}"),
                value: value.into(),
                idempotency_key: IdempotencyKey::new(format!("tier-{index}"))?,
            }),
            &mut Cx {
                read: &mut snapshot,
                admission,
            },
            &refused,
        );
        snapshot.close()?;
        match (planned, refusal) {
            (Ok(OpStep::Commit { .. }), None) => {}
            (Err(error), Some("")) => assert_ne!(error.code().as_str(), "internal"),
            (Err(error), Some(code)) => assert_eq!(error.code().as_str(), code, "{field}"),
            (outcome, _) => return Err(format!("case {index} {field}: {:?}", outcome.err()).into()),
        }
    }
    store.close()?;
    Ok(())
}

/// Protects: previews print a plan and change nothing, so an owner with no
/// terminal reaches them; only `--yes` keeps the human-terminal gate.
#[test]
fn previews_need_no_terminal() -> Check {
    let (f, store, _lease) = setup()?;
    let head = store.info()?.head;
    let kernel = kernel()?;
    let refused = HumanTerminal::Refused {
        reason: "no console".into(),
    };
    let event = se_types::EventId::from_parts(1_700_000_000_000, [7; 10])?;
    for yes in [false, true] {
        let mut snapshot = store.snapshot(f.scoped(Visibility::Owner))?;
        let planned = kernel.plan(
            AnyOp::StoreForget(se_core::ops::StoreForget {
                events: vec![event.clone()],
                yes,
                plan: None,
                idempotency_key: IdempotencyKey::new(format!("forget-{yes}"))?,
            }),
            &mut Cx {
                read: &mut snapshot,
                admission: &f.owner_project(),
            },
            &refused,
        );
        snapshot.close()?;
        match (yes, planned) {
            (false, Ok(OpStep::Custody(_))) => {}
            (true, Err(error)) => assert_eq!(error.code().as_str(), "human-terminal-required"),
            (_, outcome) => return Err(format!("forget yes={yes}: {:?}", outcome.err()).into()),
        }
    }
    // Restore has its own route: a pipe reaches its answer, here no backup.
    let mut preview = Command::new(env!("CARGO_BIN_EXE_se"));
    clean(&mut preview);
    let output = preview
        .arg("--json")
        .arg("--home")
        .arg(&f.options.state_directory)
        .args(["--key", "preview-restore", "restore"])
        .output()?;
    assert_eq!(json(&output)?["outcome"], "refused", "{output:?}");
    assert_eq!(store.info()?.head, head, "a preview wrote an event");
    store.close()?;
    Ok(())
}

/// Protects: a busy writer without an endpoint cannot hide the early human-only refusal.
#[test]
fn pipe_human_presence_refuses_before_busy_writer_rendezvous() -> Check {
    let (f, store, lease) = setup()?;
    let head = store.info()?.head;
    drop(lease);
    let holder = Lease::acquire(
        &f.options.state_directory,
        LeaseMode::Host,
        Some(f.store.clone()),
    )?;
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(f.options.state_directory.join("runtime.lock"))?;
    assert!(matches!(
        probe.try_lock_shared(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    // Confirmed erasure still needs the owner at a human terminal.
    let event = se_types::EventId::from_parts(1_700_000_000_000, [7; 10])?;
    let calls = [vec![
        "forget".into(),
        "--event".into(),
        event.as_str().to_owned(),
        "--yes".into(),
    ]];
    for (index, args) in calls.iter().enumerate() {
        let key = format!("refused-busy-{index}");
        // Erasure runs on the whole home, so it takes no --project.
        let mut forget = Command::new(env!("CARGO_BIN_EXE_se"));
        clean(&mut forget);
        let home = &f.options.state_directory;
        let output = forget
            .arg("--json")
            .arg("--home")
            .arg(home)
            .args(["--key", &key])
            .args(args)
            .output()?;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(json(&output)?["code"], "human-terminal-required");
        assert_eq!(store.info()?.head, head, "refusal committed effects");
        let mut snapshot = store.snapshot(f.scoped(Visibility::Owner))?;
        assert!(matches!(
            snapshot.operation_receipt(Actor::Human(f.owner.clone()), IdempotencyKey::new(key)?)?,
            se_types::Read::Absent { .. }
        ));
        snapshot.close()?;
        assert!(
            !f.options
                .state_directory
                .join("endpoint.json")
                .try_exists()?
        );
    }
    drop(holder);
    store.close()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn terminal(command: &Command) -> Outcome<Output> {
    let argv = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|value| value.to_str().ok_or("UTF8 native fixture argv"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut driver = Command::new("python3");
    clean(&mut driver);
    Ok(driver.arg("-c").arg(r#"
import json,os,pty,select,signal,subprocess,sys,time
args=json.loads(sys.argv[1]);master,slave=pty.openpty()
child=subprocess.Popen(args,stdin=slave,stdout=slave,stderr=slave,start_new_session=True)
os.close(slave);deadline=time.monotonic()+25;data=bytearray()
while time.monotonic()<deadline:
    if select.select([master],[],[],.1)[0]:
        try:part=os.read(master,65536)
        except OSError:break
        if not part:break
        data.extend(part)
        if len(data)>262144:raise RuntimeError('owner fixture output exceeded budget')
    if child.poll() is not None:break
else:
    actual=open('/proc/'+str(child.pid)+'/cmdline','rb').read().split(b'\0')[:-1]
    if actual!=[os.fsencode(arg) for arg in args]:raise RuntimeError('owned child identity changed; refusing signal')
    os.kill(child.pid,signal.SIGKILL);child.wait();raise RuntimeError('exact owner fixture exceeded deadline')
os.close(master);sys.stdout.buffer.write(data);sys.exit(child.wait(timeout=3))
"#).arg(serde_json::to_string(&argv)?).output()?)
}
