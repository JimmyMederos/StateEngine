//! A host that is only stopped when it is idle, and says why when it is not.
use crate::{owner::*, owner_ipc::*};
use se_host::{
    client::{
        BlockingIpcClient, ClientOptions,
        endpoint::{RuntimeStopOutcome, decode_endpoint},
        lease::StopRequest,
    },
    external::ActivityState,
};
use se_types::{Code, Secret, UnixMicros};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
/// Protects: a conditional stop leaves the host alone while anything lives in
/// it and names what does; external seats report idle, working and stopped on
/// the way.
#[test]
fn a_conditional_down_names_every_blocker_and_leaves_the_host_running() -> Check {
    let owner = Owner::new("conditional-down")?;
    owner.add_harnesses(&["asks"])?;
    owner.add_agent("worker", "asks")?;
    owner.json(&[
        "agent",
        "add",
        "visitor",
        "--provider",
        "claude",
        "--external",
    ])?;
    owner.json(&["up"])?;
    let generation = owner.json(&["status"])?["runtime"]["generation"]
        .as_u64()
        .ok_or("no generation")?;

    let other = (generation + 1).to_string();
    let refused = owner.refused(&["down", "--expected-generation", &other])?;
    assert_eq!(refused["code"], "state-conflict", "{refused}");
    assert!(refused.to_string().contains(&generation.to_string()));

    let (bridge, granted) = open_external_seat_on_home(&owner.home, &owner.project, "visitor")?;
    let seat = owner.seat("visitor")?;
    assert_eq!(seat["state"]["state"], "idle", "{seat}");
    assert_eq!(
        seat["external_seat"]["session_id"],
        granted.session_id.as_str()
    );
    report(&owner, "visitor", ActivityState::Busy)?;
    assert_eq!(owner.seat("visitor")?["state"]["state"], "working");
    report(&owner, "visitor", ActivityState::Idle)?;
    assert_eq!(owner.seat("visitor")?["state"]["state"], "idle");

    owner.launch("worker")?;
    let refused = owner.refused(&["down", "--if-idle"])?;
    assert_eq!(refused["code"], "state-conflict", "{refused}");
    for blocker in ["worker", "visitor"] {
        assert!(refused.to_string().contains(blocker), "{refused}");
    }
    assert!(!refused.to_string().contains("main ("), "{refused}");
    assert_eq!(owner.json(&["up"])?["started"], false, "the host stayed up");

    revoke(&owner, "visitor")?;
    drop(bridge);
    assert_eq!(owner.seat("visitor")?["state"]["state"], "stopped");
    owner.json(&["stop", "worker"])?;
    let same = generation.to_string();
    let down = owner.json(&["down", "--if-idle", "--expected-generation", &same])?;
    assert_ne!(down["result"], "already-stopped", "{down}");
    // Nothing runs now, so the same request has nothing left to refuse.
    owner.json(&["down", "--if-idle"])?;
    assert_eq!(owner.json(&["up"])?["started"], true);
    Ok(())
}

/// Custody of a helper that a live host is starting. Its tree is not on record
/// yet, so a caller that asks to stop the host cannot be proved outside it.
fn record_unfinished_launch(home: &Path) -> Fallible<PathBuf> {
    use se_proc::*;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_001, [9; 10])?;
    let reservation = LaunchReservation {
        format_version: 1,
        lifecycle: lifecycle.clone(),
        host: HostInstanceId([7; 16]),
        owner: current_process_identity(se_types::MachineId::new("fixture")?)
            .map_err(|error| format!("{error:?}"))?,
        generation: GenerationId::new(1)?,
        scope_nonce: [5; 16],
        parent: ReservationParent::LinuxTracked,
        created_at_unix_ns: 1,
    };
    let checkpoint = Checkpoint {
        format_version: 1,
        lifecycle,
        principal: CheckpointPrincipal::Human(se_types::HumanId::from_parts(
            1_700_000_000_003,
            [6; 10],
        )?),
        session: None,
        root_identity: RootPublication::Unpublished,
        checkpoint: CheckpointKind::Scope(ScopeCheckpoint {
            reservation,
            parent: ReservationParent::LinuxTracked,
            scope: ScopeIdentity::LinuxPrepared { nonce: [5; 16] },
            guarantee: ContainmentGuarantee::Uncontained {
                reason: UncontainedReason::NoDelegation,
            },
        }),
    };
    let login = home.join("login");
    let record = json!({
        "version": 1,
        "login": se_types::NativePath::from_local(login.clone())?,
        "checkpoint": checkpoint,
    });
    let directory = home.join("codex-servers");
    NativeStateFiles::create(&directory)?;
    let name = se_types::hex_lower(&Sha256::digest(login.as_os_str().as_encoded_bytes()));
    let path = directory.join(format!("{name}.json"));
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .write_all(&serde_json::to_vec(&record)?)?;
    Ok(path)
}

#[test]
fn down_reopens_owner_admission_after_launch_publication() -> Check {
    let owner = Owner::new("down-in-launch")?;
    owner.json(&["up"])?;
    let record = record_unfinished_launch(&owner.home)?;
    std::thread::scope(|threads| -> Check {
        let release = threads.spawn(|| {
            std::thread::sleep(Duration::from_millis(400));
            fs::remove_file(record)
        });
        let stopped = owner.json(&["down"]);
        release.join().map_err(|_| "launch publisher panicked")??;
        stopped?;
        assert!(!owner.home.join("endpoint.json").try_exists()?);
        Ok(())
    })
}

#[test]
fn a_launch_during_endpoint_retirement_does_not_queue_a_replacement_host() -> Check {
    let owner = Owner::new("launch-during-down")?;
    owner.add_harnesses(&["asks"])?;
    owner.add_agent("worker", "asks")?;
    owner.json(&["up"])?;
    owner.json(&["down"])?;
    let stopping = fs::File::open(owner.home.join("runtime-start.lock"))?;
    stopping.try_lock()?;
    let refusal = owner.refused(&["launch", "worker", "--detach", "--task", "begin"])?;
    assert_eq!(refusal["code"], "state-conflict", "{refusal}");
    assert!(!owner.home.join("endpoint.json").try_exists()?);
    // Explicit startup is independent. With a live host a pending
    // conditional stop must not block a launch that can use it.
    owner.json(&["up"])?;
    owner.launch("worker")?;
    drop(stopping);
    owner.json(&["down"])?;
    Ok(())
}

/// What the running host says to a stop asked for only while it is idle.
fn refused_stop(home: &Path) -> Fallible<se_types::ErrorEnvelope> {
    let endpoint = decode_endpoint(&fs::read(home.join("endpoint.json"))?)?;
    let options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(20),
        cancelled: Default::default(),
    };
    let deadline = SystemTime::now().duration_since(UNIX_EPOCH)? + options.timeout;
    let request = StopRequest {
        key: "stop-if-idle".parse()?,
        deadline_at: UnixMicros::new(u64::try_from(deadline.as_micros())?)?,
        if_idle: true,
    };
    let credential = Secret::new(fs::read(home.join("credential"))?)?;
    let reply = BlockingIpcClient::request_stop(&endpoint, &credential, request, &options)?;
    match reply.outcome {
        RuntimeStopOutcome::Refused { error } => Ok(error),
        RuntimeStopOutcome::Facts { .. } => Err("a host with a live seat was stopped".into()),
    }
}

/// Protects: an Owner's greeting that a launch withholds is judged as soon as
/// the launch is on record, and is still refused, with the reason, when it
/// never is.
#[test]
fn a_greeting_waits_for_an_unrecorded_launch() -> Check {
    let owner = Owner::new("greet-in-launch")?;
    owner.json(&[
        "agent",
        "add",
        "visitor",
        "--provider",
        "claude",
        "--external",
    ])?;
    owner.json(&["up"])?;
    let (_bridge, _) = open_external_seat_on_home(&owner.home, &owner.project, "visitor")?;

    let record = record_unfinished_launch(&owner.home)?;
    let started = Instant::now();
    let refused = refused_stop(&owner.home)?;
    let refused = refused.body();
    assert_eq!(refused.code(), Code::StateConflict);
    assert!(
        refused.message().contains("launch custody"),
        "{}",
        refused.message()
    );
    assert!(
        started.elapsed() > Duration::from_secs(1),
        "it did not wait"
    );

    std::thread::scope(|threads| {
        let greeting = threads.spawn(|| refused_stop(&owner.home).map_err(|e| e.to_string()));
        std::thread::sleep(Duration::from_millis(700));
        fs::remove_file(&record)?;
        // The host looks again when something is committed.
        owner.json(&["agent", "add", "next", "--provider", "claude"])?;
        let answer = greeting.join().map_err(|_| "the greeting panicked")??;
        // Let in, it is told why the host does not stop.
        let why = answer.body().message();
        assert!(why.contains("live external seat of agent visitor"), "{why}");
        Ok(())
    })
}

/// Protects: a helper its parent's end could not stop is on the receipt, not
/// only in the host's log.
#[test]
fn a_stopped_parent_names_the_helper_that_outlived_it() -> Check {
    let owner = Owner::new("remaining-helpers")?;
    owner.add_harnesses(&["delegates", "hangs"])?;
    owner.json(&["config", "set", "delegation.allow", "hangs:default"])?;
    owner.add_agent("parent", "delegates")?;
    owner.json(&["config", "set", "agent.parent.can-create", "true"])?;
    owner.json(&["up"])?;
    owner.launch("parent")?;
    let hanging = owner.root.path().join("hanging");
    let log = owner.root.path().join("delegate.log");
    eventually("the helper to hang in its start", || {
        Ok(hanging.exists().then_some(()))
    })
    .map_err(|error| format!("{error}: {:?}", fs::read_to_string(&log)))?;

    // The parent's open turn cannot finish either, so its stop reports both.
    let (_, stopped, _) = run_se_with_path(
        owner.root.path(),
        &owner.home,
        &owner.repo,
        None,
        &["stop", "parent", "--json"],
    )?;
    let stopped: Value = serde_json::from_str(&stopped)?;
    assert_eq!(stopped["population"], "empty", "{stopped}");
    let left = stopped["remaining_descendants"]
        .as_array()
        .ok_or_else(|| format!("no surviving helper is named: {stopped}"))?;
    assert_eq!(left.len(), 1, "{stopped}");
    let name = text(&left[0]["name"])?;
    assert!(name.starts_with("tmp-stuck-"), "{name}");
    assert!(
        text(&stopped["witness"]["detail"])?.contains(&name),
        "{stopped}"
    );
    Ok(())
}

/// Protects: a delegation that has no agent yet, because its harness is still
/// answering, blocks a conditional stop; once it is over the host stops.
#[test]
fn a_delegation_without_an_agent_yet_blocks_a_conditional_down() -> Check {
    use std::os::unix::fs::PermissionsExt as _;
    let owner = Owner::new("down-in-delegation")?;
    let path = |name: &str| owner.root.path().join(name);
    let (bin, asked, answer) = (path("bin"), path("asked"), path("answer"));
    fs::create_dir_all(&bin)?;
    let claude = bin.join("claude");
    // It fails its version check, but only once it is allowed to answer.
    let script = format!(
        "#!/bin/sh\n: > '{}'\nwhile [ ! -e '{}' ]; do sleep 0.05; done\nexit 1\n",
        asked.display(),
        answer.display()
    );
    fs::write(&claude, script)?;
    fs::set_permissions(&claude, fs::Permissions::from_mode(0o755))?;
    let run = |args: &[&str]| {
        run_se_with_path(
            owner.root.path(),
            &owner.home,
            &owner.repo,
            Some(&bin),
            args,
        )
        .map_err(|error| error.to_string())
    };
    let (up, ..) = run(&["up", "--json"])?;
    assert!(up);

    let refused = std::thread::scope(|threads| -> Fallible<Value> {
        let task = [
            "delegate",
            "--provider",
            "claude",
            "--task",
            "wait",
            "--json",
        ];
        let delegation = threads.spawn(move || run(&task));
        let refused = eventually("the harness to be asked", || {
            Ok(asked.exists().then_some(()))
        })
        .and_then(|()| owner.refused(&["down", "--if-idle"]));
        fs::write(&answer, "")?;
        let (made, out, err) = delegation.join().map_err(|_| "the delegation panicked")??;
        assert!(!made, "{out}{err}");
        refused
    })?;
    assert_eq!(refused["code"], "state-conflict", "{refused}");
    assert!(
        refused
            .to_string()
            .contains("1 unfinished stop, removal or delegation request"),
        "{refused}"
    );
    let down = owner.json(&["down", "--if-idle"])?;
    assert_ne!(down["result"], "already-stopped", "{down}");
    Ok(())
}
