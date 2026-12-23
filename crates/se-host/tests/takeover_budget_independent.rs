//! Takeover (`launch --force`) refuses cleanly before stopping the original
//! agent when Codex qualification would leave too little deadline for the
//! successor above `LAUNCH_CLEANUP_RESERVE`.
#![cfg(all(feature = "listener", target_os = "linux"))]
#[path = "support/wave2_host_fixture.rs"]
mod host;
use host::*;
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::{agent_launch::AgentLaunch, process_plan},
};
use se_host::{client::lease::Deadline, *};
use se_store::{
    Actor, DirectStore, Door, EventBody, Expected, PrincipalKind, ReadStore, Root, Snapshot,
    Visibility,
};
use se_types::{Detail, IdempotencyKey, NativePath};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

fn write_slow_codex_script(dir: &std::path::Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join("slow-codex");
    fs::write(
        &script,
        "#!/bin/sh\nsleep 3\nprintf 'codex-cli 0.166.0\\n'\n",
    )?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

fn plan_force_launch(
    f: &Fixture,
    cfg: &se_config::config_policy::ConfigFile,
    key: &str,
) -> Result<se_core::ops::agent_launch::LaunchPlan, Box<dyn std::error::Error>> {
    let (direct_store, lease) = direct(f)?;
    let admission = f.owner_project();
    let mut read = direct_store.snapshot(f.scoped(Visibility::Owner))?;
    let kernel = Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: now()?,
        door: Door::Cli,
    })?;
    let plan = process_plan::launch(
        &kernel,
        AgentLaunch {
            target_agent_id: Some(f.a.clone()),
            resume: None,
            model: None,
            task: None,
            detach: true,
            override_live: true,
            force_selection: None,
            idempotency_key: IdempotencyKey::new(key)?,
            owner_agent: None,
            owner_provider: None,
        },
        cfg,
        &mut Cx {
            read: &mut read,
            admission: &admission,
        },
    )?;
    read.close()?;
    direct_store.close()?;
    drop(lease);
    Ok(plan)
}

struct LiveTakeoverFixture {
    f: Fixture,
    cfg: se_config::config_policy::ConfigFile,
    metadata: PathBuf,
    binding: se_host::TranscriptPin,
    source: se_store::RecordId,
    pin: se_proc::NativeSourcePin,
}

fn setup_live_codex_fixture() -> Result<LiveTakeoverFixture, Box<dyn std::error::Error>> {
    let mut f = Fixture::new()?;
    seed(&f)?;
    let (mut direct_store, lease) = direct(&f)?;
    f.project = se_types::ProjectId::from_parts(1_700_000_000_000 + serial(), [73; 10])?;
    f.a = agent()?;
    direct_store.append(
        f.batch(
            f.owner_project(),
            Some(request("takeover-budget-setup")?),
            vec![
                EventBody::ProjectRegistered {
                    project: f.project.clone(),
                    name: "TakeoverBudget".into(),
                    roots: vec![Root {
                        path: NativePath::from_local(f.home.clone())?,
                        canonical_key: f.home.to_string_lossy().as_bytes().to_vec(),
                    }],
                    owner: f.owner.clone(),
                    history_from: None,
                    expected: Expected::Absent,
                },
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(f.a.clone()),
                    kind: PrincipalKind::Agent,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: "codex-worker".into(),
                    role: "worker".into(),
                    ephemeral: None,
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: f.a.clone(),
                    profile: se_store::Profile {
                        provider_settings: Default::default(),
                        provider: se_store::Provider::Codex,
                        harness: None,
                        model: None,
                        permission: se_store::PermissionProfile::WorkspaceWrite,
                        named_profile: "default".into(),
                        effort: None,
                        external: false,
                    },
                    expected: Expected::Absent,
                },
            ],
        )?,
        &*lease,
    )?;
    direct_store.close()?;
    drop(lease);

    let (binding, source, pin, metadata) = observed_adoption(&f, &f.a, 0)?;
    let slow_codex = write_slow_codex_script(&f.home)?;
    let mut cfg = se_config::config_policy::ConfigFile::default();
    cfg.providers.codex.command = Some(slow_codex.display().to_string());
    Ok(LiveTakeoverFixture {
        f,
        cfg,
        metadata,
        binding,
        source,
        pin,
    })
}

fn assert_refused_without_stopping(
    rt: &tokio::runtime::Runtime,
    coordinator: &Arc<LaunchCoordinator>,
    f: &Fixture,
    metadata: &std::path::Path,
    plan_slow: se_core::ops::agent_launch::LaunchPlan,
    plan_short: se_core::ops::agent_launch::LaunchPlan,
) -> Check {
    require(
        metadata.try_exists()?,
        "the original live session metadata must exist before takeover",
    )?;
    let slow_deadline = Deadline::new(Duration::from_secs(13), Arc::new(AtomicBool::new(false)))?;
    let started = Instant::now();
    let err = match rt.block_on(coordinator.launch(plan_slow, f.owner_project(), &slow_deadline)) {
        Ok(reply) => return Err(format!("slow takeover unexpectedly succeeded: {reply:?}").into()),
        Err(error) => error,
    };
    let elapsed = started.elapsed();
    require(
        elapsed < Duration::from_secs(5),
        format!("capped takeover qualification took too long: {elapsed:?}"),
    )?;
    match err.body.detail() {
        Detail::ProviderIncompatible(detail) => require(
            detail.reason.contains("timed out"),
            format!("expected probe timeout refusal, got: {}", detail.reason),
        )?,
        other => return Err(format!("expected ProviderIncompatible, got {other:?}").into()),
    }
    require(
        metadata.try_exists()?,
        "original live session was retired despite capped takeover qualification failure",
    )?;

    let short_deadline = Deadline::new(Duration::from_secs(9), Arc::new(AtomicBool::new(false)))?;
    let err = match rt.block_on(coordinator.launch(plan_short, f.owner_project(), &short_deadline))
    {
        Ok(reply) => return Err(format!("short takeover unexpectedly succeeded: {reply:?}").into()),
        Err(error) => error,
    };
    match err.body.detail() {
        Detail::LaunchFailed(detail) => require(
            detail.reason.contains("no process was stopped"),
            format!("expected pre-stop budget refusal, got: {}", detail.reason),
        )?,
        other => return Err(format!("expected LaunchFailed, got {other:?}").into()),
    }
    require(
        metadata.try_exists()?,
        "original live session was retired despite insufficient takeover budget",
    )
}

#[test]
fn slow_codex_probe_during_takeover_refuses_without_stopping_original_agent() -> Check {
    let fixture = setup_live_codex_fixture()?;
    let plan_slow = plan_force_launch(&fixture.f, &fixture.cfg, "takeover-slow-probe-cap")?;
    let plan_short = plan_force_launch(&fixture.f, &fixture.cfg, "takeover-short-budget")?;
    require(
        !plan_slow.control.sessions.is_empty(),
        "fixture must have a live session before takeover",
    )?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let (mut host, coordinator) = rt.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(&fixture.f)?,
            rt.handle().clone(),
            &bound()?,
        )
        .await?;
        host.configure(fixture.cfg.clone())?;
        let capture = host.capture_handle();
        capture
            .bind(fixture.binding, fixture.source, fixture.pin, &bound()?)
            .await?;
        drop(capture);
        let (coordinator, reconciliation) =
            LaunchCoordinator::install(&mut host, coordinator_options()?, &bound()?).await?;
        require(
            reconciliation.unproved.is_empty(),
            format!(
                "fresh fixture has reconciliation debt: {:?}",
                reconciliation.unproved
            ),
        )?;
        Ok::<_, Box<dyn std::error::Error>>((host, coordinator))
    })?;

    let result = assert_refused_without_stopping(
        &rt,
        &coordinator,
        &fixture.f,
        &fixture.metadata,
        plan_slow,
        plan_short,
    );
    rt.block_on(host.drain_storage(&bound()?))?;
    drop(coordinator);
    drop(host);
    result
}
