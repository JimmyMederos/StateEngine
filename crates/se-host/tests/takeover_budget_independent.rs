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
            expected_harness: None,
            expected_model: None,
            expected_profile: None,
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
    let slow_deadline = Deadline::new(Duration::from_secs(19), Arc::new(AtomicBool::new(false)))?;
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

    let short_deadline = Deadline::new(Duration::from_secs(17), Arc::new(AtomicBool::new(false)))?;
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

fn write_counting_codex_symlink(
    dir: &std::path::Path,
    delay_secs: u64,
) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let probes = dir.join("probes.log");
    let server = dir.join("server.log");
    let target = dir.join("codex-real");
    let link = dir.join("codex-link");
    fs::write(
        &target,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf 'probe\\n' >> '{}'\n  sleep {delay_secs}\n  printf 'codex-cli 0.166.0\\n'\n  exit 0\nfi\nprintf 'server\\n' >> '{}'\nexit 1\n",
            probes.display(),
            server.display(),
        ),
    )?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
    std::os::unix::fs::symlink(&target, &link)?;
    Ok((link, probes, server))
}

fn compile_counting_codex_elf_symlink(
    dir: &std::path::Path,
) -> Result<(PathBuf, PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let probes = dir.join("elf-probes.log");
    let server = dir.join("elf-server.log");
    let src = dir.join("fake_codex.c");
    let bin = dir.join("codex-native");
    let link = dir.join("codex-native-link");
    fs::write(
        &src,
        format!(
            r#"#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {{
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {{
        FILE *f = fopen({probes:?}, "a");
        if (f) {{ fprintf(f, "%s\n", argv[0]); fclose(f); }}
        sleep(1);
        puts("codex-cli 0.166.0");
        return 0;
    }}
    FILE *s = fopen({server:?}, "a");
    if (s) {{ fputs("server\n", s); fclose(s); }}
    return 1;
}}
"#,
            probes = probes.display().to_string(),
            server = server.display().to_string(),
        ),
    )?;
    let out = std::process::Command::new("cc")
        .args(["-O1", "-Wall", "-Werror"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()?;
    require(
        out.status.success(),
        format!(
            "cc failed compiling fake codex: {}",
            String::from_utf8_lossy(&out.stderr)
        ),
    )?;
    std::os::unix::fs::symlink(&bin, &link)?;
    Ok((link, probes, server))
}

fn plan_launch_for_agent(
    f: &Fixture,
    target: &se_types::AgentId,
    cfg: &se_config::config_policy::ConfigFile,
    key: &str,
    override_live: bool,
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
            target_agent_id: Some(target.clone()),
            resume: None,
            model: None,
            task: None,
            detach: true,
            override_live,
            force_selection: None,
            expected_harness: None,
            expected_model: None,
            expected_profile: None,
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

fn seed_idle_codex_agent(f: &Fixture) -> Result<se_types::AgentId, Box<dyn std::error::Error>> {
    let idle = agent()?;
    let (mut direct_store, lease) = direct(f)?;
    direct_store.append(
        f.batch(
            f.owner_project(),
            Some(request("takeover-budget-idle-agent")?),
            vec![
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(idle.clone()),
                    kind: PrincipalKind::Agent,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: "codex-warm".into(),
                    role: "worker".into(),
                    ephemeral: None,
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: idle.clone(),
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
    Ok(idle)
}

fn build_ready_coordinator(
    rt: &tokio::runtime::Runtime,
    f: &Fixture,
    cfg: &se_config::config_policy::ConfigFile,
    binding: se_host::TranscriptPin,
    source: se_store::RecordId,
    pin: se_proc::NativeSourcePin,
    options: ProcessOptions,
) -> Result<
    (
        HostedRuntime,
        se_host::HostedListener,
        Arc<LaunchCoordinator>,
    ),
    Box<dyn std::error::Error>,
> {
    rt.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(f)?,
            rt.handle().clone(),
            &bound()?,
        )
        .await?;
        host.configure(cfg.clone())?;
        let capture = host.capture_handle();
        capture.bind(binding, source, pin, &bound()?).await?;
        drop(capture);
        let (coordinator, reconciliation) =
            LaunchCoordinator::install(&mut host, options, &bound()?).await?;
        require(
            reconciliation.unproved.is_empty(),
            format!(
                "fresh fixture has reconciliation debt: {:?}",
                reconciliation.unproved
            ),
        )?;
        let listener = host.listen(rt.handle().clone(), &bound()?).await?;
        Ok::<_, Box<dyn std::error::Error>>((host, listener, coordinator))
    })
}

fn shutdown_ready_coordinator(
    rt: &tokio::runtime::Runtime,
    mut host: HostedRuntime,
    listener: se_host::HostedListener,
    coordinator: Arc<LaunchCoordinator>,
) -> Check {
    rt.block_on(async {
        let stop = host.local_stop();
        stop.request();
        let mut closed = host.serve(listener).await.finish(&bound()?).await;
        drop(coordinator);
        closed.runtime.drain_storage(&bound()?).await?;
        Ok(())
    })
}

fn run_with_private_codex_home(test_name: &str, body: impl FnOnce() -> Check) -> Check {
    const CHILD_ENV: &str = "SE_TAKEOVER_BUDGET_CODEX_CHILD";
    if std::env::var_os(CHILD_ENV).is_some() {
        return body();
    }
    let codex_home = std::env::temp_dir().join(format!(
        "se-takeover-codex-{}-{}-{test_name}",
        std::process::id(),
        serial(),
    ));
    fs::create_dir_all(&codex_home)?;
    fs::set_permissions(&codex_home, fs::Permissions::from_mode(0o700))?;
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_ENV, "1")
        .env("CODEX_HOME", &codex_home)
        .output();
    let cleanup = fs::remove_dir_all(&codex_home);
    let output = output?;
    cleanup?;
    require(
        output.status.success(),
        format!(
            "isolated CODEX_HOME child `{test_name}` failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        ),
    )
}

#[test]
fn symlink_codex_takeover_probes_once_without_reprobing_after_stop() -> Check {
    run_with_private_codex_home(
        "symlink_codex_takeover_probes_once_without_reprobing_after_stop",
        || {
            let mut fixture = setup_live_codex_fixture()?;
            let (link, probes, server) = write_counting_codex_symlink(&fixture.f.home, 1)?;
            fixture.cfg.providers.codex.command = Some(link.display().to_string());
            let plan = plan_force_launch(&fixture.f, &fixture.cfg, "takeover-symlink-once")?;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            let (host, listener, coordinator) = build_ready_coordinator(
                &rt,
                &fixture.f,
                &fixture.cfg,
                fixture.binding,
                fixture.source,
                fixture.pin,
                coordinator_options()?,
            )?;

            let deadline =
                Deadline::new(Duration::from_secs(25), Arc::new(AtomicBool::new(false)))?;
            // Successor enters ensure_codex_server (which exits 1 on our fake binary),
            // proving takeover progressed past qualification without running a second
            // `--version` probe after retiring the original session.
            let outcome =
                rt.block_on(coordinator.launch(plan, fixture.f.owner_project(), &deadline));

            let probe_lines = fs::read_to_string(&probes).unwrap_or_default();
            let probe_count = probe_lines.lines().count();
            let server_started = fs::read_to_string(&server).unwrap_or_default();
            let metadata_gone = !fixture.metadata.try_exists()?;

            shutdown_ready_coordinator(&rt, host, listener, coordinator)?;

            require(
                metadata_gone,
                format!(
                    "original live session should have been retired after positive preflight qualification; outcome={outcome:?}"
                ),
            )?;
            require(
                server_started.contains("server"),
                format!(
                    "successor should have reached Codex server startup; server.log={server_started:?}; outcome={outcome:?}"
                ),
            )?;
            require(
                probe_count == 1,
                format!(
                    "expected exactly 1 version probe across takeover, saw {probe_count}: {probe_lines:?}; outcome={outcome:?}"
                ),
            )
        },
    )
}

#[test]
fn native_elf_symlink_takeover_reuses_cached_alias_image_and_probes_once() -> Check {
    run_with_private_codex_home(
        "native_elf_symlink_takeover_reuses_cached_alias_image_and_probes_once",
        || {
            let mut fixture = setup_live_codex_fixture()?;
            let (link, probes, server) = compile_counting_codex_elf_symlink(&fixture.f.home)?;
            fixture.cfg.providers.codex.command = Some(link.display().to_string());
            let idle = seed_idle_codex_agent(&fixture.f)?;
            let plan_warm =
                plan_launch_for_agent(&fixture.f, &idle, &fixture.cfg, "takeover-elf-warm", false)?;
            let plan_takeover = plan_force_launch(&fixture.f, &fixture.cfg, "takeover-elf-second")?;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            let (host, listener, coordinator) = build_ready_coordinator(
                &rt,
                &fixture.f,
                &fixture.cfg,
                fixture.binding,
                fixture.source,
                fixture.pin,
                coordinator_options()?,
            )?;

            // Warm pass on the idle agent: probes link + canonical ELF target (caching
            // the target's ExecutableStamp in CodexHarness).
            let warm_deadline =
                Deadline::new(Duration::from_secs(25), Arc::new(AtomicBool::new(false)))?;
            let warm = rt.block_on(coordinator.launch(
                plan_warm,
                fixture.f.owner_project(),
                &warm_deadline,
            ));
            let warm_probes = fs::read_to_string(&probes).unwrap_or_default();
            require(
                warm_probes.lines().count() == 2,
                format!(
                    "cold symlink-to-ELF launch should probe link + canonical image, got: {warm_probes:?}; warm={warm:?}"
                ),
            )?;

            // Clear logs and run takeover on the live agent: preflight probes the symlink
            // once, alias_parent hits the cached target ExecutableStamp, and successor
            // startup reuses preflight with 0 post-stop probes.
            fs::write(&probes, "")?;
            fs::write(&server, "")?;
            let takeover_deadline =
                Deadline::new(Duration::from_secs(25), Arc::new(AtomicBool::new(false)))?;
            let second = rt.block_on(coordinator.launch(
                plan_takeover,
                fixture.f.owner_project(),
                &takeover_deadline,
            ));

            let second_probes = fs::read_to_string(&probes).unwrap_or_default();
            let second_count = second_probes.lines().count();
            let server_started = fs::read_to_string(&server).unwrap_or_default();
            let metadata_gone = !fixture.metadata.try_exists()?;

            shutdown_ready_coordinator(&rt, host, listener, coordinator)?;

            require(
                metadata_gone,
                format!("live session should have been retired during takeover; second={second:?}"),
            )?;
            require(
                server_started.contains("server"),
                format!(
                    "successor should have reached Codex server startup; server.log={server_started:?}; second={second:?}"
                ),
            )?;
            require(
                second_count == 1,
                format!(
                    "expected exactly 1 version probe on warm symlink-to-ELF takeover, saw {second_count}: {second_probes:?}; second={second:?}"
                ),
            )
        },
    )
}

#[test]
fn custom_stop_grace_scales_takeover_minimum_budget() -> Check {
    let fixture = setup_live_codex_fixture()?;
    let plan_short = plan_force_launch(&fixture.f, &fixture.cfg, "takeover-grace-short")?;
    let plan_slow = plan_force_launch(&fixture.f, &fixture.cfg, "takeover-grace-slow")?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut options = coordinator_options()?;
    options.stop_grace_ms = Some(500);
    let (host, listener, coordinator) = build_ready_coordinator(
        &rt,
        &fixture.f,
        &fixture.cfg,
        fixture.binding,
        fixture.source,
        fixture.pin,
        options,
    )?;

    // With stop_grace_ms=500, minimum budget is 13.5s: 13s must refuse before stop.
    let short_deadline = Deadline::new(Duration::from_secs(13), Arc::new(AtomicBool::new(false)))?;
    let short_err = match rt.block_on(coordinator.launch(
        plan_short,
        fixture.f.owner_project(),
        &short_deadline,
    )) {
        Ok(reply) => return Err(format!("13s takeover unexpectedly succeeded: {reply:?}").into()),
        Err(error) => error,
    };
    let short_ok = matches!(
        short_err.body.detail(),
        Detail::LaunchFailed(detail) if detail.reason.contains("no process was stopped")
    );
    let intact_after_short = fixture.metadata.try_exists()?;

    // With 15s remaining, preflight gets ~1.5s against the 3s slow probe and
    // refuses cleanly with ProviderIncompatible without touching the live session.
    let slow_deadline = Deadline::new(Duration::from_secs(15), Arc::new(AtomicBool::new(false)))?;
    let slow_err =
        match rt.block_on(coordinator.launch(plan_slow, fixture.f.owner_project(), &slow_deadline))
        {
            Ok(reply) => {
                return Err(format!("15s slow takeover unexpectedly succeeded: {reply:?}").into());
            }
            Err(error) => error,
        };
    let slow_ok = matches!(
        slow_err.body.detail(),
        Detail::ProviderIncompatible(detail) if detail.reason.contains("timed out")
    );
    let intact_after_slow = fixture.metadata.try_exists()?;

    shutdown_ready_coordinator(&rt, host, listener, coordinator)?;

    require(
        short_ok,
        format!("expected pre-stop LaunchFailed, got {short_err:?}"),
    )?;
    require(
        intact_after_short,
        "original session retired on 13s deadline",
    )?;
    require(
        slow_ok,
        format!("expected ProviderIncompatible timeout, got {slow_err:?}"),
    )?;
    require(
        intact_after_slow,
        "original session retired on 15s slow probe",
    )
}
