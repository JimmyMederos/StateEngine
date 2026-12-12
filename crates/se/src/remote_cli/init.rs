//! Owner-driven one-command remote setup (`se remote init`).
//!
//! Composes existing verified SSH image staging, machine pairing, remote
//! `se init --repo`, optional agent registration, and opt-in `--allow-launch`
//! consent with honest partial-failure reporting across every phase.
use super::{OwnerCommands, Presentation, invalid, pair, progress, required, text};
use clap::ArgMatches;
use se_core::ops::{IdentityOutcome, InitOutcome};
use se_host::{
    client::lease::{CALL_TIMEOUT, Deadline},
    remote::{
        LaunchPermissionChange, OwnerInput,
        ssh::{prepare_image, run_verified_se_command, validate_destination},
    },
};
use se_store::remote::{LaunchCandidate, launch_cursor_key};
use se_types::{
    AgentId, IdempotencyKey, NativePath, ProjectId, Read, Result, SeError, remote::RemoteTarget,
    terminal,
};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct RemoteProjectInit {
    project_id: ProjectId,
    project_name: String,
    project_root: String,
    agent_id: AgentId,
    agent_name: String,
    project_reused: bool,
    agent_reused: bool,
}

#[derive(Clone, Debug, Serialize)]
struct PhaseReport {
    phase: &'static str,
    status: &'static str,
    detail: String,
}

#[derive(Debug, Serialize)]
struct InitReport {
    complete: bool,
    alias: String,
    destination: String,
    remote_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_home: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<serde_json::Value>,
    launch_allowed: bool,
    phases: Vec<PhaseReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<serde_json::Value>,
    #[serde(skip_serializing)]
    remedy: Option<String>,
}

impl InitReport {
    fn phase(&mut self, phase: &'static str, status: &'static str, detail: impl Into<String>) {
        self.phases.push(PhaseReport {
            phase,
            status,
            detail: detail.into(),
        });
    }
    fn settled<T>(
        &mut self,
        host: &impl Presentation,
        phase: &'static str,
        result: Result<T>,
    ) -> Option<T> {
        result
            .map_err(|error| fail_phase(host, self, phase, &error))
            .ok()
    }
}

struct InitArgs {
    destination: String,
    remote_path: String,
    remote_home: Option<String>,
    alias: String,
    agent: Option<String>,
    allow_launch: bool,
    distribution: NativePath,
}

/// Parse `<host>:<remote-path>` safely, supporting IPv6 literals (`[::1]:/path`),
/// `user@host:/path`, SSH aliases (`build:/srv/repo`), and Windows drive paths
/// (`winhost:C:\repo`).
pub fn parse_remote_spec(spec: &str) -> Result<(String, String)> {
    let (host, remote_path) = if let Some(rest) = spec.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once("]:") else {
            return Err(SeError::invalid(
                "remote target",
                "<host>:<remote-path> (for IPv6 use [addr]:<remote-path>)",
            ));
        };
        (format!("[{addr}]"), after)
    } else {
        let Some((host, path)) = spec.split_once(':') else {
            return Err(SeError::invalid(
                "remote target",
                "<host>:<remote-path> separated by ':'",
            ));
        };
        (host.to_owned(), path)
    };
    validate_destination(&host)?;
    validate_remote_path(remote_path)?;
    Ok((host, remote_path.to_owned()))
}

pub fn validate_remote_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 4096
        || path.bytes().any(|b| b == 0)
        || path.chars().any(char::is_control)
        || path.contains('"')
        || path.ends_with('\\')
        || path.contains("\\ ")
        || path.contains("\\\t")
    {
        return Err(SeError::invalid(
            "remote path",
            "a non-empty path without NUL, control characters, double quotes, or trailing/space-escaped backslashes (at most 4096 bytes)",
        ));
    }
    Ok(())
}

pub fn validate_remote_home(path: &str) -> Result<()> {
    validate_remote_path(path)?;
    if path.len() > 1024 {
        return Err(SeError::invalid(
            "remote home",
            "at most 1024 bytes so the saved SSH authorization command fits within its bound",
        ));
    }
    Ok(())
}

pub fn validate_agent_name(agent: &str) -> Result<()> {
    if agent.is_empty()
        || agent.len() > 64
        || agent.starts_with('-')
        || !agent
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SeError::invalid(
            "remote agent name",
            "1..64 ASCII letters, digits, hyphens, or underscores, not starting with '-'",
        ));
    }
    Ok(())
}

/// Derive a safe local machine alias when `--alias` is omitted.
pub fn derive_alias(destination: &str) -> Result<String> {
    let host = destination
        .rsplit_once('@')
        .map_or(destination, |(_, h)| h)
        .trim_matches(['[', ']']);
    let mut candidate = String::with_capacity(host.len());
    for byte in host.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') {
            candidate.push(byte as char);
        } else {
            candidate.push('-');
        }
    }
    let trimmed = candidate.trim_matches('-').to_owned();
    se_core::ops::remote::validate_alias(&trimmed).map_err(|_| {
        SeError::invalid(
            "remote alias",
            "pass `--alias NAME` (1..64 ASCII letters, digits, '_' or '-')",
        )
    })?;
    Ok(trimmed)
}

pub(crate) fn run<H: OwnerCommands + Presentation + 'static>(
    m: &ArgMatches,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    host: &'static H,
) -> io::Result<u8> {
    let parsed = (|| -> Result<(InitArgs, H::Context)> {
        if m.get_flag("version") || m.get_one::<String>("project").is_some() {
            return Err(invalid(
                "remote controls accept --home, not --project or --version",
            ));
        }
        if text(m, "key").is_some() {
            return Err(invalid("this machine control has no mutation-key argument"));
        }
        let args = decode_args(m)?;
        let cx = host.resolve_owner(
            text(m, "home").map(Into::into),
            m.get_flag("no_color"),
            json,
        )?;
        Ok((args, cx))
    })();
    let (args, cx) = match parsed {
        Ok(pair) => pair,
        Err(error) => {
            return host.write_error(&error, &se_types::RenderCx::default(), json, stdout, stderr);
        }
    };

    let report = execute(host, &cx, args, &mut |event| {
        progress::write(event, json, stderr)
    });

    if json {
        se_types::terminal::write_json_line(
            &mut *stdout,
            &serde_json::json!({"schema": "stateengine.remote-init/v1", "value": report}),
        )?;
    } else {
        write_human(&report, stdout)?;
    }
    stdout.flush()?;
    Ok(exit_code_for(&report))
}

fn exit_code_for(report: &InitReport) -> u8 {
    if report.complete {
        0
    } else if report
        .phases
        .iter()
        .any(|phase| matches!(phase.status, "ok" | "reused"))
    {
        2
    } else {
        1
    }
}

fn decode_args(m: &ArgMatches) -> Result<InitArgs> {
    let target = required(m, "target")?;
    let (destination, remote_path) = parse_remote_spec(&target)?;
    let alias = match text(m, "alias") {
        Some(explicit) => {
            se_core::ops::remote::validate_alias(&explicit)?;
            explicit
        }
        None => derive_alias(&destination)?,
    };
    let agent = text(m, "agent");
    if let Some(worker) = agent.as_deref() {
        validate_agent_name(worker)?;
    }
    let remote_home = text(m, "remote_home");
    if let Some(path) = remote_home.as_deref() {
        validate_remote_home(path)?;
    }
    let distribution = NativePath::from_local(
        std::env::current_exe().map_err(|_| invalid("a readable native distribution path"))?,
    )?;
    Ok(InitArgs {
        destination,
        remote_path,
        remote_home,
        alias,
        agent,
        allow_launch: m.get_flag("allow_launch"),
        distribution,
    })
}

fn execute<H: OwnerCommands + Presentation + 'static>(
    host: &'static H,
    context: &H::Context,
    args: InitArgs,
    progress: &mut dyn FnMut(se_host::remote::ssh::ImageProgress) -> Result<()>,
) -> InitReport {
    let mut report = InitReport {
        complete: false,
        alias: args.alias.clone(),
        destination: args.destination.clone(),
        remote_path: args.remote_path.clone(),
        remote_home: args.remote_home.clone(),
        host: None,
        project: None,
        agent: None,
        launch_allowed: false,
        phases: Vec::new(),
        error: None,
        remedy: None,
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            fail_phase(
                host,
                &mut report,
                "prepare_local",
                &SeError::invalid("remote setup", "an available native I/O runtime"),
            );
            return report;
        }
    };

    runtime.block_on(async {
        let cancelled = Arc::new(AtomicBool::new(false));
        let interrupted = pair::interruption();
        let work = run_phases(host, context, &args, &cancelled, progress, &mut report);
        tokio::pin!(work);
        match interrupted {
            Ok(sig) => {
                tokio::pin!(sig);
                tokio::select! {
                    biased;
                    () = &mut work => {}
                    _ = &mut sig => {
                        cancelled.store(true, Ordering::Release);
                        work.await;
                    }
                }
            }
            Err(_) => work.await,
        }
    });
    // An expired read-only inventory may still be inside a native syscall.
    // Its worker checks cancellation before continuing, while the CLI returns.
    runtime.shutdown_background();
    report
}

async fn run_phases<H: OwnerCommands + Presentation + 'static>(
    host: &'static H,
    context: &H::Context,
    args: &InitArgs,
    cancelled: &Arc<AtomicBool>,
    progress: &mut dyn FnMut(se_host::remote::ssh::ImageProgress) -> Result<()>,
    report: &mut InitReport,
) {
    let Some(dist_path) = stage_and_pair(host, context, args, cancelled, progress, report).await
    else {
        return;
    };
    let initialized = init_remote_project(
        &args.destination,
        &dist_path,
        &args.remote_path,
        args.remote_home.as_deref(),
        args.agent.as_deref(),
    )
    .await;
    let Some(remote) = report.settled(host, "init_remote_project", initialized) else {
        return;
    };
    // Record the proved remote project receipt before validating any optional
    // worker mismatch so partial progress is never lost.
    record_remote_project_receipt(report, &remote);
    if let Some(worker) = args.agent.as_deref()
        && remote.agent_name != worker
    {
        let err = SeError::invalid(
            "remote agent registration",
            &format!(
                "remote init returned agent '{}' instead of requested '{worker}'",
                terminal::line(&remote.agent_name)
            ),
        );
        fail_phase(host, report, "init_remote_project", &err);
        return;
    }
    record_remote_agent_and_phase(report, &remote);

    if !args.allow_launch {
        report.phase(
            "grant_launch_permission",
            "skipped",
            format!(
                "not requested; run `se remote permissions --name {} --launch` to grant later",
                args.alias
            ),
        );
        report.complete = true;
        return;
    }

    let consent = grant_launch_consent(host, context, &args.alias, &remote, cancelled).await;
    if let Some(reused_grant) = report.settled(host, "grant_launch_permission", consent) {
        report.launch_allowed = true;
        report.phase(
            "grant_launch_permission",
            if reused_grant { "reused" } else { "ok" },
            format!(
                "launch consent active for {}/{}",
                remote.project_id, remote.agent_id
            ),
        );
        report.complete = true;
    }
}

async fn stage_and_pair<H: OwnerCommands + Presentation + 'static>(
    host: &'static H,
    context: &H::Context,
    args: &InitArgs,
    cancelled: &Arc<AtomicBool>,
    progress: &mut dyn FnMut(se_host::remote::ssh::ImageProgress) -> Result<()>,
    report: &mut InitReport,
) -> Option<std::path::PathBuf> {
    let prepared = pair::request(
        host,
        context,
        OwnerInput::PrepareAdd {
            destination: args.destination.clone(),
            alias: args.alias.clone(),
        },
        Arc::clone(cancelled),
    )
    .await;
    report.settled(host, "prepare_local", prepared)?;
    report.phase(
        "prepare_local",
        "ok",
        format!("verified local owner and alias '{}'", args.alias),
    );

    let dist_path = report.settled(host, "stage_image", args.distribution.to_local())?;
    let staged = prepare_image(&args.destination, &dist_path, cancelled, progress).await;
    report.settled(host, "stage_image", staged)?;
    report.phase(
        "stage_image",
        "ok",
        "verified remote StateEngine executable over SSH",
    );

    let paired = pair::request(
        host,
        context,
        OwnerInput::Add {
            destination: args.destination.clone(),
            alias: args.alias.clone(),
            distribution: args.distribution.clone(),
            remote_home: args.remote_home.clone(),
        },
        Arc::clone(cancelled),
    )
    .await;
    let paired = report.settled(host, "pair_machine", paired)?;
    let reused = paired.value["reused"].as_bool() == Some(true);
    report.host = Some(paired.value["host"].clone());
    let binding = if reused { "reused" } else { "new" };
    report.phase(
        "pair_machine",
        if reused { "reused" } else { "ok" },
        format!("saved binding '{}' ({binding})", args.alias),
    );
    Some(dist_path)
}

async fn init_remote_project(
    destination: &str,
    distribution: &Path,
    remote_path: &str,
    remote_home: Option<&str>,
    agent: Option<&str>,
) -> Result<RemoteProjectInit> {
    let repo_flag = format!("--repo={remote_path}");
    let agent_flag = agent.map(|worker| format!("--agent={worker}"));
    let mut init_args: Vec<&str> = Vec::with_capacity(6);
    if let Some(home) = remote_home {
        init_args.push("--home");
        init_args.push(home);
    }
    init_args.extend(["init", &repo_flag, "--json"]);
    if let Some(flag) = agent_flag.as_deref() {
        init_args.push(flag);
    }
    let stdout = run_verified_se_command(destination, distribution, &init_args).await?;
    parse_init_envelope(&stdout)
}

fn parse_init_envelope(bytes: &[u8]) -> Result<RemoteProjectInit> {
    #[derive(serde::Deserialize)]
    struct InitEnvelope {
        schema: String,
        outcome: InitOutcome,
        project: ProjectPart,
        agent: AgentPart,
    }
    #[derive(serde::Deserialize)]
    struct ProjectPart {
        id: ProjectId,
        name: String,
        root: String,
    }
    #[derive(serde::Deserialize)]
    struct AgentPart {
        id: AgentId,
        name: String,
        outcome: IdentityOutcome,
    }
    let env: InitEnvelope = serde_json::from_slice(bytes)
        .map_err(|_| SeError::invalid("remote init", "a compatible se.init/v1 JSON response"))?;
    if env.schema != "se.init/v1" {
        return Err(SeError::invalid("remote init", "schema se.init/v1"));
    }
    Ok(RemoteProjectInit {
        project_id: env.project.id,
        project_name: env.project.name,
        project_root: env.project.root,
        agent_id: env.agent.id,
        agent_name: env.agent.name,
        project_reused: matches!(env.outcome, InitOutcome::AlreadyPresent),
        agent_reused: matches!(env.agent.outcome, IdentityOutcome::Existing),
    })
}

fn record_remote_project_receipt(report: &mut InitReport, remote: &RemoteProjectInit) {
    report.project = Some(serde_json::json!({
        "id": remote.project_id,
        "name": remote.project_name,
        "root": remote.project_root,
        "reused": remote.project_reused,
    }));
}

fn record_remote_agent_and_phase(report: &mut InitReport, remote: &RemoteProjectInit) {
    report.agent = Some(serde_json::json!({
        "id": remote.agent_id,
        "name": remote.agent_name,
        "reused": remote.agent_reused,
    }));
    report.phase(
        "init_remote_project",
        if remote.project_reused {
            "reused"
        } else {
            "ok"
        },
        format!(
            "project {} ({}) with agent {} ({})",
            terminal::line(&remote.project_name),
            remote.project_id,
            terminal::line(&remote.agent_name),
            remote.agent_id
        ),
    );
}

async fn grant_launch_consent<H: OwnerCommands + 'static>(
    host: &'static H,
    context: &H::Context,
    alias: &str,
    remote: &RemoteProjectInit,
    cancelled: &Arc<AtomicBool>,
) -> Result<bool> {
    let target = RemoteTarget {
        project: remote.project_id.clone(),
        agent: remote.agent_id.clone(),
    };
    let inventory = Deadline::new(LAUNCH_INVENTORY_TIMEOUT, Arc::clone(cancelled))?;
    let candidate = find_launch_candidate(&target, &inventory, async |after, bound: Deadline| {
        pair::bounded_request(
            host,
            context,
            OwnerInput::PairingLaunchPermissions {
                alias: alias.to_owned(),
                after,
                change: None,
            },
            bound.stage(CALL_TIMEOUT)?,
        )
        .await
        .map(|output| output.value)
    })
    .await?;

    let expected_revision = match &candidate.permission {
        Read::Present { value } if value.allowed => return Ok(true),
        Read::Present { value } => Some(value.revision.value.get()),
        Read::Absent { .. } => None,
        _ => {
            return Err(SeError::invalid(
                "launch consent",
                "readable current launch consent on the destination",
            ));
        }
    };

    let key = IdempotencyKey::new(uuid::Uuid::new_v4().to_string())?;
    let receipt = pair::request(
        host,
        context,
        OwnerInput::PairingLaunchPermissions {
            alias: alias.to_owned(),
            after: None,
            change: Some(LaunchPermissionChange {
                target: target.clone(),
                allowed: true,
                expected_revision,
                key,
            }),
        },
        Arc::clone(cancelled),
    )
    .await?;
    verify_grant_receipt(&receipt.value, &target)?;
    Ok(false)
}

const LAUNCH_INVENTORY_PAGES: usize = 256;
const LAUNCH_INVENTORY_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(serde::Deserialize)]
struct LaunchCandidatePage {
    targets: Vec<LaunchCandidate>,
    more: bool,
    next: Option<RemoteTarget>,
}

async fn find_launch_candidate(
    target: &RemoteTarget,
    bound: &Deadline,
    mut fetch: impl AsyncFnMut(Option<RemoteTarget>, Deadline) -> Result<serde_json::Value>,
) -> Result<LaunchCandidate> {
    let subject = "launch pairing permissions";
    let invalid = |expected| SeError::invalid(subject, expected);
    let cancelled = bound.cancelled();
    let mut after = None;
    let mut previous = None;
    for _ in 0..LAUNCH_INVENTORY_PAGES {
        bound.remaining()?;
        let value = tokio::select! {
            biased;
            () = tokio::time::sleep_until(bound.at().into()) => {
                cancelled.store(true, Ordering::Release);
                return Err(SeError::new(se_types::Detail::DeadlineExceeded(
                    se_types::details::DeadlineExceeded {
                        op: subject.into(),
                        deadline_ms: bound.budget().as_millis() as u64,
                    },
                )));
            }
            result = fetch(after.take(), bound.clone()) => result?,
        };
        bound.remaining()?;
        let page: LaunchCandidatePage = serde_json::from_value(value)
            .map_err(|_| invalid("a compatible destination agent inventory"))?;
        if page.more {
            let next = page
                .next
                .filter(|next| page.targets.last().is_some_and(|row| row.target == *next));
            let next =
                next.ok_or_else(|| invalid("a valid pagination cursor at the end of each page"))?;
            let order = launch_cursor_key(&next)?;
            if previous.is_some_and(|last| order <= last) {
                return Err(invalid("a strictly advancing pagination cursor"));
            }
            previous = Some(order);
            after = Some(next);
        }
        if let Some(found) = page.targets.into_iter().find(|row| row.target == *target) {
            return Ok(found);
        }
        if !page.more {
            return Err(invalid(
                "the initialized remote agent to appear in destination launch candidates",
            ));
        }
    }
    Err(invalid("a destination inventory within the 256-page limit"))
}

fn verify_grant_receipt(value: &serde_json::Value, expected: &RemoteTarget) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct ChangedReceipt {
        permission: PermissionPart,
        state: String,
    }
    #[derive(serde::Deserialize)]
    struct PermissionPart {
        target: RemoteTarget,
        allowed: bool,
    }
    let changed: ChangedReceipt =
        serde_json::from_value(value["changed"].clone()).map_err(|_| {
            SeError::invalid(
                "launch consent receipt",
                "a committed or replayed `changed` permission receipt from the destination",
            )
        })?;
    if changed.permission.target != *expected
        || !changed.permission.allowed
        || !matches!(changed.state.as_str(), "committed" | "replayed")
    {
        return Err(SeError::invalid(
            "launch consent receipt",
            "a confirmed allowed launch permission receipt for the requested target",
        ));
    }
    Ok(())
}

fn fail_phase<H: Presentation>(
    host: &H,
    report: &mut InitReport,
    phase: &'static str,
    error: &SeError,
) {
    let escaped = se_types::ErrorEnvelope::new(error.body.clone(), &se_types::RenderCx::default())
        .ok()
        .map(|env| host.escape_far_text(env));
    let detail = escaped
        .as_ref()
        .map(|env| env.message().to_owned())
        .unwrap_or_else(|| terminal::line(&error.to_string()).into_owned());
    let remedy = escaped.as_ref().map(|env| env.remedy().text.clone());
    let error_json = escaped
        .and_then(|env| serde_json::to_value(env).ok())
        .or_else(|| Some(serde_json::json!({"message": detail})));
    report.phase(phase, "failed", detail);
    report.remedy = remedy;
    report.error = error_json;
}

fn write_human(report: &InitReport, out: &mut impl Write) -> io::Result<()> {
    let alias = terminal::line(&report.alias);
    let destination = terminal::line(&report.destination);
    let remote_path = terminal::line(&report.remote_path);
    if report.complete {
        writeln!(
            out,
            "Initialized remote '{alias}' ({destination}:{remote_path})."
        )?;
    } else {
        let partial = report
            .phases
            .iter()
            .any(|p| matches!(p.status, "ok" | "reused"));
        let headline = if partial {
            "stopped with partial progress"
        } else {
            "failed before completing any phase"
        };
        writeln!(
            out,
            "Remote init for '{alias}' ({destination}:{remote_path}) {headline}:"
        )?;
    }
    if let Some(home) = report.remote_home.as_deref() {
        writeln!(out, "  Remote home: {}", terminal::line(home))?;
    }
    for phase in &report.phases {
        writeln!(
            out,
            "  [{}] {}: {}",
            phase.status,
            phase.phase,
            terminal::line(&phase.detail)
        )?;
    }
    if report.complete {
        return writeln!(out, "Next: se remote list --host {alias}");
    }
    if let Some(remedy) = report.remedy.as_deref().filter(|r| !r.is_empty()) {
        writeln!(out, "Remedy: {}", terminal::line(remedy))?;
    }
    writeln!(
        out,
        "Next: resolve the reported error, then rerun your original `se remote init` command to continue from the completed phases."
    )
}

#[cfg(test)]
mod tests;
