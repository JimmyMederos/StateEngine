//! Out-of-band Owner external-seat controls (`se external list|approve|revoke`),
//! dedicated authenticated blocking wait CLI (`se msg wait`), and the turn
//! state an external seat's runner reports (`se msg activity`).
use clap::{Arg, Command};
use se_core::store_error::store_error;
use se_host::{
    IpcEnvelope, IpcRequest, OperationOutput,
    client::{ClientOptions, lease::Deadline, presence::OwnerPresence},
    external::{
        ActivityState, ExternalApproveOutput, ExternalListOutput, ExternalMailWaitOutput,
        ExternalRequest, ExternalRevokeOutput, ExternalSessionActivityOutput,
    },
};
use se_store::{Scope, Snapshot};
use se_types::{ProjectId, RenderCx, Result, SeError, terminal};
use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

pub(crate) fn entry(args: &[OsString]) -> Option<io::Result<u8>> {
    // A cheap candidate filter keeps ordinary commands off this grammar; only
    // the parse below selects a transport route.
    let word = |w: &str| args.iter().skip(1).any(|a| a == w);
    if !(word("external")
        || word("approve")
        || word("deny")
        || (word("msg") && (word("wait") || word("activity"))))
    {
        return None;
    }
    let command = transport_command();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    match command.clone().try_get_matches_from(args) {
        Ok(matches) => {
            let (route, sub) = route(&matches)?;
            drop((stdout, stderr));
            Some(match route {
                Route::External => run_external(sub),
                Route::Approve => crate::approval::run(sub, true),
                Route::Deny => crate::approval::run(sub, false),
                Route::Wait => run_msg_wait(sub),
                Route::Activity => run_msg_activity(sub),
            })
        }
        Err(err) => {
            // Refuse only invocations that select a transport route; anything
            // else (`se msg send ...`) belongs to the ordinary CLI.
            let selected = command
                .ignore_errors(true)
                .try_get_matches_from(args)
                .ok()?;
            route(&selected)?;
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                return Some(write!(stdout, "{err}").map(|()| 0));
            }
            let se_err = crate::grammar::usage_error(err, args);
            let json = crate::grammar::json_requested(args);
            Some(crate::render::error::write(
                &se_err,
                &RenderCx::default(),
                json,
                &mut stdout,
                &mut stderr,
            ))
        }
    }
}

enum Route {
    External,
    Approve,
    Deny,
    Wait,
    Activity,
}

fn route(matches: &clap::ArgMatches) -> Option<(Route, &clap::ArgMatches)> {
    match matches.subcommand()? {
        ("external", sub) => Some((Route::External, sub)),
        ("approve", sub) => Some((Route::Approve, sub)),
        ("deny", sub) => Some((Route::Deny, sub)),
        ("msg", msg) => match msg.subcommand()? {
            ("wait", sub) => Some((Route::Wait, sub)),
            ("activity", sub) => Some((Route::Activity, sub)),
            _ => None,
        },
        _ => None,
    }
}

/// One grammar for the transport commands. The ordinary CLI's global flags are
/// shared, so they may lead or follow the command.
fn transport_command() -> Command {
    Command::new("se")
        .args(se_cli_spec::output_global_args())
        .subcommand(
            Command::new("external")
                .about("Manage owner-approved external seats")
                .subcommand_required(true)
                .subcommand(
                    Command::new("list")
                        .about("List pending external seat claims and active leases"),
                )
                .subcommand(
                    Command::new("approve")
                        .about("Approve a pending external seat claim once")
                        .arg(Arg::new("target").required(true)),
                )
                .subcommand(
                    Command::new("revoke")
                        .about("Revoke an active external seat")
                        .arg(Arg::new("agent").required(true)),
                ),
        )
        .subcommand(
            Command::new("approve")
                .about("List or approve pending tool-approval requests")
                .arg(Arg::new("target").required(false))
                .arg(Arg::new("option").long("option").requires("target"))
                .arg(Arg::new("form").long("form").requires("target")),
        )
        .subcommand(
            Command::new("deny")
                .about("Deny a pending tool-approval request")
                .arg(Arg::new("target").required(true))
                .arg(Arg::new("option").long("option"))
                .arg(Arg::new("reason").long("reason")),
        )
        .subcommand(
            Command::new("msg")
                .subcommand(
                    Command::new("wait")
                        .about("Block on the host's recipient-scoped mail registry until mail arrives or the seat closes")
                        .arg(Arg::new("after").long("after").help("Cursor from a previous `messages` result"))
                        .arg(
                            Arg::new("timeout")
                                .long("timeout")
                                .value_parser(clap::value_parser!(u64))
                                .help("Wait timeout in seconds (1..=300)"),
                        ),
                )
                .subcommand(
                    Command::new("activity")
                        .about("Report an external seat's turn state so `se msg wait` holds mail while it is busy")
                        .arg(
                            Arg::new("state")
                                .required(true)
                                .value_parser(["busy", "idle"])
                                .help("busy when a turn starts, idle when it ends"),
                        ),
                ),
        )
}

pub(crate) fn finish(
    result: Result<()>,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<u8> {
    match result {
        Ok(()) => Ok(0),
        Err(err) => crate::render::error::write(&err, &RenderCx::default(), json, stdout, stderr),
    }
}

/// A seat command's caller and project: the Owner's for the seat `--as` names,
/// otherwise the caller's own.
fn seat_scope(
    home: Option<PathBuf>,
    project: Option<String>,
    agent: Option<&str>,
    json: bool,
    op: &str,
) -> Result<(crate::bootstrap::Bootstrap, Option<ProjectId>)> {
    use crate::bootstrap::Bootstrap;
    Ok(if let Some(seat) = agent {
        let cx = Bootstrap::resolve_owner(home, false, json, op)?;
        let project = seat_project(&cx, project.as_deref(), seat)?;
        (cx, Some(project))
    } else {
        let cx = Bootstrap::resolve_either(home, project.clone(), false, json)?;
        let project = resolve_optional_project(&cx, project.as_deref())?;
        (cx, project)
    })
}

/// The caller's identity in this data home, observed on one closed pin.
fn observe(
    cx: &crate::bootstrap::Bootstrap,
) -> Result<(crate::route::files::Files, crate::route::admit::Caller)> {
    let crate::route::setup::Setup::Present((files, (reader, mut phase))) =
        crate::route::setup::uncommitted(crate::route::setup::inspect_phase(&cx.home, None))?
    else {
        return Err(crate::route::setup::required(cx));
    };
    let caller =
        crate::route::setup::uncommitted(crate::route::admit::observe(cx, &mut phase, &files))?;
    phase.close().map_err(|e| store_error(&e))?;
    drop(reader);
    Ok((files, caller))
}

fn run_msg_activity(sub: &clap::ArgMatches) -> io::Result<u8> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let home = sub.get_one::<String>("home").map(PathBuf::from);
    let project_arg = sub.get_one::<String>("project").cloned();
    let agent = sub.get_one::<String>("as").cloned();
    let state = match sub.get_one::<String>("state").map(String::as_str) {
        Some("busy") => ActivityState::Busy,
        _ => ActivityState::Idle,
    };
    let json = sub.get_flag("json");
    let quiet = sub.get_flag("quiet");
    let result = (|| -> Result<()> {
        let (cx, project) = seat_scope(
            home,
            project_arg,
            agent.as_deref(),
            json,
            "session.activity",
        )?;
        let request = ExternalRequest::SessionActivity {
            project,
            agent,
            session_id: None,
            state,
        };
        let out = send_seat_request(&cx, request, Duration::from_secs(30))?;
        let reported: ExternalSessionActivityOutput = serde_json::from_value(out.value)
            .map_err(|e| se_core::scope::unreadable("session activity output", &e.to_string()))?;
        if json {
            terminal::write_json_line(&mut stdout, &reported)
        } else if quiet {
            Ok(())
        } else {
            let state = match reported.state {
                ActivityState::Busy => "busy: `se msg wait` holds new mail until it reports idle",
                ActivityState::Idle if reported.turn_ended => {
                    "idle: the next `se msg wait` returns any unread mail at once"
                }
                ActivityState::Idle => "idle",
            };
            writeln!(stdout, "External seat {} is {state}", reported.agent_id)
        }
        .map_err(|e| se_core::scope::unreadable("stdout", &e.to_string()))
    })();
    finish(result, json, &mut stdout, &mut stderr)
}

fn run_external(ext: &clap::ArgMatches) -> io::Result<u8> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let home = ext.get_one::<String>("home").map(PathBuf::from);
    let project_arg = ext.get_one::<String>("project").cloned();
    let json = ext.get_flag("json");
    let quiet = ext.get_flag("quiet");
    let act_as = ext
        .subcommand()
        .map_or(ext, |(_, sub)| sub)
        .get_one::<String>("as")
        .is_some();
    let result = (|| -> Result<()> {
        if act_as {
            return Err(SeError::invalid(
                "--as",
                "Owner seat control without --as: `se external` approves and revokes seats, it never acts as one",
            ));
        }
        let cx =
            crate::bootstrap::Bootstrap::resolve_owner(home, false, json, "external seat control")?;
        let (request, project_needed) = match ext.subcommand() {
            Some(("list", _)) => {
                let project = resolve_optional_project(&cx, project_arg.as_deref())?;
                (ExternalRequest::List { project }, false)
            }
            Some(("approve", sub)) => {
                let target = sub.get_one::<String>("target").cloned().ok_or_else(|| {
                    SeError::invalid("approve target", "a pending claim ID or agent name or ID")
                })?;
                // Like revoke: the Chief of Staff's claim waits in the
                // coordination home, which no -p or folder selects.
                let chief = match &project_arg {
                    None => crate::route::chief::seat(&cx.home, &target, &cx.cwd)?,
                    Some(_) => None,
                };
                let project = match chief {
                    Some((home, _)) => Some(home),
                    None => resolve_optional_project(&cx, project_arg.as_deref())?,
                };
                (ExternalRequest::ApproveTarget { project, target }, false)
            }
            Some(("revoke", sub)) => {
                let agent = sub
                    .get_one::<String>("agent")
                    .cloned()
                    .ok_or_else(|| SeError::invalid("agent", "an agent name or ID"))?;
                let project = seat_project(&cx, project_arg.as_deref(), &agent)?;
                (
                    ExternalRequest::Revoke {
                        project: Some(project),
                        agent,
                    },
                    true,
                )
            }
            _ => return Err(SeError::invalid("external", "list, approve, or revoke")),
        };
        let _ = project_needed;
        let out = send_owner_external(&cx, request, Duration::from_secs(30))?;
        render_external_output(&out, json, quiet, &mut stdout)
            .map_err(|e| se_core::scope::unreadable("stdout", &e.to_string()))
    })();
    finish(result, json, &mut stdout, &mut stderr)
}

fn run_msg_wait(wait: &clap::ArgMatches) -> io::Result<u8> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let home = wait.get_one::<String>("home").map(PathBuf::from);
    let project_arg = wait.get_one::<String>("project").cloned();
    let agent = wait.get_one::<String>("as").cloned();
    let after = wait.get_one::<String>("after").cloned();
    let timeout_secs = wait.get_one::<u64>("timeout").copied().unwrap_or(25);
    let timeout_ms = timeout_secs.saturating_mul(1000);
    let json = wait.get_flag("json");
    let quiet = wait.get_flag("quiet");
    let result = (|| -> Result<()> {
        let (cx, project) = seat_scope(home, project_arg, agent.as_deref(), json, "msg.wait")?;
        let request = ExternalRequest::MailWait {
            project,
            agent,
            session_id: None,
            after,
            timeout_ms: Some(timeout_ms),
        };
        let out = send_seat_request(
            &cx,
            request,
            Duration::from_millis(timeout_ms.saturating_add(10_000)),
        )?;
        let waited: ExternalMailWaitOutput = serde_json::from_value(out.value)
            .map_err(|e| se_core::scope::unreadable("mail wait output", &e.to_string()))?;
        if json {
            terminal::write_json_line(&mut stdout, &waited)
                .map_err(|e| se_core::scope::unreadable("stdout", &e.to_string()))?;
        } else if !quiet {
            write_wait_plain(&waited, &mut stdout)
                .map_err(|e| se_core::scope::unreadable("stdout", &e.to_string()))?;
        }
        Ok(())
    })();
    finish(result, json, &mut stdout, &mut stderr)
}

/// A bridge approves its own pending claim with the same Owner proof and host
/// checks as `se external approve`, so it binds only outside every agent tree.
pub(crate) fn approve_own_claim(home: &std::path::Path, claim_id: &str) -> Result<()> {
    let cx = crate::bootstrap::Bootstrap::resolve_owner(
        Some(home.to_path_buf()),
        true,
        true,
        "external seat control",
    )?;
    let request = ExternalRequest::Approve {
        claim_id: claim_id.to_owned(),
    };
    send_owner_external(&cx, request, Duration::from_secs(30)).map(drop)
}

pub(crate) fn send_owner_external(
    cx: &crate::bootstrap::Bootstrap,
    request: ExternalRequest,
    timeout: Duration,
) -> Result<OperationOutput> {
    let (files, caller) = observe(cx)?;
    if !matches!(caller.admission.actor, se_store::Actor::Human(_))
        || caller.admission.session.is_some()
    {
        return Err(SeError::new(se_types::Detail::OwnerRequired(
            se_types::details::OwnerRequired {
                op: "external seat control".into(),
            },
        )));
    }
    let owner = caller.owner.as_ref().ok_or_else(|| {
        SeError::invalid("external seat control", "a verified native human Owner")
    })?;
    let endpoint = se_core::scope::require_present(
        crate::route::execute::endpoint(&files)?,
        "external seat host",
        "Start the local StateEngine host (`se up`) first.",
    )?;
    let options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout,
        cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let call = IpcEnvelope {
        version: se_types::API_VERSION,
        request_id: 1,
        generation: endpoint.generation,
        authority: None,
        presence: Some(OwnerPresence::from_observation(owner.native_observation())),
        cli_selections: None,
        request: IpcRequest::External(Box::new(request)),
    };
    crate::ipc::exchange_output(
        &endpoint,
        crate::route::execute::credential(cx, &files)?,
        call,
        &options,
    )
}

/// Send a seat-scoped request (wait or activity) with the caller's own credential.
fn send_seat_request(
    cx: &crate::bootstrap::Bootstrap,
    request: ExternalRequest,
    timeout: Duration,
) -> Result<OperationOutput> {
    let (files, caller) = observe(cx)?;
    let endpoint = se_core::scope::require_present(
        crate::route::execute::endpoint(&files)?,
        "mail wait host",
        "Start the local StateEngine host (`se up`) first.",
    )?;
    let options = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout,
        cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let presence = caller
        .owner
        .as_ref()
        .map(|owner| OwnerPresence::from_observation(owner.native_observation()));
    let is_mail_wait = matches!(request, ExternalRequest::MailWait { .. });
    let call = IpcEnvelope {
        version: se_types::API_VERSION,
        request_id: 1,
        generation: endpoint.generation,
        authority: None,
        presence,
        cli_selections: None,
        request: IpcRequest::External(Box::new(request)),
    };
    let credential = crate::route::execute::credential(cx, &files)?;
    if is_mail_wait {
        let _ = Deadline::from_long_poll_options(&options)?;
        crate::ipc::exchange_long_poll_output(&endpoint, credential, call, &options)
    } else {
        let _ = Deadline::from_options(&options)?;
        crate::ipc::exchange_output(&endpoint, credential, call, &options)
    }
}

pub(crate) fn resolve_optional_project(
    cx: &crate::bootstrap::Bootstrap,
    explicit: Option<&str>,
) -> Result<Option<ProjectId>> {
    if let Some(selector) = explicit {
        return crate::route::select::resolve_project_selector(&cx.home, selector).map(Some);
    }
    let crate::route::setup::Setup::Present((files, (reader, mut phase))) =
        crate::route::setup::uncommitted(crate::route::setup::inspect_phase(&cx.home, None))?
    else {
        return Ok(None);
    };
    let mut caller =
        crate::route::setup::uncommitted(crate::route::admit::observe(cx, &mut phase, &files))?;
    let mut snap = phase
        .into_snapshot(se_core::admission::read_scope(&caller.admission))
        .map_err(|e| store_error(&e))?;
    let dummy = se_core::ops::AnyOp::ProjectStatus(Default::default());
    let _ = crate::route::select::apply(cx, &mut snap, &mut caller.admission, &dummy);
    let _ = snap.close();
    drop(reader);
    Ok(match caller.admission.scope {
        Scope::Project(project) => Some(project),
        Scope::Registry => None,
    })
}

/// The project of the seat `--as` or `revoke` names. The Chief of Staff's
/// seat lives in the coordination home, which no -p or folder names: the
/// bare form acts there.
fn seat_project(
    cx: &crate::bootstrap::Bootstrap,
    explicit: Option<&str>,
    seat: &str,
) -> Result<ProjectId> {
    if explicit.is_none()
        && let Some((home, _)) = crate::route::chief::seat(&cx.home, seat, &cx.cwd)?
    {
        return Ok(home);
    }
    resolve_required_project(cx, explicit)
}

fn resolve_required_project(
    cx: &crate::bootstrap::Bootstrap,
    explicit: Option<&str>,
) -> Result<ProjectId> {
    resolve_optional_project(cx, explicit)?.ok_or_else(|| {
        SeError::new(se_types::Detail::ProjectRequired(
            se_types::details::ProjectRequired { choices: vec![] },
        ))
    })
}

fn write_wait_plain(waited: &ExternalMailWaitOutput, stdout: &mut impl Write) -> io::Result<()> {
    if waited.status == "busy" {
        return writeln!(
            stdout,
            "Seat is busy: {} unread message(s) held until it reports idle (cursor: {})",
            waited.ids.len(),
            waited.cursor
        );
    }
    if waited.ids.is_empty() || waited.status != "messages" {
        return writeln!(
            stdout,
            "No new mail (status: {}, cursor: {})",
            terminal::line(&waited.status),
            waited.cursor
        );
    }
    writeln!(
        stdout,
        "Pending mail ({} message(s), complete: {}, cursor: {}):",
        waited.ids.len(),
        waited.complete,
        waited.cursor
    )?;
    for id in &waited.ids {
        writeln!(stdout, "  {id}")?;
    }
    Ok(())
}

/// Like the ordinary CLI, `--quiet` suppresses plain success output; JSON and
/// refusals still print.
fn render_external_output(
    out: &OperationOutput,
    json: bool,
    quiet: bool,
    stdout: &mut impl Write,
) -> io::Result<()> {
    if json {
        return terminal::write_json_line(stdout, &out.value);
    }
    if quiet {
        return Ok(());
    }
    match out.schema.as_str() {
        "se.external-list/v1" => {
            if let Ok(list) = serde_json::from_value::<ExternalListOutput>(out.value.clone()) {
                writeln!(stdout, "Pending claims: {}", list.pending_claims.len())?;
                for claim in &list.pending_claims {
                    writeln!(
                        stdout,
                        "  {} — agent {} ({}) pid {} scope {}",
                        terminal::line(&claim.claim_id),
                        terminal::line(&claim.agent_name),
                        claim.agent_id,
                        claim.peer_pid,
                        terminal::line(&claim.scope)
                    )?;
                    write_peer_binary(
                        stdout,
                        "    ",
                        claim.peer_executable.as_deref(),
                        &claim.peer_image_sha256,
                    )?;
                }
                writeln!(
                    stdout,
                    "Active external leases: {}",
                    list.active_leases.len()
                )?;
                for lease in &list.active_leases {
                    writeln!(
                        stdout,
                        "  {} ({}) — session {} gen {} pid {}",
                        terminal::line(&lease.agent_name),
                        lease.agent_id,
                        lease.session_id,
                        lease.lease_generation,
                        lease.peer_pid
                    )?;
                    write_peer_binary(
                        stdout,
                        "    ",
                        lease.peer_executable.as_deref(),
                        &lease.peer_image_sha256,
                    )?;
                }
            }
        }
        "se.external-approve/v1" => {
            if let Ok(approved) = serde_json::from_value::<ExternalApproveOutput>(out.value.clone())
            {
                writeln!(
                    stdout,
                    "Approved external seat {} (session {}, lease generation {})",
                    terminal::line(&approved.agent_name),
                    approved.session_id,
                    approved.lease_generation
                )?;
                write_peer_binary(
                    stdout,
                    "  ",
                    approved.peer_executable.as_deref(),
                    &approved.peer_image_sha256,
                )?;
            }
        }
        "se.external-revoke/v1" => {
            if let Ok(revoked) = serde_json::from_value::<ExternalRevokeOutput>(out.value.clone()) {
                writeln!(
                    stdout,
                    "Revoked external seat {} (session {})",
                    revoked.agent_id, revoked.session_id
                )?;
            }
        }
        _ => terminal::write_json_line(stdout, &out.value)?,
    }
    Ok(())
}

fn write_peer_binary(
    stdout: &mut impl Write,
    indent: &str,
    executable: Option<&str>,
    image_sha256: &str,
) -> io::Result<()> {
    let safe_path = executable.map(terminal::quoted);
    let image_sha256 = terminal::line(image_sha256);
    match (safe_path.as_deref(), !image_sha256.is_empty()) {
        (Some(path), true) => writeln!(stdout, "{indent}binary: {path} (sha256: {image_sha256})"),
        (None, true) => writeln!(stdout, "{indent}sha256: {image_sha256}"),
        (Some(path), false) => writeln!(stdout, "{indent}binary: {path}"),
        (None, false) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_receipt_neutralizes_control_sequences_in_names_and_paths() -> io::Result<()> {
        let controls = "\x1b]0;title\x07\x1b[31m\u{009b}\u{009d}\u{202e}\u{2069}\u{061c}";
        let output = OperationOutput {
            schema: "se.external-approve/v1".into(),
            value: serde_json::json!({
                "claim_id": "claim_fixture",
                "project_id": "prj_01000000-0000-7000-8000-000000000001",
                "agent_id": "ag_01000000-0000-7000-8000-000000000002",
                "agent_name": format!("worker{controls}"),
                "session_id": "ses_01000000-0000-7000-8000-000000000003",
                "lease_generation": 1,
                "peer_executable": format!("/fixture/probe{controls}"),
                "expires_at_us": 1
            }),
            window: None,
        };
        let mut bytes = Vec::new();
        render_external_output(&output, false, false, &mut bytes)?;
        let text = String::from_utf8(bytes).map_err(io::Error::other)?;
        assert!(text.contains("Approved external seat worker"), "{text:?}");
        assert!(text.contains(r#"binary: "/fixture/probe"#), "{text:?}");
        assert!(
            !text
                .chars()
                .any(|ch| controls.contains(ch) && !ch.is_ascii_graphic()),
            "{text:?}"
        );
        let mut bytes = Vec::new();
        render_external_output(&output, true, false, &mut bytes)?;
        let serialized = String::from_utf8(bytes).map_err(io::Error::other)?;
        assert!(serialized.contains(r"\u009b\u009d\u202e\u2069\u061c"));
        assert!(!serialized.contains(['\u{009b}', '\u{009d}', '\u{202e}', '\u{2069}', '\u{061c}']));
        let value: serde_json::Value =
            serde_json::from_str(&serialized).map_err(io::Error::other)?;
        assert_eq!(value, output.value);
        Ok(())
    }

    #[test]
    fn quote_terminal_text_escapes_controls_bidi_and_prevents_collisions() {
        let with_newline = terminal::quoted("/tmp/a\nb");
        let with_literal_backslash_n = terminal::quoted(r"/tmp/a\nb");
        assert_ne!(with_newline, with_literal_backslash_n);
        assert_eq!(with_newline, r#""/tmp/a\nb""#);
        assert_eq!(with_literal_backslash_n, r#""/tmp/a\\nb""#);

        let tricky = terminal::quoted("/tmp/\u{202E}\u{200B}\u{2028}\u{2029}fake\x1b[31m\"x");
        assert!(!tricky.contains('\u{202E}'));
        assert!(!tricky.contains('\u{200B}'));
        assert!(!tricky.contains('\u{2028}'));
        assert!(!tricky.contains('\u{2029}'));
        assert!(!tricky.contains('\x1b'));
        assert!(tricky.contains(r"\u{202e}"));
        assert!(tricky.contains(r"\u{200b}"));
        assert!(tricky.contains(r"\u{2028}"));
        assert!(tricky.contains(r"\u{2029}"));
        assert!(tricky.contains(r#"\""#));
    }
}
