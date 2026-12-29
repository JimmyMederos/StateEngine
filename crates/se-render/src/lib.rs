mod acp;
mod administration;
pub mod approval;
mod chief;
mod continuity;
mod control;
mod credential;
mod doctor;
pub mod error;
mod event;
mod forget;
mod guide;
#[cfg(feature = "import")]
mod import;
mod labels;
#[cfg(test)]
mod mail_state_tests;
mod read;
mod remote;
pub use remote::WatchRenderer;
mod restore;
mod stop;
mod transcript;
mod transfer;
mod wake;
mod write;

use se_core::{
    ops::{AnyOutput, MessageReadOutput},
    registry::HumanKind,
};
use se_types::terminal;
use std::io::{self, Write};

/// Plain renderers write UTF-8. Apply the same terminal policy at their shared
/// output boundary, including formatter output such as compact Atlas and JSON previews.
struct TerminalWriter<'a, W>(&'a mut W);

impl<W: Write> Write for TerminalWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
        self.0.write_all(terminal::text(text).as_bytes())?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub(crate) fn se_prefix(home: Option<&std::path::Path>) -> String {
    se_core::ops::AgentCommand::se_prefix(home)
}

/// The invocation words a printed follow-up command repeats, so it runs in
/// the same state home and as the same caller.
#[derive(Clone, Copy, Default)]
pub struct CommandHints<'a> {
    /// The state home, `None` when the platform default home is implied.
    pub home: Option<&'a std::path::Path>,
    /// The `--as <seat>` external seat the Owner is acting as.
    pub act_as: Option<&'a str>,
}

/// Commands printed by a local consumer retain its resolved state home.
pub fn output_at(
    value: &AnyOutput,
    json: bool,
    quiet: bool,
    home: &std::path::Path,
    atlas: Option<&se_core::ops::AtlasOptions>,
    out: &mut impl Write,
) -> io::Result<u8> {
    output_with_home_hint(value, json, quiet, Some(home), atlas, out)
}

/// Render CLI output, including `--home` in generated command hints only when
/// `home` is `Some` (omitted when the platform default home is implied).
pub fn output_with_home_hint(
    value: &AnyOutput,
    json: bool,
    quiet: bool,
    home: Option<&std::path::Path>,
    atlas: Option<&se_core::ops::AtlasOptions>,
    out: &mut impl Write,
) -> io::Result<u8> {
    let hints = CommandHints { home, act_as: None };
    output_with_hints(value, json, quiet, hints, atlas, out)
}

/// Render CLI output, repeating `hints` in generated follow-up commands.
pub fn output_with_hints(
    value: &AnyOutput,
    json: bool,
    quiet: bool,
    hints: CommandHints<'_>,
    atlas: Option<&se_core::ops::AtlasOptions>,
    out: &mut impl Write,
) -> io::Result<u8> {
    // Atlas exits honor --require-complete in compact and JSON output alike.
    let atlas_code = atlas.and_then(|options| value.atlas_exit(options.require_complete));
    if !json
        && let Some(options) = atlas
        && let Some((text, truncated)) = se_mcp::compact_checked(
            value,
            options.byte_budget as usize,
            options.explain,
            se_atlas::render::Surface::Cli,
        )
        .map_err(io::Error::other)?
    {
        let mut code = atlas_code.unwrap_or_else(|| value.exit_code());
        if options.require_complete && truncated && code == 0 {
            code = 2;
        }
        if !quiet || code != 0 {
            write!(TerminalWriter(out), "{text}")?;
        }
        out.flush()?;
        return Ok(code);
    }
    let code = render_output(value, json, quiet, hints, out)?;
    Ok(atlas_code.unwrap_or(code))
}
pub fn output(value: &AnyOutput, json: bool, quiet: bool, out: &mut impl Write) -> io::Result<u8> {
    render_output(value, json, quiet, CommandHints::default(), out)
}
/// Render one human `se watch` batch while retaining friendly target names across follow pages,
/// preserving the same exit code and `--quiet` contract as `output`.
pub fn watch_page(
    renderer: &mut WatchRenderer,
    value: &AnyOutput,
    quiet: bool,
    final_page: bool,
    out: &mut impl Write,
) -> io::Result<u8> {
    let AnyOutput::RemoteWatch(watch) = value else {
        return render_output(value, false, quiet, CommandHints::default(), out);
    };
    let code = value.exit_code();
    if !quiet || code != 0 {
        remote::watch_with(renderer, &watch.value, final_page, &mut TerminalWriter(out))?;
    } else {
        renderer.absorb(&watch.value);
    }
    out.flush()?;
    Ok(code)
}
fn render_output(
    value: &AnyOutput,
    json: bool,
    quiet: bool,
    hints: CommandHints<'_>,
    out: &mut impl Write,
) -> io::Result<u8> {
    if !json && matches!(value, AnyOutput::HookClaude(_)) {
        return Err(io::Error::other(
            "native hook output requires its provider framing writer",
        ));
    }
    if json {
        terminal::write_json_line(&mut *out, &se_mcp::presented(value))?;
    } else if !quiet
        || value.exit_code() != 0
        || matches!(value.human_kind(), HumanKind::Help | HumanKind::Guide)
    {
        if let Some(text) = se_mcp::compact(value, 4096, false, se_atlas::render::Surface::Cli)
            .map_err(io::Error::other)?
        {
            write!(TerminalWriter(out), "{text}")?;
            out.flush()?;
            return Ok(value.exit_code());
        }
        render_human(value, hints, &mut TerminalWriter(out))?;
    }
    out.flush()?;
    Ok(value.exit_code())
}
fn render_human(
    value: &AnyOutput,
    hints: CommandHints<'_>,
    out: &mut impl Write,
) -> io::Result<()> {
    match value {
        AnyOutput::MessageRead(v) => return message_read(&v.value, out),
        AnyOutput::MessageDisposition(v) => {
            return writeln!(out, "{}: {}.", v.value.disposition, v.value.message_id);
        }
        _ => {}
    }
    let kind = value.human_kind();
    if let Some(done) = render_core_outputs(kind, value, hints.home, out) {
        return done;
    }
    render_control_and_session(kind, value, hints, out)
}

fn render_core_outputs(
    kind: HumanKind,
    value: &AnyOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> Option<io::Result<()>> {
    Some(match (kind, value) {
        (HumanKind::RemoteLaunch, AnyOutput::RemoteLaunch(v)) => remote::launch(&v.value, out),
        (HumanKind::RemoteStop, AnyOutput::RemoteStop(v)) => remote::stop(&v.value, out),
        (HumanKind::RemoteDelegate, AnyOutput::RemoteDelegate(v)) => {
            remote::delegate(&v.value, out)
        }
        (HumanKind::RemoteList, AnyOutput::RemoteList(v)) => remote::list(&v.value, out),
        (HumanKind::RemoteWatch, AnyOutput::RemoteWatch(v)) => remote::watch(&v.value, out),
        (HumanKind::RemoteSend, AnyOutput::RemoteSend(v)) => remote::send(&v.value, out),
        (HumanKind::Resume, AnyOutput::Resume(v)) => continuity::resume_at(&v.value, home, out),
        (HumanKind::Handoff, AnyOutput::HandoffExport(v)) => continuity::handoff(&v.value, out),
        (HumanKind::SessionContext, AnyOutput::SessionContext(v)) => {
            write!(out, "{}", v.value.assembled_model_input)
        }
        (HumanKind::Version, AnyOutput::MetaVersion(v)) => {
            writeln!(out, "stateengine {}", v.value.version)
        }
        (HumanKind::Help, AnyOutput::MetaHelp(v)) => write!(out, "{}", v.value.usage),
        (HumanKind::Guide, AnyOutput::MetaGuide(v)) => guide::output(&v.value, out),
        (HumanKind::Schema, AnyOutput::MetaSchema(v)) => read::schema(&v.value, out),
        #[cfg(feature = "import")]
        (HumanKind::Import, AnyOutput::ImportNode(v)) => import::output(&v.value, out),
        (HumanKind::Erasure, AnyOutput::StoreForget(v)) => forget::output(&v.value, out),
        (HumanKind::Restore, AnyOutput::StoreRestore(v)) => restore::output(&v.value, out),
        (HumanKind::CredentialRecovery, AnyOutput::CredentialRecover(v)) => {
            credential::output(&v.value, out)
        }
        (HumanKind::Init, AnyOutput::ProjectInit(v)) => write::init(&v.value, home, out),
        (HumanKind::ProjectMove, AnyOutput::ProjectMove(v)) => write::move_output(&v.value, out),
        (HumanKind::WorktreeRemove, AnyOutput::WorktreeRemove(v)) => writeln!(
            out,
            "Removed worktree {} ({}; pruned={})",
            v.value.path, v.value.worktree_name, v.value.pruned
        ),
        (HumanKind::Bundle, AnyOutput::DiagnosticBundle(v)) => render_bundle(&v.value, out),
        (HumanKind::Diagnosis, AnyOutput::DoctorInspect(v)) => doctor::diagnosis(&v.value, out),
        (HumanKind::Repair, AnyOutput::DoctorRepair(v)) => doctor::repair(&v.value, out),
        (HumanKind::Status, AnyOutput::ProjectStatus(v)) => read::status_at(&v.value, home, out),
        (HumanKind::Assignment, AnyOutput::AssignmentWrite(v)) => {
            writeln!(out, "Assignment {}: {}", v.value.assignment, v.value.state)
        }
        (HumanKind::Assignment, AnyOutput::AssignmentList(v)) => read::assignments(&v.value, out),
        (HumanKind::PublishTurn, AnyOutput::SessionPublishTurn(v)) => {
            render_publish_turn(&v.value, out)
        }
        (HumanKind::Principal, AnyOutput::IdentityWhoami(v)) => render_principal(&v.value, out),
        (HumanKind::Captain, _) => render_captain(value, out),
        (HumanKind::Chief, _) => chief::render_at(value, home, out),
        _ => return None,
    })
}

fn render_control_and_session(
    kind: HumanKind,
    value: &AnyOutput,
    hints: CommandHints<'_>,
    out: &mut impl Write,
) -> io::Result<()> {
    let home = hints.home;
    match (kind, value) {
        (HumanKind::ConfigReceipt, AnyOutput::ConfigSet(v)) => {
            administration::config(&v.value, out)
        }
        (HumanKind::ConfigReceipt, AnyOutput::DelegationSet(v)) => {
            administration::delegation(&v.value, out)
        }
        (HumanKind::ConfigValue, AnyOutput::ConfigGet(v)) => {
            administration::config_value(&v.value, out)
        }
        (HumanKind::ConfigPage, AnyOutput::ConfigList(v)) => {
            administration::config_page(&v.value, out)
        }
        (HumanKind::HarnessReceipt, AnyOutput::HarnessAdd(v)) => {
            administration::harness_at(&v.value, home, out)
        }
        (HumanKind::HarnessList, AnyOutput::HarnessList(v)) => {
            administration::harness_list(&v.value, out)
        }
        (HumanKind::AgentPage, AnyOutput::AgentList(v)) => administration::agents(&v.value, out),
        (HumanKind::AgentStatus, AnyOutput::AgentShow(v)) => {
            administration::agent_status_at(&v.value, home, out)
        }
        (HumanKind::AgentReceipt, AnyOutput::AgentCreate(v)) => {
            administration::agent(&v.value, out)
        }
        (HumanKind::AgentExport, AnyOutput::AgentExport(v)) => transfer::export(&v.value, out),
        (HumanKind::AgentMove, AnyOutput::AgentMove(v)) => transfer::moved(&v.value, out),
        (HumanKind::AgentImport, AnyOutput::AgentImport(v)) => transfer::imported(&v.value, out),
        (HumanKind::Launch, AnyOutput::AgentLaunch(v)) => control::launch_at(&v.value, home, out),
        (HumanKind::Stop, AnyOutput::AgentStop(v)) => stop::output(&v.value, out),
        (HumanKind::Wake, AnyOutput::AgentWake(v)) => wake::output(&v.value, out),
        (HumanKind::DelegateStart, AnyOutput::DelegateStart(v)) => {
            control::delegate_start(&v.value, home, out)
        }
        (HumanKind::DelegateCancel, AnyOutput::DelegateCancel(v)) => {
            control::delegate_cancel(&v.value, out)
        }
        (HumanKind::Remove, AnyOutput::ProjectRemove(v)) => control::remove(&v.value, out),
        (HumanKind::HistoryPage, AnyOutput::HistoryList(v)) => event::page(&v.value, hints, out),
        (HumanKind::SearchPage, AnyOutput::HistorySearch(v)) => {
            event::search_page_at(&v.value, home, out)
        }
        (HumanKind::Event, AnyOutput::EventRead(v)) => event::output(&v.value, hints, out),
        (HumanKind::MessageReceipt, AnyOutput::MessageSend(v)) => write::message(&v.value, out),
        (HumanKind::MessagePage, AnyOutput::MessageList(v)) => read::messages(&v.value, out),
        (HumanKind::MessageWait, AnyOutput::MessageWait(v)) => writeln!(
            out,
            "Mail wait: {} ({} unread message(s); cursor {})",
            v.value.status,
            v.value.ids.len(),
            v.value.cursor
        ),
        (HumanKind::WorkingState, AnyOutput::WorkingStateGet(v)) => {
            read::working_state(&v.value, out)
        }
        (HumanKind::WorkingStateReceipt, AnyOutput::WorkingStateSet(v)) => {
            write::working_state(&v.value, out)
        }
        (HumanKind::RuntimeStart, AnyOutput::RuntimeUp(v)) => write::runtime_start(&v.value, out),
        (HumanKind::RuntimeStop, AnyOutput::RuntimeDown(v)) => write::runtime_stop(&v.value, out),
        (HumanKind::Uninstall, AnyOutput::Uninstall(v)) => write::uninstall(&v.value, out),
        _ => Err(renderer_disagreement()),
    }
}

fn render_bundle(
    value: &se_core::ops::DiagnosticBundleOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(out, "Diagnostic file: {}", value.path)?;
    writeln!(out, "{} bytes; SHA-256 {}", value.bytes, value.sha256)?;
    if !value.complete {
        writeln!(
            out,
            "Collection incomplete; the file names unreadable or omitted sections."
        )?;
    }
    writeln!(
        out,
        "Review the redacted file before sharing it. Delete it when no longer needed."
    )
}

fn render_principal(value: &se_core::ops::PrincipalOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Agent {} ({}) in project {} ({})",
        value.agent.name, value.agent.id, value.project.name, value.project.id
    )?;
    match &value.session {
        Some(session) => writeln!(
            out,
            "Session {} ({}), generation {}",
            session.id, value.binding.state, session.generation
        ),
        None => writeln!(
            out,
            "No session: the Owner is acting as this external seat ({})",
            value.binding.auth
        ),
    }
}

fn render_publish_turn(
    value: &se_core::ops::SessionPublishTurnOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    let verb = if matches!(value.commit.state, se_types::CommitState::Replayed) {
        "already published"
    } else {
        "published"
    };
    writeln!(
        out,
        "Turn {} {verb} as event {} (cursor {})",
        value.vendor_turn_id, value.commit.event_id, value.cursor
    )?;
    let body = match (value.body_stored, value.content_verified) {
        (false, _) => "no prose stored, so its digest was not kept",
        (true, true) => "prose stored; complete body matched its digest",
        (true, false) => "prose stored; body digest recorded as reported",
    };
    writeln!(out, "Session {}: {body}", value.session_id)?;
    writeln!(out, "Request key: {}", value.commit.idempotency_key)
}

fn write_current_captain(
    captain: Option<&se_types::ActorRef>,
    out: &mut impl Write,
) -> io::Result<()> {
    match captain {
        Some(captain) => writeln!(out, "Current captain: {} ({})", captain.name, captain.id),
        None => writeln!(out, "No current captain is set."),
    }
}

fn render_captain(value: &AnyOutput, out: &mut impl Write) -> io::Result<()> {
    match value {
        AnyOutput::CaptainShow(v) => match &v.value.captain {
            Some(captain) => writeln!(out, "Captain: {} ({})", captain.name, captain.id),
            None => writeln!(out, "No captain is set."),
        },
        AnyOutput::CaptainSet(v) => {
            writeln!(
                out,
                "Recorded captain: {} ({})",
                v.value.captain.name, v.value.captain.id
            )?;
            write_current_captain(v.value.current_captain.as_ref(), out)?;
            match &v.value.one_agent_project {
                se_types::Read::Present { value: true } => {
                    writeln!(out, "Warning: this project has one agent.")
                }
                se_types::Read::Present { value: false } => Ok(()),
                other => writeln!(out, "Agent count not established: {other:?}"),
            }
        }
        AnyOutput::CaptainClear(v) => {
            writeln!(out, "Recorded captain clear.")?;
            write_current_captain(v.value.current_captain.as_ref(), out)
        }
        _ => Err(renderer_disagreement()),
    }
}

fn message_read(value: &MessageReadOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "{} → {} [{}]",
        terminal::line(read::message_sender_label(&value.message)),
        terminal::line(&value.message.to.name),
        value.message.id
    )?;
    read::notification::message_state(&value.message, out)?;
    writeln!(out, "{}", value.message.body.text)?;
    writeln!(
        out,
        "{}",
        if value.marked_read {
            "Marked read."
        } else {
            "Inspection; recipient read mark unchanged."
        }
    )
}
fn renderer_disagreement() -> io::Error {
    io::Error::other("registered output and human renderer disagree")
}

/// Keep every achieved hazard fact while deferring the final Windows verdict.
pub fn uninstall_deferred(
    value: &se_core::ops::UninstallOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    write::uninstall_deferred(value, out)
}
