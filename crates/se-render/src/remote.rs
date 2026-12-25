use se_core::ops::remote::*;
use se_types::{Omission, Read, remote::*, terminal};
use std::io::{self, Write};
/// A fact that may not have settled, as plain text.
fn fact<T>(v: &Read<T>, present: impl Fn(&T) -> String) -> String {
    match v {
        Read::Present { value } => present(value),
        Read::Absent { checked } => format!("absent ({checked})"),
        Read::Unreadable { source, reason, .. } => format!("unreadable {source}: {reason}"),
        Read::Unknown { what } => format!("unknown: {what}"),
    }
}
fn status(value: &RemoteAgentStatus) -> String {
    match value {
        RemoteAgentStatus::Running { session, lifecycle } => {
            format!("running (lifecycle {lifecycle}, session {session})")
        }
        RemoteAgentStatus::Starting => "starting".into(),
        RemoteAgentStatus::Recovering => "recovering".into(),
        RemoteAgentStatus::Stopped => "stopped".into(),
    }
}
fn omission(value: &Omission) -> String {
    match value {
        Omission::None => "none".into(),
        Omission::Known { count, reason } => {
            format!("{count} ({})", super::read::omission_reason(Some(*reason)))
        }
        Omission::Unknown { reason } => {
            format!("unknown ({})", super::read::omission_reason(Some(*reason)))
        }
    }
}
pub(super) fn list(value: &RemoteListOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Agents (project = workspace; agent = saved worker):")?;
    let mut unread = None;
    for row in value.agents.items() {
        writeln!(
            out,
            "  {}/{} ({}) project {}/{}; status {}; pending {}",
            terminal::line(&row.project_name),
            terminal::line(&row.agent_name),
            super::labels::provider(row.provider),
            row.target.project,
            row.target.agent,
            terminal::line(&fact(&row.status, status)),
            terminal::line(&fact(&row.pending, u64::to_string))
        )?;
        match &row.pending_approvals {
            Some(Read::Present { value }) => approvals(value, out)?,
            Some(other) => unread = Some(other),
            None => {}
        }
    }
    if let Some(unread) = unread {
        let why = fact(unread, |_| String::new());
        writeln!(out, "Waiting for your approval: {}", terminal::line(&why))?;
    }
    super::read::omissions(&value.agents, out)
}
fn approvals(value: &RemoteAgentApprovals, out: &mut impl Write) -> io::Result<()> {
    for item in &value.waiting {
        writeln!(
            out,
            "    needs your approval: {}  {} — {}",
            terminal::line(&item.approval_id),
            terminal::line(&item.tool),
            terminal::line(&item.summary)
        )?;
    }
    if !value.complete {
        writeln!(
            out,
            "    More approvals wait on that machine than fit here, so this agent may have others."
        )?;
    }
    if value.waiting.is_empty() && value.complete {
        return Ok(());
    }
    writeln!(
        out,
        "    Read and answer them with `se remote approvals` and the same --host."
    )
}
fn short_status(value: &RemoteAgentStatus) -> &'static str {
    match value {
        RemoteAgentStatus::Running { .. } => "running",
        RemoteAgentStatus::Starting => "starting",
        RemoteAgentStatus::Recovering => "recovering",
        RemoteAgentStatus::Stopped => "stopped",
    }
}
fn turn_role(role: RemoteTurnRole) -> &'static str {
    match role {
        RemoteTurnRole::User => "user",
        RemoteTurnRole::Assistant => "assistant",
        RemoteTurnRole::Tool => "tool",
    }
}
fn delivery_label(delivery: RemoteDeliveryState) -> &'static str {
    match delivery {
        RemoteDeliveryState::Pending => "pending",
        RemoteDeliveryState::Offered => "offered",
        RemoteDeliveryState::Delivered => "delivered",
        RemoteDeliveryState::Read => "read",
        RemoteDeliveryState::Acted => "acted",
        RemoteDeliveryState::Unknown => "unknown",
    }
}
/// Stateful human renderer for `se watch` that retains target names across pages.
#[derive(Default)]
pub struct WatchRenderer {
    names: std::collections::HashMap<(String, String), String>,
    header_printed: bool,
}
impl WatchRenderer {
    pub(super) fn absorb(&mut self, value: &RemoteWatchOutput) {
        for record in &value.records {
            if let RemoteWatchRecord::Snapshot { view } = record {
                for row in view.body.agents.items() {
                    self.names.insert(
                        (row.target.project.to_string(), row.target.agent.to_string()),
                        format!(
                            "{}/{}",
                            terminal::line(&row.project_name),
                            terminal::line(&row.agent_name)
                        ),
                    );
                }
            }
        }
    }
    fn label(&self, target: &RemoteTarget) -> String {
        self.names
            .get(&(target.project.to_string(), target.agent.to_string()))
            .cloned()
            .unwrap_or_else(|| format!("{}/{}", target.project, target.agent))
    }
}
fn tail_preview_line(text: &str, max_bytes: usize) -> String {
    let cleaned = terminal::line(text);
    if cleaned.len() <= max_bytes {
        return cleaned.into_owned();
    }
    let mut start = cleaned.len().saturating_sub(max_bytes);
    while start < cleaned.len() && !cleaned.is_char_boundary(start) {
        start += 1;
    }
    format!("...{}", &cleaned[start..])
}
fn append_watch_flags(body: String, streaming: bool, truncated: bool) -> String {
    match (streaming, truncated) {
        (true, true) => format!("{body} [streaming, truncated]"),
        (true, false) => format!("{body} [streaming]"),
        (false, true) => format!("{body} [truncated]"),
        (false, false) => body,
    }
}
fn watch_preview(role: RemoteTurnRole, preview: &RemotePreview, live: bool) -> String {
    let truncated = !matches!(preview.omitted_utf8_bytes, Omission::None);
    if matches!(role, RemoteTurnRole::User) {
        if let Some(notice) = se_core::mail_notice::parse(&preview.text) {
            let base = if notice.trailing.is_empty() {
                "(mail notice)".to_owned()
            } else {
                format!(
                    "(mail notice) {}",
                    terminal::preview_line(notice.trailing, 200, "...")
                )
            };
            return append_watch_flags(base, live && !preview.complete, truncated);
        }
        if truncated && se_core::mail_notice::is_truncated_prefix(&preview.text) {
            return "(mail notice)".to_owned();
        }
    }
    let body = if live {
        tail_preview_line(&preview.text, 240)
    } else {
        terminal::preview_line(&preview.text, 240, "...")
    };
    append_watch_flags(body, !preview.complete && (!truncated || live), truncated)
}
fn render_watch_record(
    record: &RemoteWatchRecord,
    renderer: &WatchRenderer,
    out: &mut impl Write,
) -> io::Result<()> {
    match record {
        RemoteWatchRecord::Snapshot { view } => {
            for row in view.body.agents.items() {
                writeln!(
                    out,
                    "  {}/{} ({}) — {}, pending {}",
                    terminal::line(&row.project_name),
                    terminal::line(&row.agent_name),
                    super::labels::provider(row.provider),
                    terminal::line(&fact(&row.status, |s| short_status(s).into())),
                    terminal::line(&fact(&row.pending, u64::to_string))
                )?;
            }
            super::read::omissions(&view.body.agents, out)
        }
        RemoteWatchRecord::Durable { target, event, .. } => {
            let label = renderer.label(target);
            match event {
                RemoteDurableEvent::Status { status } => {
                    writeln!(out, "  [durable] {label}: status {}", short_status(status))
                }
                RemoteDurableEvent::Message { message, delivery } => writeln!(
                    out,
                    "  [durable] {label}: message {message} ({})",
                    delivery_label(*delivery)
                ),
                RemoteDurableEvent::Turn { role, preview, .. } => writeln!(
                    out,
                    "  [durable] {label} ({}): {}",
                    turn_role(*role),
                    watch_preview(*role, preview, false)
                ),
            }
        }
        RemoteWatchRecord::Provisional { target, item, .. } => {
            let label = renderer.label(target);
            writeln!(
                out,
                "  [live] {label} ({}): {}",
                turn_role(item.role),
                watch_preview(item.role, &item.preview, true)
            )
        }
        RemoteWatchRecord::Gap {
            target,
            reason,
            reset_required,
        } => {
            let label = renderer.label(target);
            let suffix = if *reset_required {
                " (reset required)"
            } else {
                ""
            };
            writeln!(out, "  [gap] {label}: {}{suffix}", terminal::line(reason))
        }
    }
}
pub(super) fn watch_with(
    renderer: &mut WatchRenderer,
    value: &RemoteWatchOutput,
    final_page: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    renderer.absorb(value);
    let has_status =
        !value.complete || !matches!(value.omitted_records, Omission::None) || value.reset_required;
    if !final_page && value.records.is_empty() && !has_status {
        return Ok(());
    }
    if !renderer.header_printed {
        writeln!(
            out,
            "Watch (durable = committed; live = uncommitted; use --json for full IDs and cursors):"
        )?;
        renderer.header_printed = true;
    }
    for record in &value.records {
        render_watch_record(record, renderer, out)?;
    }
    if has_status {
        writeln!(
            out,
            "  complete: {}; omitted: {}; reset required: {}",
            value.complete,
            omission(&value.omitted_records),
            value.reset_required
        )?;
    }
    if final_page {
        let tail = match value.cursors.len() {
            0 => "Disconnect leaves agents working.".into(),
            1 => "Watch cursor retained (1 target; use --json to inspect).".into(),
            n => format!("Watch cursors retained ({n} targets; use --json to inspect)."),
        };
        writeln!(out, "  {tail}")?;
    }
    Ok(())
}
pub(super) fn watch(value: &RemoteWatchOutput, out: &mut impl Write) -> io::Result<()> {
    watch_with(&mut WatchRenderer::default(), value, true, out)
}
pub(super) fn send(value: &RemoteSendOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Remote host {}, grant {}, principal {}",
        value.attribution.host.0.hex(),
        value.attribution.grant,
        value.attribution.principal
    )?;
    writeln!(
        out,
        "  receipt: {}",
        terminal::json(&serde_json::to_string(&value.receipt).map_err(io::Error::other)?)
    )?;
    writeln!(
        out,
        "  delivery: {}; a commit alone does not prove delivered, read or acted",
        delivery_label(value.delivery)
    )
}

pub(super) fn launch(
    value: &se_core::ops::RemoteLaunchOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    use se_types::{Receipt, remote::RemoteLaunchOutcome};
    match &value.outcome {
        RemoteLaunchOutcome::Started { receipt } => match receipt {
            Receipt::Committed { commit } | Receipt::Replayed { original: commit } => {
                writeln!(
                    out,
                    "Remote launch started {}/{} in session {} (key {}).",
                    commit.value.target.project,
                    commit.value.target.agent,
                    commit.value.session,
                    commit.idempotency_key
                )?;
                launch_details(commit.value.details.as_ref(), out)
            }
            _ => Err(io::Error::other(
                "remote launch returned an incompatible start receipt",
            )),
        },
        RemoteLaunchOutcome::Pending {
            launch,
            idempotency_key,
            setup_needed,
        } => writeln!(
            out,
            "Remote agent {}/{} is {} (session {}, key {}). Retry remote launch with the same host, target and key.",
            launch.target.project,
            launch.target.agent,
            if *setup_needed {
                "waiting for destination setup"
            } else {
                "starting"
            },
            launch.session,
            idempotency_key
        ),
    }
}

pub(super) fn stop(value: &se_core::ops::RemoteStopOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Remote stop of {}/{} session {}: {} (key {}).",
        value.target.project,
        value.target.agent,
        value.session,
        terminal::line(&value.result),
        value.idempotency_key
    )?;
    write!(out, "Witness: {}", terminal::line(&value.witness.state))?;
    if let Some(method) = &value.witness.method {
        write!(out, " via {}", terminal::line(method))?;
    }
    writeln!(out)?;
    if let Some(detail) = &value.witness.detail {
        writeln!(out, "{}", terminal::line(detail))?;
    }
    if !value.complete {
        writeln!(
            out,
            "Closure is not proved. Retry remote stop with the same host, target, session and key."
        )?;
    }
    Ok(())
}

pub(super) fn delegate(
    value: &se_core::ops::RemoteDelegateOutput,
    out: &mut impl Write,
) -> io::Result<()> {
    use se_types::{Receipt, remote::RemoteLaunchOutcome};
    let worker = &value.worker;
    let (target, session, key, state, details) = match &value.outcome {
        RemoteLaunchOutcome::Started { receipt } => match receipt {
            Receipt::Committed { commit } | Receipt::Replayed { original: commit } => (
                &commit.value.target,
                &commit.value.session,
                &commit.idempotency_key,
                "started",
                commit.value.details.as_ref(),
            ),
            _ => {
                return Err(io::Error::other(
                    "remote delegation returned an incompatible start receipt",
                ));
            }
        },
        RemoteLaunchOutcome::Pending {
            launch,
            idempotency_key,
            setup_needed,
        } => (
            &launch.target,
            &launch.session,
            idempotency_key,
            if *setup_needed {
                "waiting for destination setup"
            } else {
                "starting"
            },
            None,
        ),
    };
    writeln!(
        out,
        "Remote worker {} ({}/{}) is {state} in session {session} (key {key}).",
        terminal::line(&worker.name),
        target.project,
        target.agent
    )?;
    writeln!(
        out,
        "  beside {}/{}; provider {}, profile {}, lifetime {}s; it stops after its first turn",
        worker.anchor.project,
        worker.anchor.agent,
        worker.provider.id(),
        worker.profile,
        worker.ttl_seconds
    )?;
    if state != "started" {
        writeln!(
            out,
            "  Retry remote delegate with the same host, target and key to observe its start."
        )?;
    }
    launch_details(details, out)
}

fn launch_details(value: Option<&se_types::LaunchDetails>, out: &mut impl Write) -> io::Result<()> {
    let Some(value) = value else {
        return writeln!(
            out,
            "Launch settings and mail connection: unavailable in this older receipt."
        );
    };
    writeln!(
        out,
        "Provider: {}; model: {}",
        super::labels::provider(value.provider),
        terminal::line(value.model.as_deref().unwrap_or("provider default"))
    )?;
    writeln!(
        out,
        "Permission profile {}: {}; network {}",
        terminal::line(&value.permission_profile),
        value.permission,
        if value.network { "on" } else { "off" }
    )?;
    write!(
        out,
        "Conversation: {}",
        if value.resumed { "resumed" } else { "fresh" }
    )?;
    match &value.conversation {
        se_types::Read::Present { value } => writeln!(out, " ({value})")?,
        se_types::Read::Absent { checked } => writeln!(out, " ({checked})")?,
        se_types::Read::Unknown { what } => writeln!(out, " ({what})")?,
        se_types::Read::Unreadable { reason, .. } => writeln!(out, " ({reason})")?,
    }
    match &value.mail_notifications {
        se_types::Read::Present { value } => writeln!(
            out,
            "Mail notifications at launch: {}",
            if *value { "connected" } else { "not connected" }
        ),
        se_types::Read::Unknown { what } => {
            writeln!(out, "Mail notifications at launch: unavailable ({what})")
        }
        se_types::Read::Absent { checked } => {
            writeln!(out, "Mail notifications at launch: absent ({checked})")
        }
        se_types::Read::Unreadable { reason, .. } => {
            writeln!(out, "Mail notifications at launch: unreadable ({reason})")
        }
    }
}
