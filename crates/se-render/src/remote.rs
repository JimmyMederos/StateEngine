use se_core::ops::remote::*;
use se_types::{Read, remote::*};
use std::io::{self, Write};
fn fact<T: serde::Serialize>(v: &Read<T>) -> io::Result<String> {
    Ok(match v {
        Read::Present { value } => return serde_json::to_string(value).map_err(io::Error::other),
        Read::Absent { checked } => format!("absent ({checked})"),
        Read::Unreadable { source, reason, .. } => format!("unreadable {source}: {reason}"),
        Read::Unknown { what } => format!("unknown: {what}"),
    })
}
pub(super) fn list(value: &RemoteListOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Agents (project = workspace; agent = saved worker):")?;
    for row in value.agents.items() {
        writeln!(
            out,
            "  {}/{} ({:?}) project {}/{}; status {}; pending {}",
            row.project_name.escape_debug(),
            row.agent_name.escape_debug(),
            row.provider,
            row.target.project,
            row.target.agent,
            fact(&row.status)?.escape_debug(),
            fact(&row.pending)?.escape_debug()
        )?;
    }
    writeln!(
        out,
        "  complete: {}; omitted: {:?}",
        value.agents.window().complete(),
        value.agents.window().omitted()
    )?;
    if let Some(cursor) = value.agents.next() {
        writeln!(out, "  Continue with --cursor {cursor}")?;
    }
    Ok(())
}
pub(super) fn watch(value: &RemoteWatchOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Watch: durable = committed history; provisional/live = uncommitted observation."
    )?;
    for record in &value.records {
        match record {
            RemoteWatchRecord::Snapshot { view } => list(&view.body, out)?,
            RemoteWatchRecord::Durable {
                target,
                cursor,
                event,
            } => writeln!(
                out,
                "  durable {}/{} cursor {}: {}",
                target.project,
                target.agent,
                cursor,
                serde_json::to_string(event).map_err(io::Error::other)?
            )?,
            RemoteWatchRecord::Provisional {
                target,
                cursor,
                item,
                ..
            } => writeln!(
                out,
                "  provisional/live {}/{} item {} cursor {}: {} (complete: {}; omitted UTF-8 bytes: {:?})",
                target.project,
                target.agent,
                item.item_id.escape_debug(),
                cursor,
                item.preview.text.escape_debug(),
                item.preview.complete,
                item.preview.omitted_utf8_bytes
            )?,
            RemoteWatchRecord::Gap {
                target,
                reason,
                reset_required,
            } => writeln!(
                out,
                "  gap {}/{}: {}; reset required: {}",
                target.project,
                target.agent,
                reason.escape_debug(),
                reset_required
            )?,
        }
    }
    writeln!(
        out,
        "  complete: {}; omitted: {:?}; reset required: {}",
        value.complete, value.omitted_records, value.reset_required
    )?;
    writeln!(
        out,
        "  Continue with --cursors {} (disconnect leaves agents working)",
        encode_watch_cursors(&value.cursors).map_err(io::Error::other)?
    )
}
pub(super) fn send(value: &RemoteSendOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Remote host {:?}, grant {}, principal {}",
        value.attribution.host, value.attribution.grant, value.attribution.principal
    )?;
    writeln!(
        out,
        "  receipt: {}",
        serde_json::to_string(&value.receipt).map_err(io::Error::other)?
    )?;
    writeln!(
        out,
        "  delivery: {:?}; a commit alone does not prove delivered, read or acted",
        value.delivery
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
        value.result,
        value.idempotency_key
    )?;
    write!(out, "Witness: {}", value.witness.state)?;
    if let Some(method) = &value.witness.method {
        write!(out, " via {method}")?;
    }
    writeln!(out)?;
    if let Some(detail) = &value.witness.detail {
        writeln!(out, "{detail}")?;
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
        worker.name, target.project, target.agent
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
        value.model.as_deref().unwrap_or("provider default")
    )?;
    writeln!(
        out,
        "Permission profile {}: {}; network {}",
        value.permission_profile,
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
