//! Plain stop facts; the original structured receipt remains available as JSON.
use se_core::ops::{
    StopResult,
    agent_stop::{
        AgentStopResult, DESCENDANTS_NOTE, OwnershipRelease, StopCapture, StopResume, StopWitness,
    },
};
use std::io::{self, Write};

pub(super) fn output(value: &StopResult, out: &mut impl Write) -> io::Result<()> {
    if let Some(target) = idle(value) {
        writeln!(
            out,
            "Agent {} in {} is not running; nothing was stopped.",
            target.agent.name, target.project.name
        )?;
        if let Some(resume) = value.resume.as_ref().filter(|r| r.state != "unavailable") {
            resumable(resume, out)?;
        }
        return Ok(());
    }
    let capture_only = exited_capture_only(value);
    if capture_only {
        writeln!(out, "Stopped; saved conversation capture is incomplete.")?;
    } else {
        writeln!(
            out,
            "Stop {}.",
            if value.complete {
                "complete"
            } else {
                "incomplete"
            }
        )?;
    }
    if let Some(stops) = &value.stops {
        for row in stops {
            agent(row, out)?;
        }
    }
    if let Some(target) = &value.target {
        writeln!(
            out,
            "Agent {} in {}",
            target.agent.name, target.project.name
        )?;
        if let Some(process) = &target.process {
            writeln!(
                out,
                "Original process: PID {}, started {}",
                process.pid, process.started_at
            )?;
        }
    }
    if let Some(witness) = &value.witness {
        exit(witness, out)?;
    }
    population(
        value.population.as_deref(),
        value.enumeration.as_deref(),
        value.population_reason.as_deref(),
        out,
    )?;
    if let Some(release) = &value.ownership_release {
        released(release, out)?;
    }
    if let Some(remaining) = &value.remaining {
        processes(remaining, out)?;
    }
    descendants(&value.remaining_descendants, out)?;
    if let Some(capture) = &value.capture {
        captured(capture, out)?;
    }
    if let Some(resume) = &value.resume {
        resumable(resume, out)?;
    }
    if !value.complete {
        if capture_only {
            writeln!(
                out,
                "All checked processes have exited; only saved conversation capture remains incomplete. Follow the resume note above."
            )?;
        } else {
            writeln!(
                out,
                "Stop remains incomplete; inspect the named failure and any possible remaining processes before retrying."
            )?;
        }
    }
    writeln!(out, "Use --json for full stop details.")
}
fn exit(value: &StopWitness, out: &mut impl Write) -> io::Result<()> {
    match value.state.as_str() {
        "witnessed" => writeln!(out, "Exit check complete.")?,
        "unwitnessed" => writeln!(out, "Process exit was not observed.")?,
        "unknown" => writeln!(out, "Process exit is unconfirmed.")?,
        other => writeln!(out, "Process exit status: {other}.")?,
    }
    if let Some(method) = &value.method {
        let explanation = match method.as_str() {
            "pidfd-exit+cgroup-removed" => {
                Some("The original Linux process exited and its managed process group was removed.")
            }
            "job-empty" => {
                Some("The Windows job is empty; the processes it contained have exited.")
            }
            "start-identity-exit+pgid-empty" => Some(
                "The original process exited and its recorded process group is empty. Processes that left that group may remain.",
            ),
            "not-applicable" => Some("No managed process required an exit check."),
            _ => None,
        };
        if value.state == "witnessed"
            && let Some(explanation) = explanation
        {
            writeln!(out, "{explanation}")?;
        } else {
            writeln!(out, "Exit check: {method}")?;
        }
    }
    if let Some(at) = &value.observed_at {
        writeln!(out, "Checked: {at}")?;
    }
    if let Some(detail) = &value.detail {
        // Successful native stops carry Debug-formatted evidence in this legacy
        // detail field. The method and population above carry its plain facts;
        // preserve appended fallback and cleanup notes without printing the struct.
        let (detail, descendants) = detail
            .split_once(DESCENDANTS_NOTE)
            .map_or((detail.as_str(), None), |(before, note)| {
                (before.trim_end_matches("; "), Some(note))
            });
        // Descendants named in the receipt have their own line.
        if let Some(note) = descendants.filter(|note| !note.starts_with("still run: ")) {
            writeln!(out, "Temporary agents it started {note}")?;
        }
        if detail.starts_with("scope=") {
            let (before_cleanup, unconfirmed_cleanup) = detail
                .split_once("; native exit is witnessed, but ")
                .map_or((detail, None), |(head, tail)| (head, Some(tail)));
            if let Some((_, failure)) =
                before_cleanup.split_once("; graceful stop failed before the native fallback: ")
            {
                writeln!(out, "Graceful stop failed before fallback: {failure}")?;
            }
            if let Some(cleanup) = unconfirmed_cleanup {
                writeln!(out, "Native exit is witnessed, but {cleanup}")?;
            }
        } else if !detail.is_empty() {
            writeln!(out, "{detail}")?;
        }
    }
    Ok(())
}
fn population(
    value: Option<&str>,
    enumeration: Option<&str>,
    reason: Option<&str>,
    out: &mut impl Write,
) -> io::Result<()> {
    if let Some(value) = value {
        writeln!(
            out,
            "{}",
            match value {
                "empty" => "No processes remain in the checked scope.",
                "populated" => "Processes remain in the checked scope.",
                _ => "Remaining processes could not be determined.",
            }
        )?;
    }
    if let Some(enumeration) = enumeration {
        match enumeration {
            "complete" => writeln!(out, "The process list is complete.")?,
            "not-applicable" => (),
            "best-effort" => writeln!(
                out,
                "The process list is best effort and may omit processes."
            )?,
            _ => writeln!(out, "The process list is incomplete or unavailable.")?,
        }
    }
    if let Some(reason) = reason {
        writeln!(out, "{reason}")?;
    }
    Ok(())
}
pub(super) fn agent(value: &AgentStopResult, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Agent {} in {}: {}",
        value.target.agent.name, value.target.project.name, value.result
    )?;
    if let Some(process) = &value.target.process {
        writeln!(
            out,
            "Original process: PID {}, started {}",
            process.pid, process.started_at
        )?;
    }
    exit(&value.witness, out)?;
    population(
        Some(&value.population),
        Some(&value.enumeration),
        value.population_reason.as_deref(),
        out,
    )?;
    if let Some(release) = &value.ownership_release {
        released(release, out)?;
    }
    processes(&value.remaining, out)?;
    descendants(&value.remaining_descendants, out)?;
    captured(&value.capture, out)?;
    resumable(&value.resume, out)
}
fn captured(value: &StopCapture, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Saved conversation: {}.",
        if value.flushed {
            "up to date"
        } else {
            "may be incomplete"
        }
    )?;
    Ok(())
}
fn resumable(value: &StopResume, out: &mut impl Write) -> io::Result<()> {
    let label = match value.state.as_str() {
        "ready" => "Resume",
        "new-required" => "Start a new conversation",
        _ => "Resume unavailable",
    };
    if !value.command.is_empty() {
        writeln!(out, "{label}: {}", value.command)?;
    }
    if let Some(reason) = &value.reason {
        writeln!(out, "{reason}")?;
    }
    Ok(())
}
fn released(value: &OwnershipRelease, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Ownership released without an exit check; processes may remain."
    )?;
    writeln!(out, "Release: {} at {}", value.lifecycle, value.released_at)?;
    processes(&value.remaining, out)
}
fn processes(values: &[se_core::ops::ProcessView], out: &mut impl Write) -> io::Result<()> {
    for process in values {
        writeln!(
            out,
            "Possible remaining process: PID {}, started {}, {}",
            process.pid, process.started_at, process.exe
        )?;
    }
    Ok(())
}

fn descendants(
    values: &[se_types::Named<se_types::AgentId>],
    out: &mut impl Write,
) -> io::Result<()> {
    for agent in values {
        writeln!(
            out,
            "Temporary agent {} ({}) did not stop with it and still runs; stop it separately.",
            agent.name, agent.id
        )?;
    }
    Ok(())
}

const UNCONFIRMED_CLEANUP_PREFIX: &str = "native exit is witnessed, but ";

fn witness_has_unconfirmed_cleanup(witness: &StopWitness) -> bool {
    witness
        .detail
        .as_deref()
        .is_some_and(|detail| detail.contains(UNCONFIRMED_CLEANUP_PREFIX))
}

fn row_exited_cleanly(row: &AgentStopResult) -> bool {
    matches!(
        row.result.as_str(),
        "capture-incomplete" | "stopped" | "already-stopped"
    ) && row.witness.state == "witnessed"
        && !witness_has_unconfirmed_cleanup(&row.witness)
        && row.population == "empty"
        && row.population_reason.is_none()
        && row.ownership_release.is_none()
        && row.remaining.is_empty()
        && row.remaining_descendants.is_empty()
}

/// Every checked process has a witnessed exit and empty population; only
/// capture from a closed/crashed session remains incomplete.
fn exited_capture_only(value: &StopResult) -> bool {
    if value.complete
        || value.ownership_release.is_some()
        || value.population_reason.is_some()
        || !value.remaining.as_ref().is_none_or(Vec::is_empty)
        || !value.remaining_descendants.is_empty()
    {
        return false;
    }
    if let Some(stops) = &value.stops {
        return !stops.is_empty()
            && value.population.is_none()
            && value
                .witness
                .as_ref()
                .is_none_or(|w| !witness_has_unconfirmed_cleanup(w))
            && stops.iter().any(|row| row.result == "capture-incomplete")
            && stops.iter().all(row_exited_cleanly);
    }
    value.result == "capture-incomplete"
        && value
            .witness
            .as_ref()
            .is_some_and(|w| w.state == "witnessed" && !witness_has_unconfirmed_cleanup(w))
        && value.population.as_deref() == Some("empty")
}

/// A complete stop that found no lifecycle, session or process for its one agent.
fn idle(value: &StopResult) -> Option<&se_core::ops::agent_stop::StopTarget> {
    let target = value.target.as_ref()?;
    (value.complete
        && value.result == "already-stopped"
        && value.stops.is_none()
        && target.session_id.is_none()
        && target.launch_id.is_none()
        && target.process.is_none()
        && value.remaining.as_ref().is_none_or(Vec::is_empty)
        && value.remaining_descendants.is_empty())
    .then_some(target)
}
