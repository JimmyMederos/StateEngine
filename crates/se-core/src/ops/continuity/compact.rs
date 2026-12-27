//! Fit previews while preserving scoped recovery and source counts.
use super::types::ResumeOutput;

pub(super) fn unread_preview(value: &mut ResumeOutput, excess: usize) -> bool {
    let Some(row) = value.unread.items_mut().first_mut() else {
        return false;
    };
    if row.body.complete || row.body.text.is_empty() {
        return false;
    }
    // Already-partial mail keeps its byte count, required ID and recovery.
    let limit = row.body.text.len().saturating_sub(excess.saturating_add(8));
    let limit = super::read::clip(&row.body.text, limit).len();
    row.body.text.truncate(limit);
    true
}

/// Whether another section's read can stand in for this one. A provider's
/// summary saved as metadata is in no listing of turns; its event is all that
/// names it.
fn shares_recovery(omitted: &super::Omission) -> bool {
    omitted.section != super::summary::SECTION
}

pub(super) fn recovery(value: &mut ResumeOutput) -> bool {
    let mut changed = false;
    let shared = value
        .omissions
        .iter()
        .any(|item| item.section == "recovery_commands");
    for omitted in &mut value.omissions {
        if shared
            && shares_recovery(omitted)
            && omitted.section != "recovery_commands"
            && !omitted.command.is_empty()
        {
            omitted.command.clear();
            omitted.argv.clear();
            changed = true;
        }
        if omitted.reason == "packet byte budget" {
            omitted.reason = "byte budget".into();
            changed = true;
        }
    }
    if shared
        && let se_types::Read::Present { value: state } = &mut value.working_state
        && state.command.take().is_some()
    {
        state.argv = None;
        changed = true;
    }
    // The unread omission already keeps one scoped, paged full-mail read.
    // Repeating that same recovery on every preview can make even one unread
    // item exceed the MCP wire budget after JSON escaping and framing.
    if value
        .omissions
        .iter()
        .any(|item| item.section == "unread" && !item.command.is_empty() && !item.argv.is_empty())
    {
        for row in value.unread.items_mut() {
            changed |= row.body.command.take().is_some();
            changed |= row.body.argv.take().is_some();
        }
    }
    for required in &mut value.required_reads {
        if required.why.len() > 64 {
            required.why = "Unread; read this message in full.".into();
            changed = true;
        }
    }
    // The unread page and its omission count already report this exact fact.
    let previous = value.attention.len();
    value.attention.retain(|text| !text.ends_with(
        "unread message(s) require reading; listing and context construction do not mark them read.",
    ));
    changed |= previous != value.attention.len();
    changed
}

/// Keep one runnable scoped command and the summary's own, plus tool names and
/// record IDs for the other reads, when a small packet cannot afford repeated
/// shell commands.
pub(super) fn tool_hints(value: &mut ResumeOutput) -> bool {
    let mut changed = false;
    let mut commands = value
        .omissions
        .iter_mut()
        .filter(|omission| !omission.command.is_empty())
        .peekable();
    if commands.peek().is_none() {
        return false;
    }
    for omission in commands
        .filter(|omission| shares_recovery(omission))
        .skip(1)
    {
        omission.command.clear();
        omission.argv.clear();
        changed = true;
    }
    for turn in value
        .recent_turns
        .iter_mut()
        .chain(&mut value.provider_summary)
    {
        changed |= !turn.command.is_empty();
        turn.command.clear();
        turn.argv.clear();
    }
    if let se_types::Read::Present { value: state } = &mut value.working_state {
        changed |= state.command.take().is_some();
        state.argv = None;
    }
    changed
}

pub(super) fn expanded(value: &mut ResumeOutput, command: crate::ops::AgentCommand) -> bool {
    if value
        .omissions
        .iter()
        .any(|item| item.section == "recovery_commands")
    {
        return false;
    }
    let mut count = value
        .omissions
        .iter()
        .filter(|item| shares_recovery(item) && !item.command.is_empty())
        .count()
        + value
            .recent_turns
            .iter()
            .chain(&value.provider_summary)
            .filter(|item| !item.command.is_empty())
            .count()
        + usize::from(matches!(&value.working_state,
            se_types::Read::Present { value: state } if state.command.is_some()));
    if count < 2 {
        return false;
    }
    // One target-preserving expanded read recovers the per-section commands.
    // Keep each section's count, unit, reason and tool in this small result.
    for omitted in value.omissions.iter_mut().filter(|it| shares_recovery(it)) {
        omitted.command.clear();
        omitted.argv.clear();
    }
    for turn in value
        .recent_turns
        .iter_mut()
        .chain(&mut value.provider_summary)
    {
        turn.command.clear();
        turn.argv.clear();
    }
    if let se_types::Read::Present { value: state } = &mut value.working_state {
        state.command = None;
        state.argv = None;
    }
    // Long message IDs can make per-message commands dominate the brief.
    // Required IDs remain; the expanded read restores their full commands.
    for row in value.unread.items_mut() {
        count += usize::from(row.body.command.take().is_some());
        row.body.argv = None;
    }
    let mut omitted = super::read::omission(
        "recovery_commands",
        Some(count as u64),
        "byte budget; expand resume for commands",
        command,
        "stateengine_resume",
    );
    omitted.unit = Some("commands".into());
    value.omissions.push(omitted);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug: small packets cleared the command that reads a cut summary, and
    /// the listing of turns left in its place does not have that summary.
    #[test]
    fn a_small_packet_keeps_the_command_that_reads_its_cut_summary() -> se_types::Result<()> {
        let command = |words: &str| crate::ops::AgentCommand {
            command: words.into(),
            argv: words.split_whitespace().map(str::to_owned).collect(),
        };
        let mut value = crate::ops::continuity::empty_resume()?;
        let listing = "se history --kind session.turn";
        let summary = "se history --event ev_1";
        for (section, words) in [
            ("recent_turn_content", listing),
            (super::super::summary::SECTION, summary),
            ("recent_turns", listing),
        ] {
            let tool = "stateengine_event_read";
            let left = super::super::read::omission(section, Some(1), "cut", command(words), tool);
            value.omissions.push(left);
        }
        let commands = |value: &ResumeOutput| -> Vec<String> {
            let left = value.omissions.iter();
            left.map(|left| left.command.clone()).collect()
        };
        let mut hinted = value.clone();
        assert!(tool_hints(&mut hinted));
        assert_eq!(commands(&hinted), [listing, summary, ""]);
        assert!(!tool_hints(&mut hinted), "nothing left to give up");

        let resume = "se resume --budget 65536";
        assert!(expanded(&mut value, command(resume)));
        assert_eq!(commands(&value), ["", summary, "", resume]);
        recovery(&mut value);
        assert_eq!(commands(&value), ["", summary, "", resume]);
        assert_eq!(value.omissions[1].argv.len(), 4);
        Ok(())
    }
}
