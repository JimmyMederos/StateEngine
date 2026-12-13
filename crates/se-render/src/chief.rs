//! Text for the Chief of Staff's controls, status and inbox.
use se_core::chief::inbox::ChiefInboxOutput;
use se_core::chief::rollup::{ChiefAlert, ChiefProjectFacts};
use se_core::chief::{AttachmentStateView, ChiefAttachmentView, ChiefHomeView, ChiefStatusOutput};
use se_core::ops::AnyOutput;
use se_types::Read;
use std::io::{self, Write};

pub(crate) fn render_at(
    value: &AnyOutput,
    home: Option<&std::path::Path>,
    out: &mut impl Write,
) -> io::Result<()> {
    let se = super::se_prefix(home);
    match value {
        AnyOutput::ChiefInit(value) => {
            let value = &value.value;
            if value.created {
                writeln!(
                    out,
                    "Set up the Chief of Staff{} in its coordination home ({}).",
                    agent(&value.home),
                    value.home.project
                )?;
                connect(&value.home, out)?;
                writeln!(
                    out,
                    "Next: attach a project with {se} chief attach <project>, then {se} chief launch."
                )
            } else {
                writeln!(
                    out,
                    "This data home already has a Chief of Staff{}; nothing changed.",
                    agent(&value.home)
                )?;
                writeln!(out, "See it and its projects with {se} chief show.")
            }
        }
        AnyOutput::ChiefShow(value) => {
            let value = &value.value;
            let Some(home) = &value.home else {
                return writeln!(
                    out,
                    "No Chief of Staff is set up. Create one with {se} chief init."
                );
            };
            writeln!(out, "Chief of Staff:{}", agent(home))?;
            writeln!(out, "Coordination home: {}", home.project)?;
            connect(home, out)?;
            if value.attachments.is_empty() {
                return writeln!(
                    out,
                    "No projects are attached. Attach one with {se} chief attach <project>."
                );
            }
            writeln!(out, "Projects:")?;
            for attachment in &value.attachments {
                attachment_line(attachment, out)?;
            }
            Ok(())
        }
        AnyOutput::ChiefAttach(value) => writeln!(
            out,
            "Attached {} ({}) to the Chief of Staff.",
            value.value.name, value.value.project
        ),
        AnyOutput::ChiefRevoke(value) => writeln!(
            out,
            "Revoked the Chief of Staff's access to {} ({}); it applies to its next action.",
            value.value.name, value.value.project
        ),
        AnyOutput::ChiefStatus(value) => status(&value.value, &se, out),
        AnyOutput::ChiefInbox(value) => inbox(&value.value, &se, out),
        _ => Err(super::renderer_disagreement()),
    }
}

fn inbox(value: &ChiefInboxOutput, se: &str, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "Chief of Staff: {} ({})",
        value.chief.name, value.chief.id
    )?;
    if value.projects.is_empty() {
        return writeln!(
            out,
            "No projects are attached. The Owner attaches one with {se} chief attach <project>."
        );
    }
    for project in &value.projects {
        writeln!(out, "Project {}:", project.project)?;
        match &project.mail {
            Read::Present { value } => super::read::messages(value, out)?,
            Read::Absent { checked } => writeln!(out, "  Not found (checked {checked})")?,
            Read::Unknown { what } => writeln!(out, "  Unknown ({what})")?,
            Read::Unreadable { reason, .. } => writeln!(out, "  Unreadable ({reason})")?,
        }
    }
    writeln!(
        out,
        "Mark one read with {se} chief read <project> <message>, or set it aside with {se} chief dismiss <project> <message>."
    )
}

fn status(value: &ChiefStatusOutput, se: &str, out: &mut impl Write) -> io::Result<()> {
    let Some(chief) = &value.chief else {
        return writeln!(
            out,
            "No Chief of Staff is set up. The Owner creates one with {se} chief init."
        );
    };
    writeln!(out, "Chief of Staff: {} ({})", chief.name, chief.id)?;
    if value.projects.is_empty() {
        return writeln!(
            out,
            "No projects are attached. The Owner attaches one with {se} chief attach <project>."
        );
    }
    for project in &value.projects {
        match &project.status {
            Read::Present { value } => project_facts(&project.project, value, out)?,
            Read::Absent { checked } => {
                writeln!(out, "{}: not found (checked {checked})", project.project)?
            }
            Read::Unknown { what } => writeln!(out, "{}: unknown ({what})", project.project)?,
            Read::Unreadable { reason, .. } => {
                writeln!(out, "{}: unreadable ({reason})", project.project)?
            }
        }
    }
    Ok(())
}

fn project_facts(
    id: &se_types::ProjectId,
    facts: &ChiefProjectFacts,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(out, "{} ({id})", facts.name)?;
    for root in &facts.roots {
        writeln!(out, "  Root: {root}")?;
    }
    match &facts.captain {
        Some(captain) => match &captain.session {
            Some(session) => writeln!(
                out,
                "  Captain: {} ({}), running in session {session}",
                captain.name, captain.id
            )?,
            None => writeln!(
                out,
                "  Captain: {} ({}), not running",
                captain.name, captain.id
            )?,
        },
        None => writeln!(out, "  Captain: none")?,
    }
    writeln!(
        out,
        "  Assignments: {} open, {} working, {} blocked",
        facts.open, facts.working, facts.blocked
    )?;
    for row in &facts.assignments {
        writeln!(out, "    {} {} ({})", row.state, row.assignee_name, row.id)?;
    }
    if facts.omitted > 0 {
        writeln!(out, "    {} more not listed", facts.omitted)?;
    }
    writeln!(
        out,
        "  Unread mail for the Chief of Staff: {}",
        facts.unread
    )?;
    if !facts.alerts.is_empty() {
        let alerts: Vec<&str> = facts
            .alerts
            .iter()
            .map(|alert| match alert {
                ChiefAlert::NoCaptain => "no captain",
                ChiefAlert::CaptainNotRunning => "captain not running",
                ChiefAlert::BlockedAssignments => "blocked assignments",
            })
            .collect();
        writeln!(out, "  Alerts: {}", alerts.join(", "))?;
    }
    Ok(())
}

fn connect(home: &ChiefHomeView, out: &mut impl Write) -> io::Result<()> {
    match &home.connect {
        Some(command) => writeln!(
            out,
            "Run it in your own client instead: {} (approve it with {})",
            command.command,
            approve(&command.argv)
        ),
        None => Ok(()),
    }
}

/// The Owner approval for the bridge `argv` starts: the same data home and
/// agent, so the printed command runs as written.
fn approve(argv: &[String]) -> String {
    let home = argv
        .iter()
        .position(|word| word == "--home")
        .and_then(|at| argv.get(at + 1));
    let mut approve = vec!["se".to_owned()];
    if let Some(home) = home {
        approve.extend(["--home".to_owned(), home.clone()]);
    }
    approve.extend(["external".to_owned(), "approve".to_owned()]);
    approve.extend(argv.last().cloned());
    se_core::ops::AgentCommand::from_argv(approve).map_or_else(
        || "se external approve".to_owned(),
        |command| command.command,
    )
}

fn agent(home: &ChiefHomeView) -> String {
    match &home.chief {
        Some(chief) => format!(" {} ({})", chief.name, chief.id),
        None => " (no agent designated)".into(),
    }
}

fn attachment_line(attachment: &ChiefAttachmentView, out: &mut impl Write) -> io::Result<()> {
    let state = match attachment.state {
        AttachmentStateView::Attached => "attached",
        AttachmentStateView::Revoked => "revoked",
    };
    match &attachment.name {
        Read::Present { value } => writeln!(out, "  {value} ({}): {state}", attachment.project),
        Read::Absent { checked } => writeln!(
            out,
            "  {} (name not found; checked {checked}): {state}",
            attachment.project
        ),
        Read::Unknown { what } => {
            writeln!(
                out,
                "  {} (name unknown: {what}): {state}",
                attachment.project
            )
        }
        Read::Unreadable { reason, .. } => writeln!(
            out,
            "  {} (name unreadable: {reason}): {state}",
            attachment.project
        ),
    }
}
