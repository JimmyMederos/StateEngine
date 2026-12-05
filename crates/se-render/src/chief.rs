//! Owner-facing text for the Chief of Staff controls.
use se_core::chief::{AttachmentStateView, ChiefAttachmentView, ChiefHomeView};
use se_core::ops::AnyOutput;
use se_types::Read;
use std::io::{self, Write};

pub(crate) fn render(value: &AnyOutput, out: &mut impl Write) -> io::Result<()> {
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
                writeln!(
                    out,
                    "Next: attach a project with se chief attach <project>."
                )
            } else {
                writeln!(
                    out,
                    "This data home already has a Chief of Staff{}; nothing changed.",
                    agent(&value.home)
                )?;
                writeln!(out, "See it and its projects with se chief show.")
            }
        }
        AnyOutput::ChiefShow(value) => {
            let value = &value.value;
            let Some(home) = &value.home else {
                return writeln!(
                    out,
                    "No Chief of Staff is set up. Create one with se chief init."
                );
            };
            writeln!(out, "Chief of Staff:{}", agent(home))?;
            writeln!(out, "Coordination home: {}", home.project)?;
            if value.attachments.is_empty() {
                return writeln!(
                    out,
                    "No projects are attached. Attach one with se chief attach <project>."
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
        _ => Err(super::renderer_disagreement()),
    }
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
