//! Native pairing asks the Owner to choose existing saved destination identities.
use super::permissions::{PageChoice, next_page, page_choice};
use super::*;
use se_store::remote::LaunchCandidate;
use se_types::Read;
use std::io::BufRead;

pub(super) fn review<H: OwnerCommands>(
    m: &ArgMatches,
    stdout: &mut impl Write,
    input: &mut impl BufRead,
    host: &H,
) -> io::Result<()> {
    let cx = host
        .resolve_owner(
            text(m, "home").map(Into::into),
            m.get_flag("no_color"),
            false,
        )
        .map_err(io::Error::other)?;
    let alias = required(m, "name").map_err(io::Error::other)?;
    let mut after = None;
    let mut change = None;
    loop {
        let output = host
            .execute_owner(
                &cx,
                Input::Ready(OwnerInput::PairingLaunchPermissions {
                    alias: alias.clone(),
                    after: after.clone(),
                    change: change.take(),
                }),
            )
            .and_then(se_host::remote::OwnerOutput::into_plain)
            .map_err(io::Error::other)?;
        let targets: Vec<LaunchCandidate> = serde_json::from_value(output.value["targets"].clone())
            .map_err(|_| {
                io::Error::other("pairing returned an incompatible destination inventory")
            })?;
        if output.value["changed"].is_object() {
            writeln!(
                stdout,
                "Launch consent saved. Revoking consent stops future launches; already admitted launches and running agents continue."
            )?;
        }
        show_targets(stdout, &targets)?;
        let target = match page_choice(stdout, input, &targets)? {
            PageChoice::Finish => return Ok(()),
            PageChoice::Next => {
                after = next_page(stdout, &output.value, "destination")?.or(after);
                continue;
            }
            PageChoice::Again => continue,
            PageChoice::Item(target) => target,
        };
        change = choose_change(stdout, input, target)?;
    }
}

fn show_targets(stdout: &mut impl Write, targets: &[LaunchCandidate]) -> io::Result<()> {
    if targets.is_empty() {
        writeln!(
            stdout,
            "No existing destination agents on this page. Create and save an agent on the destination before granting launch consent."
        )?;
    }
    for (index, target) in targets.iter().enumerate() {
        let name =
            se_types::terminal::quoted(&format!("{} / {}", target.project_name, target.agent_name));
        let state = match &target.permission {
            Read::Present { .. } if target.consent_current() => "allowed",
            Read::Present { value } if value.allowed => {
                "allowed for an earlier profile or permissions; allow again before it can launch"
            }
            Read::Present { .. } | Read::Absent { .. } => "not allowed",
            Read::Unreadable { .. } => "unreadable",
            Read::Unknown { .. } => "unknown",
        };
        writeln!(stdout, "{}: {} — {}", index + 1, name, state)?;
        let address = se_types::terminal::quoted(&format!(
            "{}/{}",
            target.target.project, target.target.agent
        ));
        writeln!(stdout, "   Target {}", address)?;
        match &target.profile {
            Read::Present { value } => {
                writeln!(
                    stdout,
                    "   Saved provider {:?}; permissions {}.",
                    value.provider,
                    permissions(&value.permission)
                )?;
                show_review(stdout, target.review.as_ref())?;
            }
            Read::Absent { .. } => writeln!(
                stdout,
                "   Saved launch profile is missing; save it before allowing launches."
            )?,
            Read::Unreadable { .. } => writeln!(
                stdout,
                "   Saved launch profile is unreadable; restore it before allowing launches."
            )?,
            Read::Unknown { .. } => writeln!(
                stdout,
                "   Saved launch profile is unknown; inspect it before allowing launches."
            )?,
        }
    }
    Ok(())
}

fn choose_change(
    stdout: &mut impl Write,
    input: &mut impl BufRead,
    target: &LaunchCandidate,
) -> io::Result<Option<se_host::remote::LaunchPermissionChange>> {
    writeln!(
        stdout,
        "Allow this paired machine to start the selected saved agent, or revoke that consent? [allow/revoke/Enter to cancel]"
    )?;
    stdout.flush()?;
    let allowed = match super::permissions::line(input)?.as_str() {
        "allow" => true,
        "revoke" => false,
        _ => return Ok(None),
    };
    let reviewed = match (allowed, &target.review) {
        (true, None) => {
            return Err(io::Error::other(
                "the destination cannot resolve this agent's permissions from its configuration; fix its config.toml before allowing launches",
            ));
        }
        (true, review) => review.clone(),
        (false, _) => None,
    };
    let expected_revision = match &target.permission {
        Read::Present { value } => Some(value.revision.value.get()),
        Read::Absent { .. } => None,
        _ => {
            return Err(io::Error::other(
                "current launch consent is unreadable; restore readable pairing permissions before changing it",
            ));
        }
    };
    Ok(Some(se_host::remote::LaunchPermissionChange {
        target: target.target.clone(),
        allowed,
        expected_revision,
        key: IdempotencyKey::new(uuid::Uuid::new_v4().to_string()).map_err(io::Error::other)?,
        reviewed,
    }))
}

/// The effective permissions an allow covers, as the destination resolves them.
fn show_review(
    stdout: &mut impl Write,
    review: Option<&se_types::remote::LaunchReview>,
) -> io::Result<()> {
    use se_types::remote::{LaunchPreset, LaunchSandbox};
    let Some(review) = review else {
        return writeln!(
            stdout,
            "   Effective permissions are unresolved on the destination; fix its configuration before allowing launches."
        );
    };
    let sandbox = match review.access.sandbox {
        LaunchSandbox::ReadOnly => "read only",
        LaunchSandbox::WorkspaceWrite => "workspace writes",
        LaunchSandbox::FullAccess => "full access",
    };
    let preset = match review.access.preset {
        LaunchPreset::Locked => "locked",
        LaunchPreset::Default => "default",
        LaunchPreset::Full => "full",
    };
    let on = |enabled: bool| if enabled { "on" } else { "off" };
    writeln!(
        stdout,
        "   Effective: {sandbox}; network {}; Git writes {}; preset {preset}.",
        on(review.access.network),
        on(review.access.git_write)
    )
}
fn permissions(value: &se_store::PermissionProfile) -> &'static str {
    match value {
        se_store::PermissionProfile::ReadOnly => "read only",
        se_store::PermissionProfile::WorkspaceWrite => "workspace writes",
        se_store::PermissionProfile::NamedFullBypass => "full access",
    }
}
