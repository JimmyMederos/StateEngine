//! Source permissions are available at the end of the existing pairing flow.
use super::permissions::{PageChoice, line, next_page, page_choice};
use super::*;
use std::io::IsTerminal;

pub(super) fn command<H: OwnerCommands + Presentation>(
    m: &ArgMatches,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    host: &H,
) -> io::Result<u8> {
    if !m.get_flag("local") && text(m, "name").is_none() {
        return host.write_error(
            &invalid(
                "choose --name <saved-alias> for the destination, or --local for this machine",
            ),
            &se_types::RenderCx::default(),
            json,
            stdout,
            stderr,
        );
    }
    if json || !super::permissions::plain_terminal(m) {
        return host.write_error(
            &invalid(
                "source-agent permission review requires a native Owner terminal: run se remote permissions --name <saved-alias>, or se remote permissions --local on the destination; omit --json, --project, --version and --key",
            ),
            &se_types::RenderCx::default(),
            json,
            stdout,
            stderr,
        );
    }
    review_at(m, stdout, m.get_flag("local"), host)?;
    Ok(0)
}

pub(super) fn review<H: OwnerCommands>(
    m: &ArgMatches,
    stdout: &mut impl Write,
    host: &H,
) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        writeln!(
            stdout,
            "Source-agent permission review was skipped because input or output is not a terminal. Run se remote permissions --name <saved-alias> in a terminal, or run se remote permissions --local on this machine."
        )?;
        return Ok(());
    }
    writeln!(
        stdout,
        "Review agent access on the destination or this machine? [destination/local/Enter to finish]"
    )?;
    stdout.flush()?;
    let mut input = io::stdin().lock();
    let local = match line(&mut input)?.as_str() {
        "destination" => false,
        "local" => true,
        _ => return Ok(()),
    };
    drop(input);
    review_at(m, stdout, local, host)
}

pub(super) fn review_at<H: OwnerCommands>(
    m: &ArgMatches,
    stdout: &mut impl Write,
    local: bool,
    host: &H,
) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let cx = host
        .resolve_owner(
            text(m, "home").map(Into::into),
            m.get_flag("no_color"),
            false,
        )
        .map_err(io::Error::other)?;
    let alias = if local {
        None
    } else {
        Some(required(m, "name").map_err(io::Error::other)?)
    };
    let mut after = None;
    let mut change = None;
    loop {
        let output = host
            .execute_owner(
                &cx,
                Input::Ready(if local {
                    OwnerInput::LocalPairingPermissions {
                        after: after.clone(),
                        change: change.take(),
                    }
                } else {
                    OwnerInput::PairingPermissions {
                        alias: alias
                            .clone()
                            .ok_or_else(|| io::Error::other("a saved remote alias is required"))?,
                        after: after.clone(),
                        change: change.take(),
                    }
                }),
            )
            .and_then(se_host::remote::OwnerOutput::into_plain)
            .map_err(io::Error::other)?;
        let contacts: Vec<se_store::remote::SourceContact> =
            serde_json::from_value(output.value["sources"].clone()).map_err(|_| {
                io::Error::other("pairing permissions returned an incompatible source inventory")
            })?;
        if output.value["changed"].is_object() {
            writeln!(stdout, "Source permission saved.")?;
        }
        print_contacts(stdout, &contacts)?;
        let contact = match page_choice(stdout, &mut input, &contacts)? {
            PageChoice::Finish => return Ok(()),
            PageChoice::Next => {
                after = next_page(stdout, &output.value, "source")?.or(after);
                continue;
            }
            PageChoice::Again => continue,
            PageChoice::Item(contact) => contact,
        };
        writeln!(
            stdout,
            "Allow or revoke this source agent? [allow/revoke/Enter to cancel]"
        )?;
        stdout.flush()?;
        let allowed = match line(&mut input)?.as_str() {
            "allow" => true,
            "revoke" => false,
            _ => continue,
        };
        change = Some(permission_change(contact, allowed)?);
    }
}

fn print_contacts(
    stdout: &mut impl Write,
    contacts: &[se_store::remote::SourceContact],
) -> io::Result<()> {
    if contacts.is_empty() {
        writeln!(
            stdout,
            "No source agents on this page. Agents appear after their first authenticated message."
        )?;
    }
    for (index, contact) in contacts.iter().enumerate() {
        let address = se_types::terminal::quoted(&contact.address.selector());
        writeln!(
            stdout,
            "{}: {} — {}",
            index + 1,
            address,
            if contact.pending_revocation.is_some() {
                "revocation pending; access blocked"
            } else if contact.permission.as_ref().is_some_and(|p| !p.allowed) {
                "revoked"
            } else {
                "allowed"
            }
        )?;
    }
    Ok(())
}

fn permission_change(
    contact: &se_store::remote::SourceContact,
    allowed: bool,
) -> io::Result<se_host::remote::SourcePermissionChange> {
    Ok(se_host::remote::SourcePermissionChange {
        address: contact.address.clone(),
        allowed,
        expected_revision: contact.permission.as_ref().map(|p| p.revision.value.get()),
        key: if !allowed {
            contact
                .pending_revocation
                .clone()
                .map(Ok)
                .unwrap_or_else(|| IdempotencyKey::new(uuid::Uuid::new_v4().to_string()))
                .map_err(io::Error::other)?
        } else {
            IdempotencyKey::new(uuid::Uuid::new_v4().to_string()).map_err(io::Error::other)?
        },
    })
}
