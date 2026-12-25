//! One protected inventory establishes owner identity; a supplied session never
//! falls back to it. Project selection cannot widen a session's scope, and
//! `--as <seat>` only narrows the verified Owner to one external seat.
use super::{files::Files, owner};
use crate::bootstrap::Bootstrap;
use se_core::{admission::HumanTerminal, scope, store_error::store_error};
use se_host::client::lease::Deadline;
use se_store::{Actor, Admission, CredentialState, ReadPhase, Scope, Snapshot};
use se_types::{Result, SeError};
use sha2::{Digest, Sha256};

/// A hook may reach C3 with a prepared credential, but a retired or superseded
/// session must not start a host. This read grants no operation authority: the
/// host still authenticates and admits the request on its own current pin.
pub fn hook_session(cx: &Bootstrap, files: &Files, mut phase: ReadPhase) -> Result<()> {
    use se_store::EventBody;
    let secret = cx.session.as_ref().ok_or_else(|| {
        SeError::new(se_types::Detail::SessionRequired(
            se_types::details::SessionRequired {
                op: "hook.claude".into(),
            },
        ))
    })?;
    let states = [CredentialState::Prepared, CredentialState::Active];
    let current = |phase: &ReadPhase, record: &se_store::CredentialRecord| {
        let hash = Sha256::digest(secret.expose()).into();
        if (record.state == CredentialState::Prepared
            && record.activation_deadline_us <= super::execute::now_us()?)
            || phase
                .credential_superseded(hash)
                .map_err(|e| store_error(&e))?
            || phase
                .credential_stop_unproved(hash)
                .map_err(|e| store_error(&e))?
        {
            return Err(SeError::invalid(
                "hook session credential",
                "a current prepared or active unexpired session-purpose credential with no unresolved stop",
            ));
        }
        Ok(())
    };
    let subject = "hook session credential";
    let (admission, record) =
        session_caller(&mut phase, files, secret, (subject, &states), current)?;
    let mut read = phase
        .into_snapshot(se_core::admission::read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let result = (|| {
        let session = scope::require_present(
            read.session(record.session.clone())
                .map_err(|e| store_error(&e))?,
            "hook session",
            "Launch a new authenticated session; absent sessions cannot start a host.",
        )?;
        if !matches!(
            (record.state, &session.current.body),
            (CredentialState::Prepared, EventBody::SessionPrepared { session, .. })
                | (CredentialState::Active, EventBody::SessionActivated { session, .. })
                if session == &record.session
        ) {
            return Err(SeError::invalid(
                "hook session",
                "the credential's current prepared or active session",
            ));
        }
        Ok(())
    })();
    super::execute::finish_read(result, read.close().map_err(|e| store_error(&e)))
}

/// The project and row a launched seat's pin is bound to, read locally for MCP
/// `initialize`. It never connects to, renews or starts a host and grants no
/// authority; a prepared pin counts, since discovery precedes activation.
pub fn seat_project(
    home: &std::path::Path,
    secret: &se_types::Secret,
) -> Result<(se_types::ProjectId, se_core::project_row::ProjectRow)> {
    seat_read(home, secret, |phase, seat, project| {
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&seat))
            .map_err(|e| store_error(&e))?;
        let bound = se_core::project_row::current(&mut read, project.clone(), "seat scope")
            .map(|row| (project, row));
        super::execute::finish_read(bound, read.close().map_err(|e| store_error(&e)))
    })
}

/// A launched seat's saved role, read locally on the seat's own pin for MCP
/// `initialize` even when the project has no configured instructions file.
pub fn seat_role(home: &std::path::Path, secret: &se_types::Secret) -> Result<Option<String>> {
    seat_read(home, secret, |phase, seat, _| {
        let se_store::Actor::Agent(agent) = seat.actor.clone() else {
            return super::execute::finish_read(
                Ok(None),
                phase.close().map_err(|e| store_error(&e)),
            );
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&seat))
            .map_err(|e| store_error(&e))?;
        let role = match read
            .principal(se_store::Actor::Agent(agent))
            .map_err(|e| store_error(&e))
        {
            Ok(se_types::Read::Present { value }) => {
                se_core::ops::agent::principal_name_role(&value).map(|(_, role)| role)
            }
            Ok(_) => Ok(None),
            Err(error) => Err(error),
        };
        super::execute::finish_read(role, read.close().map_err(|e| store_error(&e)))
    })
}

/// A launched seat's instructions source, resolved like [`seat_project`] on
/// the seat's own pin, with the protected Owner's registry visibility.
pub fn seat_instructions(
    home: &std::path::Path,
    secret: &se_types::Secret,
    configuration: &se_config::config_policy::ConfigFile,
) -> Result<Option<se_host::project_instructions::Source>> {
    if configuration.projects.is_empty() {
        return Ok(None);
    }
    let (_, owner) = super::select::owner_registry(home)?;
    seat_read(home, secret, |phase, seat, _| {
        se_host::project_instructions::on_pin(configuration, phase, &seat, owner.actor)
    })
}

/// Check a launched seat's current session pin, then hand `read` that pin,
/// the seat's admission and its project.
fn seat_read<T>(
    home: &std::path::Path,
    secret: &se_types::Secret,
    read: impl FnOnce(ReadPhase, Admission, se_types::ProjectId) -> Result<T>,
) -> Result<T> {
    let super::setup::Setup::Present((files, (_reader, mut phase))) =
        super::setup::inspect_phase(home, None)?
    else {
        return Err(scope::unreadable(
            "seat scope",
            "this data home has no store",
        ));
    };
    let states = [CredentialState::Prepared, CredentialState::Active];
    let subject = ("seat scope credential", &states[..]);
    let (seat, _) = session_caller(&mut phase, &files, secret, subject, |_, _| Ok(()))?;
    let project = scope::project(&seat)?;
    read(phase, seat, project)
}

/// The one CLI admission of `SE_SESSION`, for direct reads (MCP `initialize`,
/// hook preflight) and forwarded calls alike: the credential's own checks,
/// including the caller's `current` rule for its record, then the caller's
/// process tree, before anything is read or a host starts.
fn session_caller(
    phase: &mut ReadPhase,
    files: &Files,
    secret: &se_types::Secret,
    (subject, states): (&str, &[CredentialState]),
    current: impl FnOnce(&ReadPhase, &se_store::CredentialRecord) -> Result<()>,
) -> Result<(Admission, se_store::CredentialRecord)> {
    let (admission, record) = session_admission(phase, secret, subject, states)?;
    current(phase, &record)?;
    session_process(phase, files, &admission)?;
    Ok((admission, record))
}

/// A direct read runs in this process, so it is refused inside another
/// agent's tree exactly as the host refuses that agent's IPC peer.
fn session_process(phase: &mut ReadPhase, files: &Files, admission: &Admission) -> Result<()> {
    let agent = match &admission.actor {
        Actor::Agent(agent) => agent,
        Actor::Chief(chief) => &chief.agent,
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest => return Ok(()),
    };
    let inventory = phase
        .owner_guard(files, owner::budget()?)
        .map_err(|error| store_error(&error))?;
    se_host::verify_session_process(&inventory, se_proc::OwnerTarget::Current, agent)
}

/// A session credential's own admission and record: present, session-purpose,
/// unexpired and in one of `states`, under the protected runtime generation.
/// It never falls back to Owner authority.
fn session_admission(
    phase: &ReadPhase,
    secret: &se_types::Secret,
    subject: &str,
    states: &[CredentialState],
) -> Result<(Admission, se_store::CredentialRecord)> {
    let record = scope::require_present(
        phase
            .credential(Sha256::digest(secret.expose()).into())
            .map_err(|e| store_error(&e))?,
        subject,
        "Use the session credential issued for this agent, or launch the agent again; do not fall back to owner authority.",
    )?;
    if !states.contains(&record.state)
        || record.purpose != "session"
        || record.expires_at_us <= super::execute::now_us()?
    {
        return Err(SeError::invalid(
            subject,
            "an unexpired session-purpose credential in an admitted state; no owner fallback",
        ));
    }
    let owner = scope::require_present(
        phase.runtime_owner().map_err(|e| store_error(&e))?,
        "session runtime generation",
        "Restore the protected runtime owner.",
    )?;
    let admission = Admission {
        actor: Actor::Agent(record.agent.clone()),
        scope: Scope::Project(record.project.clone()),
        session: Some(record.session.clone()),
        generation: owner.generation.get(),
    };
    Ok((admission, record))
}

pub struct Caller {
    pub admission: Admission,
    pub terminal: HumanTerminal,
    pub owner: Option<owner::FileOwner>,
}
pub fn observe(cx: &Bootstrap, phase: &mut ReadPhase, files: &Files) -> Result<Caller> {
    observe_with_mode(cx, phase, files, se_host::OwnerInventoryMode::Strict, None)
}
pub fn observe_with_mode(
    cx: &Bootstrap,
    phase: &mut ReadPhase,
    files: &Files,
    mode: se_host::OwnerInventoryMode,
    bound: Option<&Deadline>,
) -> Result<Caller> {
    if let Some(secret) = &cx.session {
        let subject = ("session credential", &[CredentialState::Active][..]);
        let admission = session_caller(phase, files, secret, subject, |_, _| Ok(()))?.0;
        return Ok(Caller {
            admission,
            terminal: HumanTerminal::Refused {
                reason: "session authority cannot become an owner terminal".into(),
            },
            owner: None,
        });
    }
    let mut budget = owner::budget()?;
    if let Some(bound) = bound {
        budget.deadline = budget.deadline.min(bound.remaining()?);
    }
    let inventory = phase
        .owner_guard(files, budget)
        .map_err(|error| store_error(&error))?;
    if let Some(bound) = bound {
        bound.remaining()?;
    }
    let [human] = inventory.owners.as_slice() else {
        return Err(scope::unreadable(
            "store owner",
            "expected exactly one protected owner registration; empty or ambiguous identity cannot grant authority",
        ));
    };
    let (observed, has_live_pending) = owner::from_inventory_with_mode(&inventory, mode)?;
    observed.authorize("CLI owner admission", observed.os_owner(), false, false)?;
    let terminal = if has_live_pending {
        HumanTerminal::Refused {
            reason: "native launch custody is pending publication; human-terminal operations remain withheld".into(),
        }
    } else {
        match observed.authorize("human presence", observed.os_owner(), false, true) {
            Ok(()) => HumanTerminal::OutsideAgentTree,
            Err(error) => HumanTerminal::Refused {
                reason: error.to_string(),
            },
        }
    };
    Ok(Caller {
        admission: Admission {
            scope: Scope::Registry,
            actor: Actor::Human(human.clone()),
            session: None,
            generation: 1,
        },
        terminal,
        owner: Some(observed),
    })
}

/// `se --as <seat>`: replace the verified Owner's admission with the seat's and
/// reopen the read under the seat's own visibility. `snapshot` is the Owner's
/// project-selected read. A call forwarded to a running host is narrowed again
/// by the host from the Owner's connection; neither side trusts the other's.
pub fn narrow_to_seat(
    reader: &se_store::SqliteReader,
    caller: &mut Caller,
    mut snapshot: se_store::SqliteSnapshot,
    op: &se_core::ops::AnyOp,
    seat: &str,
) -> Result<se_store::SqliteSnapshot> {
    use se_core::external_seat;
    use se_store::Snapshot;
    let narrowed = seat_owner(caller, op).and_then(|()| {
        external_seat::resolve(&mut snapshot, seat, true).and_then(|(agent, _, _)| {
            external_seat::narrow(op.meta(), &caller.admission, agent, None)
        })
    });
    let admission =
        super::execute::finish_read(narrowed, snapshot.close().map_err(|e| store_error(&e)))?;
    let mut snapshot = super::select::open_snapshot(reader, &admission)?;
    if let Scope::Project(project) = &admission.scope {
        snapshot
            .select_project(project.clone())
            .map_err(|e| store_error(&e))?;
    }
    caller.admission = admission;
    Ok(snapshot)
}

/// Only the verified Owner outside StateEngine agent trees may act as a seat.
pub fn seat_owner(caller: &Caller, op: &se_core::ops::AnyOp) -> Result<()> {
    let operation = format!("{} --as", op.meta().name);
    let Some(owner) = &caller.owner else {
        return Err(SeError::new(se_types::Detail::OwnerRequired(
            se_types::details::OwnerRequired { op: operation },
        )));
    };
    owner.authorize(&operation, owner.os_owner(), false, false)
}
