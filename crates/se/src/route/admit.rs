//! One protected inventory establishes owner identity; a supplied session never
//! falls back to it. Project selection cannot widen a session's scope, and
//! `--as <seat>` only narrows the verified Owner to one external seat.
use super::{files::Files, owner};
use crate::bootstrap::Bootstrap;
use se_core::{admission::HumanTerminal, scope, store_error::store_error};
use se_host::client::lease::Deadline;
use se_store::{Actor, Admission, CredentialState, ReadPhase, Scope};
use se_types::{Read, Result, SeError};
use sha2::{Digest, Sha256};

/// A hook may reach C3 with a prepared credential, but a retired or superseded
/// session must not start a host. This read grants no operation authority: the
/// host still authenticates and admits the request on its own current pin.
pub fn hook_session(cx: &Bootstrap, phase: ReadPhase) -> Result<()> {
    use se_store::{EventBody, Snapshot};
    let secret = cx.session.as_ref().ok_or_else(|| {
        SeError::new(se_types::Detail::SessionRequired(
            se_types::details::SessionRequired {
                op: "hook.claude".into(),
            },
        ))
    })?;
    let hash = Sha256::digest(secret.expose()).into();
    let record = scope::require_present(
        phase.credential(hash).map_err(|e| store_error(&e))?,
        "hook session credential",
        "Launch a new authenticated session; retired credentials cannot start a host.",
    )?;
    let now = super::execute::now_us()?;
    if !matches!(
        record.state,
        CredentialState::Prepared | CredentialState::Active
    ) || record.purpose != "session"
        || record.expires_at_us <= now
        || (record.state == CredentialState::Prepared && record.activation_deadline_us <= now)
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
    let owner = scope::require_present(
        phase.runtime_owner().map_err(|e| store_error(&e))?,
        "hook runtime generation",
        "Restore the protected runtime owner before starting capture.",
    )?;
    let admission = Admission {
        actor: Actor::Agent(record.agent),
        scope: Scope::Project(record.project),
        session: Some(record.session.clone()),
        generation: owner.generation.get(),
    };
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

/// Whether a launched seat's pin is bound to the Chief of Staff's coordination
/// home, read locally for MCP `initialize`. It never connects to, renews or
/// starts a host and grants no authority; a prepared pin counts, since
/// discovery precedes activation.
pub fn seat_in_coordination_home(
    home: &std::path::Path,
    secret: &se_types::Secret,
) -> Result<bool> {
    use se_store::Snapshot;
    let super::setup::Setup::Present((_files, (_reader, phase))) =
        super::setup::inspect_phase(home, None)?
    else {
        return Err(scope::unreadable(
            "seat scope",
            "this data home has no store",
        ));
    };
    let record = scope::require_present(
        phase
            .credential(Sha256::digest(secret.expose()).into())
            .map_err(|e| store_error(&e))?,
        "seat scope credential",
        "Launch the agent again; its session pin is not recorded.",
    )?;
    if !matches!(
        record.state,
        CredentialState::Prepared | CredentialState::Active
    ) || record.purpose != "session"
        || record.expires_at_us <= super::execute::now_us()?
    {
        return Err(SeError::invalid(
            "seat scope credential",
            "a current prepared or active session-purpose credential",
        ));
    }
    let owner = scope::require_present(
        phase.runtime_owner().map_err(|e| store_error(&e))?,
        "seat scope generation",
        "Restore the protected runtime owner.",
    )?;
    let admission = Admission {
        actor: Actor::Agent(record.agent),
        scope: Scope::Project(record.project.clone()),
        session: Some(record.session),
        generation: owner.generation.get(),
    };
    let mut read = phase
        .into_snapshot(se_core::admission::read_scope(&admission))
        .map_err(|e| store_error(&e))?;
    let bound = read
        .project(record.project)
        .map_err(|e| store_error(&e))
        .and_then(|row| {
            scope::require_present(row, "seat scope project", "Launch the agent again.")
        })
        .and_then(|row| {
            se_core::project_row::read(&row).map_err(|why| scope::unreadable("seat scope", why))
        })
        .map(|row| {
            matches!(
                row,
                se_core::project_row::ProjectRow::CoordinationHome { .. }
            )
        });
    super::execute::finish_read(bound, read.close().map_err(|e| store_error(&e)))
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
        let record = scope::require_present(
            phase
                .credential(Sha256::digest(secret.expose()).into())
                .map_err(|e| store_error(&e))?,
            "session credential",
            "Use the active session credential issued for this agent, or launch a new authenticated session; do not fall back to owner authority.",
        )?;
        if record.state != CredentialState::Active
            || record.purpose != "session"
            || record.expires_at_us <= super::execute::now_us()?
        {
            return Err(SeError::invalid(
                "session credential",
                "an active unexpired session-purpose credential; no owner fallback",
            ));
        }
        let generation = match phase.runtime_owner().map_err(|e| store_error(&e))? {
            Read::Present { value } => value.generation.get(),
            _ => {
                return Err(scope::unreadable(
                    "session runtime generation",
                    "the protected runtime owner is unavailable",
                ));
            }
        };
        return Ok(Caller {
            admission: Admission {
                actor: Actor::Agent(record.agent),
                scope: Scope::Project(record.project),
                session: Some(record.session),
                generation,
            },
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
