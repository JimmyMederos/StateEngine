//! Planning for `delegate.cancel`.
use super::{DelegateCancel, DelegateCancelPlan};
use crate::{
    commit::Cx,
    dispatch::admitted,
    ops::{inputs::Validate, tenure::Tenure},
    scope,
    store_error::store_error,
};
use se_store::{Actor, EventBody, Snapshot};
use se_types::{Detail, Named, Read, Result, SeError, details};

pub fn plan_cancel<R: Snapshot>(
    input: DelegateCancel,
    cx: &mut Cx<'_, R>,
) -> Result<DelegateCancelPlan> {
    input.validate()?;
    admitted(cx)?;
    let project = scope::project(cx.admission)?;
    let target = match scope::selected_actor(cx, &input.agent)? {
        Actor::Agent(agent) => agent,
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            return Err(SeError::invalid(
                "delegate cancel target",
                "a temporary agent ID or name in this project",
            ));
        }
    };
    let control = scope::require_present(
        cx.read
            .control_target(target.clone())
            .map_err(|error| store_error(&error))?,
        "temporary agent",
        "Choose a temporary agent in this project that you own or created.",
    )?;
    let registration = control
        .principal
        .original
        .as_deref()
        .unwrap_or(&control.principal.current);
    let tenure = Tenure::of(&registration.body);
    if !matches!(tenure, Some(Tenure::Helper | Tenure::IdleExternal)) {
        return Err(SeError::invalid(
            "delegate.cancel",
            "only ephemeral temporary agents can be cancelled; saved seats use se stop",
        ));
    }
    if tenure == Some(Tenure::IdleExternal) && !matches!(cx.admission.actor, Actor::Human(_)) {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired {
                op: "delegate.cancel of a temporary external agent".into(),
            },
        )));
    }
    // The creating session is part of the immutable registration, so a retry
    // of a cancel that already happened is judged exactly as the first was.
    if let Some(expected) = &input.expected_creator_session_id
        && registration.header.session.as_ref() != Some(expected)
    {
        return Err(SeError::new(Detail::StateConflict(details::StateConflict {
            subject: "delegate.cancel".into(),
            reason: match &registration.header.session {
                Some(session) => {
                    format!("temporary agent {target} was created by session {session}, not {expected}")
                }
                None => format!("temporary agent {target} records no creating session"),
            },
            next_step: "Read the agent with se agent show or agent.list; cancel it only if its creator_session_id is the session you mean, or omit the expectation.".into(),
            stop_conflict: None,
        }))
        .with_committed(se_types::ErrorCommitted::No));
    }
    let name = match &control.principal.current.body {
        EventBody::PrincipalRegistered { name, .. }
        | EventBody::PrincipalRenamed { name, .. }
        | EventBody::PrincipalRoleUpdated { name, .. } => name.clone(),
        _ => target.as_str().to_owned(),
    };
    let final_session = match control.latest_session {
        Read::Present { value } => match &value.current.body {
            EventBody::SessionPrepared { session, .. }
            | EventBody::SessionActivated { session, .. }
            | EventBody::SessionEnded { session, .. }
            | EventBody::SessionRevoked { session, .. } => Some(session.clone()),
            _ => None,
        },
        _ => None,
    };
    Ok(DelegateCancelPlan {
        project,
        agent: Named { id: target, name },
        already_retired: control.retired,
        external: tenure == Some(Tenure::IdleExternal),
        final_session,
        idempotency_key: input.idempotency_key,
    })
}
