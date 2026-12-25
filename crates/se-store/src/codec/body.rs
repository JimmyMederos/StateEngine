//! Decode persisted event bodies using the shared codec helpers.
use super::*;
use serde_json::Value;

pub(crate) fn body(
    c: &Connection,
    seq: i64,
    kind: &str,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(match kind {
        "channel.recorded" => ChannelRecorded {
            change: field(&facts(c, seq)?, "change")?,
        },
        "remote.security" => RemoteSecurity {
            transition: field(&facts(c, seq)?, "transition")?,
        },
        "remote.launch_attributed" => RemoteLaunchAttributed {
            record: field(&facts(c, seq)?, "record")?,
        },
        "remote.delegate_attributed" => RemoteDelegateAttributed {
            record: field(&facts(c, seq)?, "record")?,
        },
        "remote.mailbox_recorded" => RemoteMailboxRecorded {
            change: field(&facts(c, seq)?, "change")?,
        },
        "remote.message_attributed" => RemoteMessageAttributed {
            record: field(&facts(c, seq)?, "record")?,
        },
        "runtime.owner" | "runtime.handover" | "backup.recorded" | "turn.erased"
        | "message.erased" | "erasure.requested" | "erasure.completed" | "recovery.recorded" => {
            crate::codec::facts::maintenance::decode(kind, &facts(c, seq)?, &mut |field| {
                stored_text(c, seq, field)
            })?
        }
        "import.started" | "import.progress" | "import.finished" | "import.unreadable"
        | "legacy.retained" | "alias.imported" => crate::import::decode(c, seq, kind)?,
        "process.registered" | "process.transition" => process::body(c, seq, kind, scope)?,
        "message.superseded" => message_superseded(c, seq)?,
        "message.sent" => message_sent(c, seq, scope)?,
        "message.work_sent" => message_work_sent(c, seq)?,
        "message.read" | "message.dismissed" | "message.delivered" => {
            message_mark(c, seq, scope, kind)?
        }
        "working_state.set" => working_state_set(c, seq, scope)?,
        "session.turn_published" => super::published_turn::decode(c, seq, scope)?,
        "decision.proposed"
        | "decision.ratified"
        | "decision.rejected"
        | "decision.retracted"
        | "decision.superseded" => super::retired_decision::decode(c, seq, kind, scope)?,
        "session.prepared" | "session.activated" | "session.ended" | "session.revoked" => {
            session::decode(c, seq, kind, scope)?
        }
        "session.turn" | "capture.source" | "capture.progress" | "capture.failed"
        | "capture.verified" | "capture.suppressed" => capture::decode(c, seq, kind, scope)?,
        _ => other_body(c, seq, kind, scope)?,
    })
}

fn message_superseded(c: &Connection, seq: i64) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let v = facts(c, seq)?;
    Ok(MessageSuperseded {
        message: field(&v, "message")?,
        replacement: field(&v, "replacement")?,
        expected: field(&v, "expected")?,
    })
}

fn message_sent(c: &Connection, seq: i64, scope: &Scope) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let (message,recipient,kind,refs,reply):(Vec<u8>,Vec<u8>,String,String,Option<Vec<u8>>)=c.prepare_cached("SELECT message_id,recipient_id,message_kind,refs,reply_to FROM message_data WHERE event_seq=?").map_err(sql)?.query_row([seq],|r|Ok((crate::sql_value::value(r,0)?,crate::sql_value::value(r,1)?,crate::sql_value::value(r,2)?,crate::sql_value::value(r,3)?,crate::sql_value::value(r,4)?))).map_err(sql)?;
    let s = scope_key(c, scope, false)?;
    Ok(MessageSent {
        message: wire(c, "message", &message, &s)?
            .try_into()
            .map_err(invalid)?,
        recipient: actor(c, &recipient, &s)?,
        quiet: if connection::info(c)?.schema_version >= 4 {
            c.query_row(
                "SELECT quiet FROM message_data WHERE event_seq=?",
                [seq],
                |r| r.get(0),
            )
            .map_err(sql)?
        } else {
            false
        },
        kind,
        body: stored_text(c, seq, "body")?,
        refs: serde_json::from_str(&refs).map_err(invalid)?,
        reply_to: reply
            .map(|v| wire(c, "message", &v, &s).and_then(|v| v.try_into().map_err(invalid)))
            .transpose()?,
    })
}

fn message_work_sent(c: &Connection, seq: i64) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let v = facts(c, seq)?;
    Ok(WorkMessageSent {
        message: field(&v, "message")?,
        work: field(&v, "work")?,
        quiet: v
            .get("quiet")
            .map(|v| serde_json::from_value(v.clone()).map_err(invalid))
            .transpose()?
            .unwrap_or(false),
        kind: field(&v, "kind")?,
        body: stored_text(c, seq, "body")?,
        refs: field(&v, "refs")?,
        reply_to: field(&v, "reply_to")?,
    })
}

fn message_mark(
    c: &Connection,
    seq: i64,
    scope: &Scope,
    kind: &str,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let statement = if crate::connection::info(c)?.schema_version >= 3 {
        "SELECT d.message_id,m.recipient_id,m.evidence_event FROM mark_data m JOIN message_data d ON d.event_seq=m.message_seq WHERE m.event_seq=?1 UNION ALL SELECT message_id,recipient_id,evidence_event FROM work_mark_data WHERE event_seq=?1"
    } else {
        "SELECT d.message_id,m.recipient_id,m.evidence_event FROM mark_data m JOIN message_data d ON d.event_seq=m.message_seq WHERE m.event_seq=?1"
    };
    let (message, recipient, evidence): (Vec<u8>, Vec<u8>, Option<Vec<u8>>) = c
        .query_row(statement, [seq], |r| {
            Ok((
                crate::sql_value::value(r, 0)?,
                crate::sql_value::value(r, 1)?,
                crate::sql_value::value(r, 2)?,
            ))
        })
        .map_err(sql)?;
    let s = scope_key(c, scope, false)?;
    let message = wire(c, "message", &message, &s)?
        .try_into()
        .map_err(invalid)?;
    let recipient = actor(c, &recipient, &s)?;
    Ok(match kind {
        "message.read" => MessageRead { message, recipient },
        "message.dismissed" => MessageDismissed { message, recipient },
        _ => MessageDelivered {
            message,
            recipient,
            evidence: wire(
                c,
                "event",
                &evidence.ok_or_else(|| invalid("delivered without evidence"))?,
                &s,
            )?
            .try_into()
            .map_err(invalid)?,
        },
    })
}

fn working_state_set(
    c: &Connection,
    seq: i64,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let (agent, expected): (Vec<u8>, Option<u64>) = c
        .query_row(
            "SELECT agent_id,expected_revision FROM working_state_data WHERE event_seq=?",
            [seq],
            |r| {
                Ok((
                    crate::sql_value::value(r, 0)?,
                    crate::sql_value::value(r, 1)?,
                ))
            },
        )
        .map_err(sql)?;
    Ok(WorkingStateSet {
        agent: decode_agent(
            c,
            wire(c, "agent", &agent, &scope_key(c, scope, false)?)?,
            &scope_key(c, scope, false)?,
        )?,
        text: stored_text(c, seq, "body")?,
        expected: expected
            .map(revision)
            .transpose()?
            .map(Expected::Revision)
            .unwrap_or(Expected::Absent),
    })
}

fn other_body(
    c: &Connection,
    seq: i64,
    kind: &str,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let v = facts(c, seq)?;
    let project = || decode_project(c, field(&v, "project")?);
    Ok(match kind {
        "project.captain_changed" => ProjectCaptainChanged {
            project: project()?,
            captain: optional_actor_field(c, &v, "captain", scope)?,
            expected: field(&v, "expected")?,
        },
        "captain.message_routed" => CaptainMessageRouted {
            message_event: field(&v, "message_event")?,
            captain: actor_field(c, &v, "captain", scope)?,
        },
        "assignment.opened" => AssignmentOpened {
            project: project()?,
            assignment: field(&v, "assignment")?,
            assignee: decode_agent(c, field(&v, "assignee")?, &scope_key(c, scope, false)?)?,
            captain: optional_actor_field(c, &v, "captain", scope)?,
            floor_event: field(&v, "floor_event")?,
            expected: field(&v, "expected")?,
        },
        "assignment.transitioned" => AssignmentTransitioned {
            assignment: field(&v, "assignment")?,
            action: field(&v, "action")?,
            captain: optional_actor_field(c, &v, "captain", scope)?,
            floor_event: field(&v, "floor_event")?,
            expected: field(&v, "expected")?,
        },
        "project.updated" => ProjectUpdated {
            project: project()?,
            name: field(&v, "name")?,
            roots: field(&v, "roots")?,
            expected: field(&v, "expected")?,
        },
        "project.moved" => ProjectMoved {
            project: project()?,
            name: field(&v, "name")?,
            from: field(&v, "from")?,
            to: field(&v, "to")?,
            head: field(&v, "head")?,
            branch: field(&v, "branch")?,
            expected: field(&v, "expected")?,
        },
        "project.registered" => ProjectRegistered {
            project: project()?,
            name: field(&v, "name")?,
            roots: field(&v, "roots")?,
            owner: field(&v, "owner")?,
            history_from: field::<Option<String>>(&v, "history_from")?
                .map(|text| decode_project(c, text))
                .transpose()?,
            expected: field(&v, "expected")?,
        },
        "principal.registered" => principal_registered(c, v, scope)?,
        "principal.renamed" => principal_renamed(c, v, scope)?,
        "principal.role_updated" => principal_role_updated(c, v, scope)?,
        "agent.retired" => AgentRetired {
            agent: decode_agent(c, field(&v, "agent")?, &scope_key(c, scope, false)?)?,
            reason: field(&v, "reason")?,
            final_session: field::<Option<String>>(&v, "final_session")?
                .map(|text| decode_session(c, scope, text))
                .transpose()?,
        },
        "profile.saved" => profile_saved(c, v, scope)?,
        "grant.recorded" => grant_recorded(c, v, scope)?,
        "credential.issued" => credential_issued(c, v, scope)?,
        "credential.activated" => credential_activated(c, v, scope)?,
        "credential.rotated" => credential_rotated(c, v, scope)?,
        "credential.revoked" => credential_revoked(c, seq, v)?,
        "cursor.recorded" => cursor_recorded(v)?,
        "cursor.acknowledged" => cursor_acknowledged(v)?,
        "project.removed" => ProjectRemoved {
            project: project()?,
            expected: field(&v, "expected")?,
            witnesses: field(&v, "witnesses")?,
            preserved: field(&v, "preserved")?,
        },
        "effect.requested" => effect_requested(c, v, scope)?,
        "effect.offered" => effect_offered(c, v, scope)?,
        "effect.settled" => effect_settled(v)?,
        "integration.recorded" => integration_recorded(v)?,
        _ => crate::codec::facts::chief::decode(kind, &v, |id| decode_project(c, id))?.ok_or_else(
            || {
                fail(
                    StoreErrorCode::Unreadable,
                    format!("unsupported stored event kind {kind}"),
                )
            },
        )?,
    })
}

fn decode_project(c: &Connection, text: String) -> StoreResult<se_types::ProjectId> {
    se_types::ProjectId::from_legacy(text.clone())
        .or_else(|_| se_types::ProjectId::from_registered_legacy(text, &registered_ids(c, &[0])))
        .map_err(invalid)
}

fn decode_session(c: &Connection, scope: &Scope, text: String) -> StoreResult<se_types::SessionId> {
    if let Ok(session) = se_types::SessionId::from_legacy(text.clone()) {
        return Ok(session);
    }
    let scope = scope_key(c, scope, false)?;
    se_types::SessionId::from_registered_legacy(text, &registered_ids(c, &scope)).map_err(invalid)
}

fn actor_field(c: &Connection, v: &Value, name: &str, scope: &Scope) -> StoreResult<Actor> {
    actor_value(c, &field(v, name)?, &scope_key(c, scope, false)?)
}
fn optional_actor_field(
    c: &Connection,
    v: &Value,
    name: &str,
    scope: &Scope,
) -> StoreResult<Option<Actor>> {
    v.get(name)
        .filter(|value| !value.is_null())
        .map(|value| actor_value(c, value, &scope_key(c, scope, false)?))
        .transpose()
}

fn principal_registered(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let optional = |name: &str| v.get(name).filter(|value| !value.is_null()).cloned();
    let ephemeral = optional("ephemeral")
        .map(|value| {
            let mut spec: EphemeralSpec = serde_json::from_value(value).map_err(invalid)?;
            spec.worktree = optional("ephemeral_worktree")
                .map(|value| serde_json::from_value(value).map_err(invalid))
                .transpose()?;
            spec.idle_ttl = optional("ephemeral_idle")
                .map(|value| serde_json::from_value(value).map_err(invalid))
                .transpose()?
                .unwrap_or_default();
            StoreResult::Ok(spec)
        })
        .transpose()?;
    Ok(PrincipalRegistered {
        principal: actor_field(c, &v, "principal", scope)?,
        kind: field(&v, "kind")?,
        owner: field(&v, "owner")?,
        created_by: optional_actor_field(c, &v, "created_by", scope)?,
        name: field(&v, "name")?,
        role: field(&v, "role")?,
        ephemeral,
        expected: field(&v, "expected")?,
    })
}

fn principal_renamed(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let role = v
        .get("role")
        .filter(|value| !value.is_null())
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(invalid)?;
    Ok(PrincipalRenamed {
        principal: actor_field(c, &v, "principal", scope)?,
        name: field(&v, "name")?,
        role,
        expected: field(&v, "expected")?,
    })
}

fn principal_role_updated(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(PrincipalRoleUpdated {
        principal: actor_field(c, &v, "principal", scope)?,
        name: field(&v, "name")?,
        role: field(&v, "role")?,
        expected: field(&v, "expected")?,
    })
}

fn profile_saved(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(ProfileSaved {
        agent: decode_agent(c, field(&v, "agent")?, &scope_key(c, scope, false)?)?,
        profile: field(&v, "profile")?,
        expected: field(&v, "expected")?,
    })
}

#[derive(serde::Deserialize)]
enum StoredGrantKey {
    AgentCanCreate(String),
}

fn grant_recorded(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(GrantRecorded {
        principal: actor_field(c, &v, "principal", scope)?,
        key: match field(&v, "key")? {
            StoredGrantKey::AgentCanCreate(agent) => {
                GrantKey::AgentCanCreate(decode_agent(c, agent, &scope_key(c, scope, false)?)?)
            }
        },
        active: field(&v, "active")?,
        expected: field(&v, "expected")?,
    })
}

fn credential_issued(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(CredentialIssued {
        credential: field(&v, "credential")?,
        session: decode_session(c, scope, field(&v, "session")?)?,
        purpose: field(&v, "purpose")?,
        secret_sha256: field(&v, "secret_sha256")?,
        expires_at_us: field(&v, "expires_at_us")?,
        activation_deadline_us: field(&v, "activation_deadline_us")?,
        expected: field(&v, "expected")?,
    })
}

fn credential_activated(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(CredentialActivated {
        credential: field(&v, "credential")?,
        session: decode_session(c, scope, field(&v, "session")?)?,
        expected: field(&v, "expected")?,
        first_request: field(&v, "first_request")?,
    })
}

fn credential_rotated(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(CredentialRotated {
        credential: field(&v, "credential")?,
        session: decode_session(c, scope, field(&v, "session")?)?,
        secret_sha256: field(&v, "secret_sha256")?,
        expires_at_us: field(&v, "expires_at_us")?,
        restart: field(&v, "restart")?,
        expected: field(&v, "expected")?,
    })
}

fn credential_revoked(
    c: &Connection,
    seq: i64,
    v: serde_json::Value,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(CredentialRevoked {
        credential: field(&v, "credential")?,
        expected: field(&v, "expected")?,
        reason: stored_text(c, seq, "reason")?,
    })
}

fn cursor_recorded(v: serde_json::Value) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(CursorRecorded {
        cursor: Box::new(crate::codec::facts::cursor::decode(
            v.get("cursor")
                .ok_or_else(|| invalid("stored cursor record missing"))?,
        )?),
    })
}

fn cursor_acknowledged(v: serde_json::Value) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(CursorAcknowledged {
        cursor: field(&v, "cursor")?,
        expected: field(&v, "expected")?,
        evidence: field(&v, "evidence")?,
    })
}

fn effect_requested(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let intent: EffectIntent = field(&v, "intent")?;
    if let EffectIntent::MailNotice(notice) = &intent {
        notice.validate().map_err(|error| {
            fail(
                StoreErrorCode::Unreadable,
                format!("stored mail notice: {}", error.cause),
            )
        })?;
    }
    Ok(EffectRequested {
        principal: optional_actor_field(c, &v, "principal", scope)?,
        effect: field(&v, "effect")?,
        kind: field(&v, "kind")?,
        intent,
        cause: field(&v, "cause")?,
        request_key: field(&v, "request_key")?,
    })
}

fn effect_offered(
    c: &Connection,
    v: serde_json::Value,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    let evidence: crate::mail::OfferEvidence = field(&v, "evidence")?;
    if let crate::mail::OfferEvidence::Observed(observation) = &evidence {
        observation.validate().map_err(|error| {
            fail(
                StoreErrorCode::Unreadable,
                format!("stored Bell offer observation: {}", error.cause),
            )
        })?;
    }
    Ok(EffectOffered {
        effect: field(&v, "effect")?,
        principal: actor_field(c, &v, "principal", scope)?,
        attempt: field(&v, "attempt")?,
        evidence,
    })
}

fn effect_settled(v: serde_json::Value) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(EffectSettled {
        effect: field(&v, "effect")?,
        expected: field(&v, "expected")?,
        outcome: field(&v, "outcome")?,
        evidence: field(&v, "evidence")?,
        failure: field(&v, "failure")?,
        attempts: field(&v, "attempts")?,
    })
}

fn integration_recorded(v: serde_json::Value) -> StoreResult<EventBody<StoredText>> {
    use EventBody::*;
    Ok(IntegrationRecorded {
        integration: field(&v, "integration")?,
        path: field(&v, "path")?,
        key: field(&v, "key")?,
        marker: field(&v, "marker")?,
        prior_sha256: field(&v, "prior_sha256")?,
        written_sha256: field(&v, "written_sha256")?,
        state: field(&v, "state")?,
        witness: field(&v, "witness")?,
        expected: field(&v, "expected")?,
    })
}
