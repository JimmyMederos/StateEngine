//! Decode persisted event bodies using the shared codec helpers.
use super::*;
use serde_json::Value;

pub(crate) fn body(
    c: &Connection,
    seq: i64,
    kind: &str,
    scope: &Scope,
) -> StoreResult<EventBody<StoredText>> {
    Ok(match kind {
        "runtime.owner" | "runtime.handover" | "backup.recorded" | "erasure.requested"
        | "recovery.recorded" => {
            crate::codec::facts::maintenance::decode(kind, &facts(c, seq)?, &mut |field| {
                stored_text(c, seq, field)
            })?
        }
        "legacy.retained" | "alias.imported" => crate::import::decode(c, seq, kind)?,
        "process.registered" | "process.transition" => process::body(c, seq, kind, scope)?,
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
        "session.turn" | "capture.source" | "capture.progress" => {
            capture::decode(c, seq, kind, scope)?
        }
        _ => other_body(c, seq, kind, scope)?,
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

// Identity-bearing fields must still pass through the store registry, in
// declaration order. In particular, missing and null are not interchangeable.
struct Row<'a> {
    c: &'a Connection,
    scope: &'a Scope,
    seq: i64,
    value: Value,
}

impl Row<'_> {
    fn project(&self, key: &str) -> StoreResult<se_types::ProjectId> {
        decode_project(self.c, field(&self.value, key)?)
    }

    fn optional_project(&self, key: &str) -> StoreResult<Option<se_types::ProjectId>> {
        field::<Option<String>>(&self.value, key)?
            .map(|text| decode_project(self.c, text))
            .transpose()
    }

    fn actor(&self, key: &str) -> StoreResult<Actor> {
        actor_value(
            self.c,
            &field(&self.value, key)?,
            &scope_key(self.c, self.scope, false)?,
        )
    }

    fn optional_actor(&self, key: &str) -> StoreResult<Option<Actor>> {
        self.value
            .get(key)
            .filter(|value| !value.is_null())
            .map(|value| actor_value(self.c, value, &scope_key(self.c, self.scope, false)?))
            .transpose()
    }

    fn agent(&self, key: &str) -> StoreResult<se_types::AgentId> {
        decode_agent(
            self.c,
            field(&self.value, key)?,
            &scope_key(self.c, self.scope, false)?,
        )
    }

    fn session(&self, key: &str) -> StoreResult<se_types::SessionId> {
        decode_session(self.c, self.scope, field(&self.value, key)?)
    }

    fn optional_session(&self, key: &str) -> StoreResult<Option<se_types::SessionId>> {
        field::<Option<String>>(&self.value, key)?
            .map(|text| decode_session(self.c, self.scope, text))
            .transpose()
    }

    fn grant(&self, key: &str) -> StoreResult<GrantKey> {
        #[derive(serde::Deserialize)]
        enum StoredGrantKey {
            AgentCanCreate(String),
        }
        let StoredGrantKey::AgentCanCreate(agent) = field(&self.value, key)?;
        Ok(GrantKey::AgentCanCreate(decode_agent(
            self.c,
            agent,
            &scope_key(self.c, self.scope, false)?,
        )?))
    }
}

macro_rules! read_field {
    ($row:ident, $key:ident) => {
        field(&$row.value, stringify!($key))?
    };
    ($row:ident, $key:ident, $reader:ident) => {
        $row.$reader(stringify!($key))?
    };
}

macro_rules! define_decoder {
    (
        $( $kind:literal => $variant:ident { $( $field:ident $(: $reader:ident)? ),+ } )*
        typed { $($typed:tt)* }
    ) => {
        fn other_body(
            c: &Connection,
            seq: i64,
            kind: &str,
            scope: &Scope,
        ) -> StoreResult<EventBody<StoredText>> {
            let row = Row { c, scope, seq, value: facts(c, seq)? };
            Ok(match kind {
                $( $kind => EventBody::$variant {
                    $( $field: read_field!(row, $field $(, $reader)?), )+
                }, )*
                "principal.registered" => row.principal_registered()?,
                "principal.renamed" => row.principal_renamed()?,
                "credential.revoked" => row.credential_revoked()?,
                "cursor.recorded" => row.cursor_recorded()?,
                "effect.requested" => row.effect_requested()?,
                "effect.offered" => row.effect_offered()?,
                _ => return Err(fail(
                    StoreErrorCode::Unreadable,
                    format!("unsupported stored event kind {kind}"),
                )),
            })
        }
    };
}

super::event_kinds::aux_codec!(define_decoder);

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

impl Row<'_> {
    fn optional<T: serde::de::DeserializeOwned>(&self, key: &str) -> StoreResult<Option<T>> {
        self.value
            .get(key)
            .filter(|value| !value.is_null())
            .map(|value| serde_json::from_value(value.clone()).map_err(invalid))
            .transpose()
    }

    fn principal_registered(&self) -> StoreResult<EventBody<StoredText>> {
        let mut ephemeral = self.optional::<EphemeralSpec>("ephemeral")?;
        if let Some(spec) = &mut ephemeral {
            spec.worktree = self.optional("ephemeral_worktree")?;
            spec.idle_ttl = self.optional("ephemeral_idle")?.unwrap_or_default();
        }
        Ok(EventBody::PrincipalRegistered {
            principal: self.actor("principal")?,
            kind: field(&self.value, "kind")?,
            owner: field(&self.value, "owner")?,
            created_by: self.optional_actor("created_by")?,
            name: field(&self.value, "name")?,
            role: field(&self.value, "role")?,
            ephemeral,
            expected: field(&self.value, "expected")?,
        })
    }

    fn principal_renamed(&self) -> StoreResult<EventBody<StoredText>> {
        let role = self.optional("role")?;
        Ok(EventBody::PrincipalRenamed {
            principal: self.actor("principal")?,
            name: field(&self.value, "name")?,
            role,
            expected: field(&self.value, "expected")?,
        })
    }

    fn credential_revoked(&self) -> StoreResult<EventBody<StoredText>> {
        Ok(EventBody::CredentialRevoked {
            credential: field(&self.value, "credential")?,
            expected: field(&self.value, "expected")?,
            reason: stored_text(self.c, self.seq, "reason")?,
        })
    }

    fn cursor_recorded(&self) -> StoreResult<EventBody<StoredText>> {
        Ok(EventBody::CursorRecorded {
            cursor: Box::new(crate::codec::facts::cursor::decode(
                self.value
                    .get("cursor")
                    .ok_or_else(|| invalid("stored cursor record missing"))?,
            )?),
        })
    }

    fn effect_requested(&self) -> StoreResult<EventBody<StoredText>> {
        let intent: EffectIntent = field(&self.value, "intent")?;
        if let EffectIntent::MailNotice(notice) = &intent {
            notice.validate().map_err(|error| {
                fail(
                    StoreErrorCode::Unreadable,
                    format!("stored mail notice: {}", error.cause),
                )
            })?;
        }
        Ok(EventBody::EffectRequested {
            principal: self.optional_actor("principal")?,
            effect: field(&self.value, "effect")?,
            kind: field(&self.value, "kind")?,
            intent,
            cause: field(&self.value, "cause")?,
            request_key: field(&self.value, "request_key")?,
        })
    }

    fn effect_offered(&self) -> StoreResult<EventBody<StoredText>> {
        let evidence: crate::mail::OfferEvidence = field(&self.value, "evidence")?;
        if let crate::mail::OfferEvidence::Observed(observation) = &evidence {
            observation.validate().map_err(|error| {
                fail(
                    StoreErrorCode::Unreadable,
                    format!("stored Bell offer observation: {}", error.cause),
                )
            })?;
        }
        Ok(EventBody::EffectOffered {
            effect: field(&self.value, "effect")?,
            principal: self.actor("principal")?,
            attempt: field(&self.value, "attempt")?,
            evidence,
        })
    }
}
