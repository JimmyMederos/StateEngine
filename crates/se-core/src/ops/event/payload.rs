//! Explicit public projections: never serialize native custody, credential
//! verifiers, private runtime nonces or the raw storage event envelope.
use super::*;
use se_store::StoredText;
use se_types::{Detail, SeError, details};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn text(value: &StoredText) -> Result<Value> {
    // The owner forgot this body: the event stays, its text does not.
    let StoredText::Present(value) = value else {
        return Ok(json!({"text":null,"erased":true,"complete":false}));
    };
    let hash: String = se_types::hex_lower(&Sha256::digest(value.as_bytes()));
    Ok(json!({"text":value,"bytes":value.len(),"sha256":hash,"complete":true}))
}
/// The managed or external session that made this fact, which the store
/// recorded with the event; the Owner's own commands have none.
fn created_in(event: &StoredEvent, mut body: Value) -> Value {
    if let Some(session) = &event.header.session {
        body["creator_session_id"] = json!(session);
    }
    body
}
/// Published prose is one JSON document; after forget only its absence remains.
fn published_prose(body: Option<&StoredText>) -> Result<Value> {
    Ok(match body {
        None => Value::Null,
        Some(StoredText::Present(doc)) => {
            let mut prose: Value = serde_json::from_str(doc)
                .map_err(|e| scope::unreadable("published turn prose", &e.to_string()))?;
            prose["erased"] = Value::Bool(false);
            prose
        }
        Some(_) => json!({"text": null, "erased": true}),
    })
}
fn published_turn<R: Snapshot>(
    read: &mut R,
    turn: &se_store::published_turn::PublishedTurn,
    body: Option<&StoredText>,
) -> Result<Value> {
    let role = match turn.role {
        se_store::Role::User => "user",
        se_store::Role::Assistant => "assistant",
        se_store::Role::Tool => "tool",
        se_store::Role::System => {
            return Err(scope::unreadable(
                "published turn role",
                "a user, assistant or tool turn",
            ));
        }
    };
    Ok(json!({
        "agent": receipt::named_agent(read, &turn.agent)?,
        "session_id": turn.session,
        "conversation_id": turn.conversation,
        "harness": turn.harness,
        "model": {"provider": turn.model_provider, "model": turn.model},
        "vendor_turn_id": turn.vendor_turn,
        "occurred_at": receipt::timestamp(turn.occurred_at_us)?,
        "role": role,
        "body_omitted_bytes": turn.body_omitted_bytes,
        "content_sha256": turn.content_sha256.map(|d| se_types::hex_lower(&d)),
        "content_verified": turn.content_verified,
        "usage": turn.usage,
        "diff": turn.diff,
        "nesting": turn.nesting,
        "prose": published_prose(body)?,
    }))
}
pub(super) fn public<R: Snapshot>(
    event: &StoredEvent,
    read: &mut R,
) -> Result<(&'static str, Value)> {
    use EventBody::*;
    Ok(match &event.body {
        AssignmentOpened { assignment, assignee, captain, floor_event, .. } => ("assignment.opened", json!({"assignment":assignment,"assignee":assignee,"captain":captain.as_ref().map(|actor| crate::ops::captain::actor_ref(read, actor)).transpose()?,"floor_event":floor_event,"revision":event.revision.value})),
        AssignmentTransitioned { assignment, action, captain, floor_event, .. } => ("assignment.transitioned", json!({"assignment":assignment,"action":action,"captain":captain.as_ref().map(|actor| crate::ops::captain::actor_ref(read, actor)).transpose()?,"floor_event":floor_event,"revision":event.revision.value})),
        ProjectCaptainChanged { captain, .. } => ("project.captain_changed", json!({"captain": captain.as_ref().map(|actor| crate::ops::captain::actor_ref(read, actor)).transpose()?, "revision": event.revision.value})),
        ChannelRecorded{change}=>("channel.recorded",json!({"change":change})),
        MessageSent { message, recipient, kind, body, refs, reply_to, quiet } => ("message.sent", created_in(event, json!({"message_id":message,"to":receipt::actor_ref(read,recipient)?,"kind":kind,"body":text(body)?,"refs":refs,"reply_to":reply_to,"quiet":quiet}))),
        WorkMessageSent {message,work,kind,body,refs,reply_to,quiet}=>("message.work_sent",created_in(event,json!({"message_id":message,"to":receipt::floor_ref(),"work":work,"kind":kind,"body":text(body)?,"refs":refs,"reply_to":reply_to,"quiet":quiet}))),
        MessageRead{message,recipient}=>("message.read",json!({"message_id":message,"recipient":receipt::actor_ref(read,recipient)?})),
        MessageDismissed{message,recipient}=>("message.dismissed",json!({"message_id":message,"recipient":receipt::actor_ref(read,recipient)?})),
        MessageDelivered{message,recipient,evidence}=>("message.delivered",json!({"message_id":message,"recipient":receipt::actor_ref(read,recipient)?,"evidence":evidence})),
        MessageSuperseded{message,replacement,..}=>("message.superseded",json!({"message_id":message,"replacement":replacement})),
        SessionTurnPublished { turn, body } => ("session.turn_published", published_turn(read, turn, body.as_ref())?),
        WorkingStateSet { agent, text: body, .. } => ("working_state.set", json!({"agent":receipt::named_agent(read,agent)?,"body":text(body)?,"revision":event.revision.value})),
        PrincipalRegistered { principal, name, role, ephemeral, .. } => {
            let mut body = json!({"principal":receipt::actor_ref(read,principal)?,"name":name,"role":role});
            if let Some(ephemeral) = ephemeral {
                body["ephemeral"] = json!(ephemeral);
            }
            ("principal.registered", created_in(event, body))
        }
        PrincipalRenamed { principal, name, .. } => ("principal.renamed", json!({"principal":receipt::actor_ref(read,principal)?,"name":name})),
        PrincipalRoleUpdated { principal, name, role, .. } => ("principal.role_updated", json!({"principal":receipt::actor_ref(read,principal)?,"name":name,"role":role})),
        AgentRetired { agent, reason, final_session } => ("agent.retired", json!({"agent":receipt::named_agent(read,agent)?,"reason":reason,"final_session":final_session})),
        AgentMoved { agent, to, .. } => ("agent.moved", json!({"agent":receipt::named_agent(read,agent)?,"to":to})),
        ProfileSaved { agent, profile, .. } => ("profile.saved", json!({"agent":receipt::named_agent(read,agent)?,"profile":profile})),
        GrantRecorded { principal, key, active, .. } => ("grant.recorded", json!({"principal":receipt::actor_ref(read,principal)?,"key":key,"active":active})),
        DecisionProposed { decision, key, statement, rationale, prior, .. } => ("decision.proposed", json!({"decision_id":decision,"key":key,"statement":text(statement)?,"rationale":rationale.as_ref().map(text).transpose()?,"prior":prior})),
        DecisionRatified { decision, approval, .. } => ("decision.ratified", json!({"decision_id":decision,"approval":approval})),
        DecisionRejected { decision, reason, .. } => ("decision.rejected", json!({"decision_id":decision,"reason":text(reason)?})),
        DecisionRetracted { decision, reason, .. } => ("decision.retracted", json!({"decision_id":decision,"reason":text(reason)?})),
        DecisionSuperseded { prior, replacement, approval, .. } => ("decision.superseded", json!({"prior":prior,"replacement":replacement,"approval":approval})),
        SessionTurn { session, role: se_store::Role::System, vendor_ref, text: StoredText::Present(body), evidence, .. }
            if vendor_ref.starts_with(se_store::TRANSCRIPT_EVENT_PREFIX) => {
                let record = crate::ops::transcript::Record::decode(body)?;
                record.validate_evidence(evidence)?;
                ("transcript.event", json!({"session_id":session,"metadata":record}))
            }
        SessionTurn { session, provider, vendor_ref, role, text: body, evidence, .. } => {
            let source = match (event.header.door, provider, evidence.path.as_ref()) {
                (se_store::Door::Hook, _, _) => "hook",
                // A turn that came in an agent bundle names no file here.
                (se_store::Door::Import, _, None) => "agent-import",
                (se_store::Door::Import, _, Some(_)) => "node-import",
                (se_store::Door::Host, se_store::Provider::Grapt, None) => "app-server",
                _ => return Err(scope::unreadable("turn provenance", "this adapter cannot infer a capture source from an unlabelled legacy door")),
            };
            let record = scope::require_present(read.session(session.clone()).map_err(|e| store_error(&e))?, "turn's original session metadata", "Restore access to the turn's original session metadata, then reread the same event ID; preserve the recorded session identity.")?;
            let native = record.original.as_deref().unwrap_or(&record.current);
            let SessionPrepared { session: original, provider: original_provider, .. } = &native.body else {
                return Err(scope::unreadable("turn session provenance", "original prepared session metadata is unavailable"));
            };
            if original != session || original_provider != provider {
                return Err(scope::unreadable("turn session provenance", "session or provider differs from the committed turn"));
            }
            let reference = match crate::ops::session_reference::read(read, &record)? {
                Read::Absent { .. } if native.header.door == se_store::Door::Import => None,
                other => Some(scope::require_present(other, "turn provider reference", "Restore the original actual provider binding.")?),
            };
            let native_ref = reference.as_ref().map(|reference| reference.as_str());
            let provider = provider.id();
            let role = match role {
                se_store::Role::User => "user", se_store::Role::Assistant => "assistant",
                _ => return Err(scope::unreadable("turn role", "the public capture family requires an actual user or assistant turn")),
            };
            ("session.turn", json!({"session_id":session,"turn_id":if vendor_ref.is_empty() {None} else {Some(vendor_ref)},"provider":provider,"provider_session":native_ref,"role":role,"source":source,"occurred_at":receipt::timestamp(event.header.occurred_at_us)?,"body":text(body)?}))
        }
        CaptureVerified { source, session, offset } => ("capture.verified", json!({"source":source,"session_id":session,"offset":offset})),
        CaptureSuppressed { session, count, reason, .. } => ("capture.suppressed", json!({"session_id":session,"count":count,"reason":reason})),
        LegacyRetained{family,legacy_id,bytes,retained_from,..} => {
            let body=bytes.as_ref().map(|content|String::from_utf8(content.bytes.clone()).map_err(|e|scope::unreadable("retained user history",&e.to_string()))).transpose()?;
            ("legacy.retained",json!({"family":family,"legacy_id":legacy_id,"retained_from":retained_from,"body":body.as_ref().map(|body|text(&StoredText::Present(body.clone()))).transpose()?}))
        }
        AliasImported{alias,principal,source,..}=>("alias.imported",json!({"alias":alias,"principal":receipt::actor_ref(read,principal)?,"source":source})),
        ImportStarted{format,policy_version,..}=>("import.started",json!({"format":format,"policy_version":policy_version})),
        ImportProgress{checkpoint,counts}=>("import.progress",json!({"family":checkpoint.family,"source_rows":checkpoint.row_offset,"counts":counts})),
        ImportFinished{counts,complete,..}=>("import.finished",json!({"complete":complete,"counts":counts})),
        ImportUnreadable{family,code,evidence,..}=>("import.unreadable",json!({"family":family,"reason":code,"source_range":evidence})),
        ProjectMoved { name, from, to, head, branch, .. } => {
            let local = |root: &se_store::Root| {
                root.path.to_local().map(|p| p.display().to_string()).map_err(|e| {
                    SeError::new(Detail::SourceUnreadable(details::SourceUnreadable {
                        subject: "project move payload".into(),
                        reason: e.to_string(),
                        next_step: "Check the recorded project root paths.".into(),
                    }))
                })
            };
            ("project.moved", json!({"name":name,"from":from.iter().map(local).collect::<se_types::Result<Vec<_>>>()?,"to":local(to)?,"head":head,"branch":branch}))
        }
        // Later-wave event families require their own complete public projection;
        // they cannot expose raw native/credential fields as a shortcut.
        _ => return Err(SeError::new(Detail::FeatureUnavailable(details::FeatureUnavailable {
            subject:"event payload family".into(),
            reason:"This stored event family has no public payload projection in this build.".into(),
            next_step:"Use the supported operation-specific read without exporting private storage fields.".into(),
        }))),
    })
}
