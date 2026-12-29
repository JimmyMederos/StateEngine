use se_types::{Detail, ErrorBody, RenderCx, SeError, details};

#[test]
fn capability_invalid_distinguishes_presented_credentials_from_authority()
-> Result<(), Box<dyn std::error::Error>> {
    let credential = ErrorBody::new(Detail::CapabilityInvalid(details::CapabilityInvalid {
        subject: "presented".into(),
        reason: "expired".into(),
        next_step: "Relaunch the agent.".into(),
    }));
    assert_eq!(
        credential.message(),
        "Session credential presented: expired"
    );

    let delegation = ErrorBody::new(Detail::CapabilityInvalid(details::CapabilityInvalid {
        subject: "delegation".into(),
        reason: "depth limit is 2".into(),
        next_step: "Return your result.".into(),
    }));
    assert_eq!(
        delegation.message(),
        "Not authorized (delegation): depth limit is 2"
    );

    let usage = SeError::invalid("--limit", "a positive integer");
    let remedy = usage.body.remedy(&RenderCx::default())?;
    assert!(
        !remedy.text.contains("correct the value"),
        "{}",
        remedy.text
    );
    assert!(remedy.text.contains("--limit"), "{}", remedy.text);
    Ok(())
}

fn peer_detail() -> Detail {
    Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: "the socket".into(),
        reason: "peer says \u{1b}[31mbad".into(),
        next_step: "reconnect \u{1b}[1mnow".into(),
    })
}

#[test]
fn old_wire_body_deserializes_without_far_flag() -> Result<(), Box<dyn std::error::Error>> {
    let wire =
        r#"{"code":"listener-unavailable","detail":{"subject":"s","reason":"r","next_step":"n"}}"#;
    let body: ErrorBody = serde_json::from_str(wire)?;
    assert!(!body.far());
    let out = serde_json::to_value(&body)?;
    assert!(
        out.get("far").is_none(),
        "absent flag must not be re-emitted: {out}"
    );
    Ok(())
}

#[test]
fn far_origin_survives_a_wire_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let body = ErrorBody::new(peer_detail()).with_far_origin();
    let out = serde_json::to_value(&body)?;
    assert_eq!(out["far"], true);
    let back: ErrorBody = serde_json::from_value(out)?;
    assert!(back.far());
    assert_eq!(back.message(), body.message());
    Ok(())
}

#[test]
fn error_envelope_serializes_committed_and_defaults_older_envelopes_to_unknown()
-> Result<(), Box<dyn std::error::Error>> {
    use se_types::{ErrorCommitted, ErrorEnvelope, EventId};

    let no_env = ErrorEnvelope::new(
        SeError::invalid("--limit", "a positive integer").into_body(),
        &RenderCx::default(),
    )?;
    assert_eq!(no_env.committed, ErrorCommitted::No);
    let no_json = serde_json::to_value(&no_env)?;
    assert_eq!(no_json["committed"], "no");
    let no_back: ErrorEnvelope = serde_json::from_value(no_json)?;
    assert_eq!(no_back.committed, ErrorCommitted::No);

    let event = EventId::from_parts(1, [7; 10])?;
    let yes_env = ErrorEnvelope::new(
        ErrorBody::new(Detail::CommittedResponseUnavailable(
            details::CommittedResponseUnavailable {
                operation: "message.send".into(),
                key: Some("k1".into()),
                natural_events: Box::new([]),
                committed_events: Box::new([event]),
                reason: "stream closed".into(),
            },
        )),
        &RenderCx::default(),
    )?;
    assert_eq!(yes_env.committed, ErrorCommitted::Yes);
    let yes_json = serde_json::to_value(&yes_env)?;
    assert_eq!(yes_json["committed"], "yes");
    let yes_back: ErrorEnvelope = serde_json::from_value(yes_json)?;
    assert_eq!(yes_back.committed, ErrorCommitted::Yes);

    let unknown_env = ErrorEnvelope::new(
        ErrorBody::new(Detail::CommitOutcomeUnknown(
            details::CommitOutcomeUnknown {
                operation: "message.send".into(),
                key: Some("k2".into()),
                natural_events: vec![],
            },
        )),
        &RenderCx::default(),
    )?;
    assert_eq!(unknown_env.committed, ErrorCommitted::Unknown);
    let unknown_json = serde_json::to_value(&unknown_env)?;
    assert_eq!(unknown_json["committed"], "unknown");

    // Older se.error/v1 payloads without `committed` deserialize safely as `unknown`.
    let mut legacy = serde_json::to_value(&no_env)?;
    legacy
        .as_object_mut()
        .ok_or("error envelope must serialize as object")?
        .remove("committed");
    let decoded_legacy: ErrorEnvelope = serde_json::from_value(legacy)?;
    assert_eq!(decoded_legacy.committed, ErrorCommitted::Unknown);
    assert_eq!(decoded_legacy.body().committed(), ErrorCommitted::Unknown);
    let legacy_err = SeError::from(decoded_legacy.body().clone());
    assert_eq!(legacy_err.committed(), ErrorCommitted::Unknown);
    let rewrapped = ErrorEnvelope::new(legacy_err.into_body(), &RenderCx::default())?;
    assert_eq!(rewrapped.committed, ErrorCommitted::Unknown);
    assert_eq!(serde_json::to_value(&rewrapped)?["committed"], "unknown");

    Ok(())
}

#[test]
fn error_committed_override_and_catalog_honesty() -> Result<(), Box<dyn std::error::Error>> {
    use se_types::{Code, ErrorCommitted, ErrorEnvelope};

    // Post-commit override on a normally-pre-commit code survives wire round-trip.
    let post_commit =
        SeError::invalid("provider MCP", "valid config").with_committed(ErrorCommitted::Yes);
    let post_env = ErrorEnvelope::new(post_commit.into_body(), &RenderCx::default())?;
    assert_eq!(post_env.committed, ErrorCommitted::Yes);
    let post_json = serde_json::to_value(&post_env)?;
    assert_eq!(post_json["committed"], "yes");
    let post_back: ErrorEnvelope = serde_json::from_value(post_json)?;
    assert_eq!(post_back.committed, ErrorCommitted::Yes);
    assert_eq!(post_back.body().committed(), ErrorCommitted::Yes);
    assert_eq!(
        SeError::from(post_back.body().clone()).committed(),
        ErrorCommitted::Yes
    );

    // Honesty invariant spot checks across Yes, No, and Unknown categories.
    assert_eq!(
        Code::CommittedResponseUnavailable.committed(),
        ErrorCommitted::Yes
    );
    assert_eq!(Code::ForgetIncomplete.committed(), ErrorCommitted::Yes);
    assert_eq!(Code::UsageInvalidValue.committed(), ErrorCommitted::No);
    assert_eq!(Code::OwnerRequired.committed(), ErrorCommitted::No);
    assert_eq!(Code::RuntimeStartPending.committed(), ErrorCommitted::No);
    assert_eq!(Code::StoreMigrationRequired.committed(), ErrorCommitted::No);
    assert_eq!(Code::CaptureIncomplete.committed(), ErrorCommitted::Unknown);
    assert_eq!(
        Code::CommitOutcomeUnknown.committed(),
        ErrorCommitted::Unknown
    );
    assert_eq!(Code::DeadlineExceeded.committed(), ErrorCommitted::Unknown);
    assert_eq!(Code::IpcUnavailable.committed(), ErrorCommitted::Unknown);
    assert_eq!(Code::StoreBusy.committed(), ErrorCommitted::Unknown);
    assert_eq!(Code::StoreDiskFull.committed(), ErrorCommitted::Unknown);
    assert_eq!(Code::StateConflict.committed(), ErrorCommitted::Unknown);
    assert_eq!(Code::WindowUnavailable.committed(), ErrorCommitted::Unknown);
    assert_eq!(Code::Internal.committed(), ErrorCommitted::Unknown);
    assert_eq!(Code::Cancelled.committed(), ErrorCommitted::Unknown);
    Ok(())
}

#[test]
fn state_conflict_stop_conflict_round_trips_and_omits_when_absent()
-> Result<(), Box<dyn std::error::Error>> {
    use se_types::{ErrorCommitted, ErrorEnvelope, SessionId, StopConflict, StopConflictReason};

    let plain = ErrorEnvelope::new(
        ErrorBody::new(Detail::StateConflict(details::StateConflict {
            subject: "demo".into(),
            reason: "busy".into(),
            next_step: "retry".into(),
            stop_conflict: None,
        }))
        .with_committed(ErrorCommitted::No),
        &RenderCx::default(),
    )?;
    let plain_json = serde_json::to_value(&plain)?;
    assert!(
        plain_json["detail"].get("stop_conflict").is_none(),
        "absent stop_conflict must be omitted: {plain_json}"
    );
    let legacy_wire = r#"{
        "schema": "se.error/v1",
        "code": "state-conflict",
        "detail": { "subject": "demo", "reason": "busy", "next_step": "retry" },
        "class": "conflict",
        "exit": 1,
        "committed": "no",
        "message": "State conflict demo: busy",
        "remedy": { "text": "retry", "command": null }
    }"#;
    let decoded_legacy: ErrorEnvelope = serde_json::from_str(legacy_wire)?;
    assert_eq!(decoded_legacy.body().detail(), plain.body().detail());

    let session = SessionId::from_parts(1_700_000_000_000, [0x42; 10])?;
    let at_work = ErrorEnvelope::new(
        ErrorBody::new(Detail::StateConflict(details::StateConflict {
            subject: "agent.stop".into(),
            reason: format!("session {session} is at work: active turn in progress"),
            next_step: "Wait until idle.".into(),
            stop_conflict: Some(Box::new(StopConflict {
                reason: StopConflictReason::AtWork,
                session_id: Some(session.clone()),
            })),
        }))
        .with_committed(ErrorCommitted::No),
        &RenderCx::default(),
    )?;
    let wire = serde_json::to_value(&at_work)?;
    assert_eq!(wire["code"], "state-conflict");
    assert_eq!(wire["committed"], "no");
    assert_eq!(wire["detail"]["stop_conflict"]["reason"], "at_work");
    assert_eq!(
        wire["detail"]["stop_conflict"]["session_id"],
        session.as_str()
    );
    let back: ErrorEnvelope = serde_json::from_value(wire)?;
    assert_eq!(back.body().detail(), at_work.body().detail());
    assert_eq!(back.committed(), ErrorCommitted::No);

    let another = ErrorEnvelope::new(
        ErrorBody::new(Detail::StateConflict(details::StateConflict {
            subject: "agent.stop".into(),
            reason: "no recorded session".into(),
            next_step: "Inspect agent.".into(),
            stop_conflict: Some(Box::new(StopConflict {
                reason: StopConflictReason::AnotherSession,
                session_id: None,
            })),
        }))
        .with_committed(ErrorCommitted::No),
        &RenderCx::default(),
    )?;
    let another_json = serde_json::to_value(&another)?;
    assert_eq!(
        another_json["detail"]["stop_conflict"]["reason"],
        "another_session"
    );
    assert!(
        another_json["detail"]["stop_conflict"]
            .get("session_id")
            .is_none()
    );
    Ok(())
}
