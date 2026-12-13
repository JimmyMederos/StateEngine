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
