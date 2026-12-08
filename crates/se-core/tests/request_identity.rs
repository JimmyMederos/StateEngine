//! Every keyed mutation carries its original key across IPC: the transport
//! identity and the closed DTO must agree, and a keyless transport is refused.
use se_core::ops::decode_operation;
use se_types::{AgentId, IdempotencyKey, ProjectId};
use serde_json::{Value, json};

type Check = Result<(), Box<dyn std::error::Error>>;

fn keyed_mutations() -> Result<Vec<(&'static str, Value)>, Box<dyn std::error::Error>> {
    let target = json!({
        "project": ProjectId::from_parts(1, [2; 10])?,
        "agent": AgentId::from_parts(1, [3; 10])?,
    });
    Ok(vec![
        (
            "remote.delegate",
            json!({"host":"box","request":{"target":target,"task":"review","idempotency_key":"k-1"}}),
        ),
        (
            "delegate.start",
            json!({"task":"review","idempotency_key":"k-1"}),
        ),
        (
            "delegate.cancel",
            json!({"agent":"tmp-helper-0123abcd","idempotency_key":"k-1"}),
        ),
        (
            "project.move",
            json!({"root":"/srv/repo","idempotency_key":"k-1"}),
        ),
    ])
}

#[test]
fn keyed_mutations_report_their_original_key() -> Check {
    let key = IdempotencyKey::new("k-1")?;
    for (name, arguments) in keyed_mutations()? {
        let operation = decode_operation(name, arguments.clone(), Some(&key))
            .map_err(|error| format!("{name}: {error}"))?;
        assert_eq!(operation.idempotency_key(), Some(&key), "{name}");
        assert!(
            decode_operation(name, arguments, None).is_err(),
            "{name} must refuse a transport that drops its key"
        );
    }
    Ok(())
}
