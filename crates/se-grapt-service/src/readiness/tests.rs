use super::*;
use serde_json::json;

type Check = std::result::Result<(), Box<dyn std::error::Error>>;

fn status() -> Value {
    serde_json::from_str(
        r#"{"schema":"grapt.cli.service-status.v1","outcome":"ready","serviceSlot":"slot-a","serviceInstance":"instance-b","environment":"test","registrationVersion":"version-c","endpoint":"http://127.0.0.1:12345","generation":5,"pid":43}"#,
    )
    .unwrap_or_else(|e| panic!("fixture status: {e}"))
}

fn registration(prefix: &str) -> Vec<u8> {
    format!(
        "{prefix}-service/registration/1\nslot=slot-a\ninstance=instance-b\nenvironment=test\ngeneration=5\npid=43\nendpoint=http://127.0.0.1:12345\nversion=version-c\nregistered_at=2025-01-01T00:00:00Z\n"
    ).into_bytes()
}

fn identity() -> ServiceIdentity {
    ServiceIdentity {
        incarnation: "incarnation".into(),
        service_instance: "instance-b".into(),
        generation: 5,
        registration_version: "version-c".into(),
    }
}

#[test]
fn authenticated_status_joins_to_both_registration_spellings() -> Check {
    let status = Registration(status());
    for prefix in ["grapt", "secode"] {
        status.require_bytes(&registration(prefix))?;
    }
    status.require_same(&identity())?;
    Ok(())
}

#[test]
fn status_registration_join_checks_every_coordinate_and_numeric_type() {
    let original = status();
    let bytes = registration("grapt");
    for (key, changed) in [
        ("serviceSlot", json!("other")),
        ("serviceInstance", json!("other")),
        ("environment", json!("other")),
        ("registrationVersion", json!("other")),
        ("endpoint", json!("http://127.0.0.1:12346")),
        ("generation", json!(6)),
        ("generation", json!("5")),
        ("generation", json!(-1)),
        ("pid", json!(44)),
        ("pid", json!("43")),
        ("pid", json!(null)),
    ] {
        let mut modified = original.clone();
        modified[key] = changed;
        assert!(
            Registration(modified).require_bytes(&bytes).is_err(),
            "{key}"
        );
    }
}

#[test]
fn original_service_identity_survives_status_refresh_only_while_coordinates_match() {
    let original = identity();
    for (key, changed) in [
        ("serviceInstance", json!("replacement")),
        ("generation", json!(6)),
        ("registrationVersion", json!("replaced")),
    ] {
        let mut refreshed = status();
        refreshed[key] = changed;
        assert!(
            Registration(refreshed).require_same(&original).is_err(),
            "{key}"
        );
    }
}
