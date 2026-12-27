use se_harness::grapt_process::{
    CanonicalMessage, CaptureRow, NoticeBinding, NoticeStatus, ServiceIdentity, registration_fields,
};

type Check = Result<(), Box<dyn std::error::Error>>;

#[cfg(unix)]
mod receipt {
    use super::*;
    use se_grapt_service::ready;
    use se_harness::grapt_process::service_registration;
    use serde_json::json;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Profile(PathBuf);

    impl Profile {
        fn new() -> std::io::Result<Self> {
            let path = fs::canonicalize(std::env::temp_dir())?.join(format!(
                "se-grapt-profile-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for Profile {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                eprintln!("failed to clean Grapt fixture: {error}");
            }
        }
    }

    #[test]
    fn readiness_and_registration_accept_current_and_legacy_names() -> Check {
        let profile = Profile::new()?;
        let receipt = profile.0.join("serve-ready.json");
        let record = profile.0.join("registration");
        assert!(ready(&profile.0)?.is_none());
        assert!(service_registration(&profile.0)?.is_none());
        for prefix in ["grapt", "secode"] {
            let value = json!({
                "schema": format!("{prefix}.product.ready.v2"),
                "operation": "serve",
                "observed_endpoint": "http://127.0.0.1:12345",
            });
            fs::write(&receipt, serde_json::to_vec(&value)?)?;
            let bytes = registration(prefix);
            fs::write(&record, &bytes)?;
            assert_eq!(ready(&profile.0)?, Some(value));
            assert_eq!(service_registration(&profile.0)?, Some(bytes));
        }
        Ok(())
    }

    #[test]
    fn readiness_refuses_bad_schema_wrong_operation_and_torn_json() -> Check {
        let profile = Profile::new()?;
        let receipt = profile.0.join("serve-ready.json");
        for value in [
            json!(null),
            json!({"schema": 2, "operation": "serve"}),
            json!({"schema": "other.product.ready.v2", "operation": "serve"}),
            json!({"schema": "grapt.product.ready.v1", "operation": "serve"}),
            json!({"schema": "grapt.product.ready.v2", "operation": "stop"}),
            json!({"schema": "secode.product.ready.v2"}),
        ] {
            let bytes = serde_json::to_vec(&value)?;
            fs::write(&receipt, &bytes)?;
            assert!(ready(&profile.0).is_err(), "{value}");
            assert_eq!(fs::read(&receipt)?, bytes);
        }
        fs::write(&receipt, b"{\"schema\":")?;
        assert!(ready(&profile.0).is_err());
        Ok(())
    }

    #[test]
    fn readiness_accepts_exact_ceiling_and_refuses_one_extra_byte() -> Check {
        let profile = Profile::new()?;
        let receipt = profile.0.join("serve-ready.json");
        let value = json!({"schema": "grapt.product.ready.v2", "operation": "serve"});
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.resize(65536, b' ');
        fs::write(&receipt, &bytes)?;
        assert_eq!(ready(&profile.0)?, Some(value));

        bytes.push(b' ');
        fs::write(&receipt, &bytes)?;
        let error = ready(&profile.0)
            .err()
            .ok_or("oversized receipt was accepted")?;
        assert!(error.to_string().contains("64 KiB"));
        assert_eq!(fs::read(&receipt)?, bytes);
        Ok(())
    }

    #[test]
    fn receipt_custody_refuses_symbolic_links_without_touching_target() -> Check {
        let profile = Profile::new()?;
        let target = profile.0.join("unrelated");
        fs::write(&target, b"keep these bytes")?;
        for name in ["registration", "serve-ready.json"] {
            let link = profile.0.join(name);
            symlink(&target, &link)?;
            assert!(fs::symlink_metadata(&link)?.is_symlink());
        }
        assert!(ready(&profile.0).is_err());
        assert!(service_registration(&profile.0).is_err());
        assert_eq!(fs::read(&target)?, b"keep these bytes");
        Ok(())
    }

    #[test]
    fn malformed_registration_remains_unreadable_after_ready_is_removed() -> Check {
        let profile = Profile::new()?;
        let receipt = profile.0.join("serve-ready.json");
        let record = profile.0.join("registration");
        fs::write(
            &receipt,
            b"{\"schema\":\"grapt.product.ready.v2\",\"operation\":\"serve\"}",
        )?;
        fs::write(&record, b"grapt-service/registration/1\nslot=fixture\n")?;
        assert!(ready(&profile.0)?.is_some());
        fs::remove_file(&receipt)?;
        assert!(ready(&profile.0)?.is_none());
        assert!(service_registration(&profile.0).is_err());
        assert!(record.is_file());
        Ok(())
    }
}

fn registration(prefix: &str) -> Vec<u8> {
    format!(
        "{prefix}-service/registration/1\nslot=fixture\ninstance=runtime\nenvironment=test\ngeneration=7\npid=43\nendpoint=http://127.0.0.1:12345\nversion=one\nregistered_at=2025-01-01T00:00:00Z\n"
    ).into_bytes()
}

#[test]
fn registration_requires_complete_canonical_records() -> Check {
    let canonical = String::from_utf8(registration("grapt"))?;
    for value in [
        canonical.trim_end().to_string(),
        canonical.replace("slot=fixture", "slot="),
        canonical.replace("slot=fixture", "slot=a=b"),
        canonical.replace("slot=fixture", "slot=a\rb"),
        canonical.replace("slot=fixture", &format!("slot={}", "x".repeat(1025))),
        canonical.replace(
            "slot=fixture\ninstance=runtime",
            "instance=runtime\nslot=fixture",
        ),
        canonical.replace("instance=runtime", "slot=duplicate"),
        canonical.replace("grapt-service/", "other-service/"),
        canonical.replace("pid=43", "pid"),
        canonical.clone() + "extra=value\n",
    ] {
        assert!(registration_fields(value.as_bytes()).is_err());
    }
    assert!(registration_fields(&[0xff]).is_err());

    let parsed = registration_fields(canonical.as_bytes())?;
    assert_eq!(parsed.len(), 8);
    assert_eq!(parsed.get("pid"), Some(&"43"));
    assert_eq!(parsed.get("version"), Some(&"one"));
    assert_eq!(parsed.get("endpoint"), Some(&"http://127.0.0.1:12345"));
    Ok(())
}

fn held() -> NoticeBinding {
    NoticeBinding {
        service: ServiceIdentity {
            incarnation: "incarnation".into(),
            service_instance: "instance".into(),
            generation: 1,
            registration_version: "version".into(),
        },
        session_id: "session".into(),
        target_id: Some("target".into()),
        binding: Some("ab".repeat(32)),
        hold_id: Some("hold".into()),
        status: NoticeStatus::Held,
    }
}

#[test]
fn retirement_release_requires_the_original_service_and_session() -> Check {
    let original = held();
    original.require_held()?;
    let mut released = original.clone();
    released.status = NoticeStatus::Ready;
    released.hold_id = None;
    released.require_released(&original)?;

    let mut different = released.clone();
    different.session_id = "other".into();
    assert!(different.require_released(&original).is_err());
    different = released.clone();
    different.service.generation += 1;
    assert!(different.require_released(&original).is_err());
    different = released;
    different.hold_id = Some("still-held".into());
    assert!(different.require_released(&original).is_err());
    Ok(())
}

/// Only a finished compaction took memory away, and only the service's own
/// summary can be read. What an earlier version saved is still recognised.
#[test]
fn a_finished_compaction_keeps_the_summary_grapt_wrote() -> Check {
    let read = |status: &str,
                summary: &str|
     -> Result<CanonicalMessage, Box<dyn std::error::Error>> {
        let row = serde_json::json!({
            "type": "compaction", "id": "msg_1", "status": status, "summary": summary, "recent": "",
        });
        match CaptureRow::read(&row, 7)? {
            CaptureRow::Ready(message) => Ok(message),
            CaptureRow::Pending { kind } => Err(format!("{kind} is pending").into()),
        }
    };
    let decode = |text: &se_types::Body| se_core::ops::transcript::Record::decode(text.as_str());
    let written = read(
        "completed",
        "[Compacted with Grapt summary.]\n## Next Action\nShip",
    )?;
    let record = decode(&written.text)?;
    assert!(record.is_compaction());
    assert_eq!(record.message.as_deref(), Some("## Next Action\nShip"));
    assert_eq!(written.vendor, "se.notice.v1/compact/msg_1");
    let (text, vendor) = written.earlier.ok_or("no earlier identity")?;
    assert_eq!(vendor, "se.notice.v1/secode/msg_1");
    assert_eq!(decode(&text)?.message, None);

    for opaque in [
        "[Compacted by the provider: 1 opaque item(s).]",
        "[Compacted by the provider: 1 opaque item(s).]\n",
    ] {
        assert_eq!(decode(&read("completed", opaque)?.text)?.message, None);
    }
    let failed = read("failed", "")?;
    assert!(!decode(&failed.text)?.is_compaction() && failed.earlier.is_none());
    Ok(())
}
