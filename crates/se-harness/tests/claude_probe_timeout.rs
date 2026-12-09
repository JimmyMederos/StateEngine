//! A Claude probe that outlasts its deadline is a retryable deadline, not a
//! usage error that tells the owner to correct a value they never gave.
#![cfg(all(feature = "listener", unix))]
use std::{os::unix::fs::PermissionsExt, time::Duration};

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_slow_version_probe_reports_a_retryable_deadline() -> Check {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let home = std::env::temp_dir().join(format!("se-claude-probe-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&home)?;
    let claude = home.join("claude");
    std::fs::write(&claude, "#!/bin/sh\nexec sleep 30\n")?;
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755))?;
    let probed = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(se_harness::probe_claude_version(
            &claude,
            Duration::from_millis(500),
        ));
    std::fs::remove_dir_all(&home)?;
    let error = probed.err().ok_or("a sleeping probe answered")?;
    assert!(
        matches!(error.body.detail(), se_types::Detail::DeadlineExceeded(_))
            && matches!(error.body.retry(), se_types::Retry::After(_)),
        "{error:?}"
    );
    Ok(())
}
