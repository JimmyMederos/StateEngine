use se_core::store_error::store_error;
use se_store::{StoreDetail, StoreError, StoreErrorCode as C};
use se_types::{Remedy, RenderCx, Retry};

#[test]
fn creator_control_refusal_omits_internal_store_debug_text()
-> Result<(), Box<dyn std::error::Error>> {
    let error = StoreError {
        code: C::CreatorControlRefused,
        cause: "this agent is 2 or more temporary levels below its root (depth limit is 2)".into(),
        detail: StoreDetail::None,
        remedy: Remedy {
            text: "Return your result to the parent agent instead of delegating further.".into(),
            command: None,
        },
        retry: Retry::Never,
    };
    let mapped = store_error(&error);
    let message = mapped.body.message();
    assert!(message.contains("depth limit is 2"), "{message}");
    assert!(!message.contains("CreatorControlRefused"), "{message}");
    assert!(!message.contains("Session credential"), "{message}");
    let remedy = mapped.body.remedy(&RenderCx::default())?;
    assert!(
        remedy.text.contains("Return your result"),
        "{}",
        remedy.text
    );
    Ok(())
}

#[test]
fn scope_mismatch_and_body_too_large_omit_internal_store_debug_text()
-> Result<(), Box<dyn std::error::Error>> {
    let scope = StoreError {
        code: C::ScopeMismatch,
        cause: "the request targets another project".into(),
        detail: StoreDetail::None,
        remedy: Remedy {
            text: "Select the matching project.".into(),
            command: None,
        },
        retry: Retry::Never,
    };
    let mapped_scope = store_error(&scope);
    assert_eq!(
        mapped_scope.body.message(),
        "Not authorized (project scope): the request targets another project"
    );

    let too_large = StoreError {
        code: C::BodyTooLarge,
        cause: "text is 9000 bytes; limit 8192".into(),
        detail: StoreDetail::None,
        remedy: Remedy {
            text: "Shorten or split the request payload.".into(),
            command: None,
        },
        retry: Retry::Never,
    };
    let mapped_large = store_error(&too_large);
    let message = mapped_large.body.message();
    assert!(message.contains("limit 8192"), "{message}");
    assert!(!message.contains("BodyTooLarge"), "{message}");
    let remedy = mapped_large.body.remedy(&RenderCx::default())?;
    assert_eq!(remedy.text, "Shorten or split the request payload.");
    Ok(())
}
