//! Interpretation of retained attended setup records.
/// A window that never connected may be replaced by an ordinary launch after
/// its credentials were revoked. This is not an activated conversation.
pub const ATTENDED_SETUP_EXPIRED: &str = "attended setup exceeded its activation deadline";
pub const ATTENDED_RECONNECT_FAILED: &str =
    "expired attended setup replacement failed before activation";
pub fn expired_attended_setup(record: &crate::contract::ProjectionRecord) -> bool {
    attended_setup_reason(record) == Some(ATTENDED_SETUP_EXPIRED)
}
pub fn retryable_attended_setup(record: &crate::contract::ProjectionRecord) -> bool {
    matches!(
        attended_setup_reason(record),
        Some(ATTENDED_SETUP_EXPIRED | ATTENDED_RECONNECT_FAILED)
    )
}
fn attended_setup_reason(record: &crate::contract::ProjectionRecord) -> Option<&str> {
    if record.current.revision.value.get() != 2
        || !matches!(
            &record.original.as_deref().unwrap_or(&record.current).body,
            crate::contract::EventBody::SessionPrepared {
                provider: crate::contract::Provider::Claude,
                surface: Some(crate::contract::SessionSurface::Window),
                ..
            }
        )
    {
        return None;
    }
    match &record.current.body {
        crate::contract::EventBody::SessionRevoked {
            reason: crate::contract::StoredText::Present(reason),
            ..
        } => Some(reason),
        _ => None,
    }
}
