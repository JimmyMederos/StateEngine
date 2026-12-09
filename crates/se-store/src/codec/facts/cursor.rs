//! Context and mail cursor facts, including the window accounting its public
//! wire form omits.
use super::*;
use se_types::{Cursor, Window, WindowFields};
/// The window's accounting facts, which its public wire form omits.
pub fn window_facts(window: &Window) -> StoreResult<Value> {
    let f = window
        .fields()
        .ok_or_else(|| invalid("a recorded cursor needs its snapshot window bounds"))?;
    Ok(serde_json::json!({
        "source": f.source,
        "from": f.from,
        "to": f.to,
        "start_cursor": f.start_cursor,
        "end_cursor": f.end_cursor,
        "returned": f.returned,
        "limit": f.limit.get(),
        "bytes": f.bytes,
        "max_bytes": f.max_bytes.get(),
        "omitted_before": f.omitted_before,
        "omitted_after": f.omitted_after,
        "unreadable": f.unreadable,
        "stop_reason": f.stop_reason,
    }))
}
fn window_from(v: &Value) -> StoreResult<Window> {
    let nonzero = |k: &str| -> StoreResult<std::num::NonZeroU32> {
        std::num::NonZeroU32::new(crate::codec::facts::field::<u32>(v, k)?)
            .ok_or_else(|| invalid(format!("stored window {k} is zero")))
    };
    Window::new(WindowFields {
        source: crate::codec::facts::field(v, "source")?,
        from: crate::codec::facts::field(v, "from")?,
        to: crate::codec::facts::field(v, "to")?,
        start_cursor: crate::codec::facts::field(v, "start_cursor")?,
        end_cursor: crate::codec::facts::field(v, "end_cursor")?,
        returned: crate::codec::facts::field(v, "returned")?,
        limit: nonzero("limit")?,
        bytes: crate::codec::facts::field(v, "bytes")?,
        max_bytes: nonzero("max_bytes")?,
        omitted_before: crate::codec::facts::field(v, "omitted_before")?,
        omitted_after: crate::codec::facts::field(v, "omitted_after")?,
        unreadable: crate::codec::facts::field(v, "unreadable")?,
        stop_reason: crate::codec::facts::field(v, "stop_reason")?,
    })
    .map_err(invalid)
}
pub fn metadata(record: &CursorRecord) -> StoreResult<Value> {
    Ok(serde_json::json!({
        "id": record.id,
        "agent": record.agent,
        "purpose": record.purpose,
        "value": record.value,
        "window": window_facts(&record.window)?,
        "expected": record.expected,
    }))
}
pub fn decode(v: &Value) -> StoreResult<CursorRecord> {
    Ok(CursorRecord {
        id: crate::codec::facts::field(v, "id")?,
        agent: crate::codec::facts::field(v, "agent")?,
        purpose: crate::codec::facts::field(v, "purpose")?,
        value: crate::codec::facts::field::<Cursor>(v, "value")?,
        window: window_from(
            v.get("window")
                .ok_or_else(|| invalid("stored cursor window missing"))?,
        )?,
        expected: crate::codec::facts::field(v, "expected")?,
    })
}
