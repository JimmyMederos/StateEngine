//! A read that durably marks mail read must fit its reply before the mark.
//! The host never marks a message whose body would then be discarded by an
//! oversized MCP envelope; the read is clamped, or refused unmarked.
use se_core::ops::AnyOp;
use se_types::{Result, SeError};
use serde_json::Value;

/// Room for the marker, transport and diagnostics around the body copies.
const RESERVED: usize = 8192;
/// The smallest body budget a marking read accepts.
const MIN_BUDGET: usize = 512;

/// Clamp a marking read's output budget to what this transport can return.
/// A JSON value contributes one structured copy and at most two encoded copies
/// inside the text string, so a third of the remaining envelope is usable.
pub(crate) fn clamp(operation: &mut AnyOp, id: &Value, response_limit: usize) -> Result<()> {
    let Some(budget) = operation.marking_read_budget() else {
        return Ok(());
    };
    let id_bytes = serde_json::to_vec(id)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    let available = response_limit
        .saturating_sub(id_bytes)
        .saturating_sub(RESERVED)
        / 3;
    if available < MIN_BUDGET {
        return Err(SeError::too_large(
            "MCP reply metadata before message read",
            response_limit,
            id_bytes.saturating_add(RESERVED),
        ));
    }
    *budget = (*budget).min(u32::try_from(available).unwrap_or(u32::MAX));
    Ok(())
}
