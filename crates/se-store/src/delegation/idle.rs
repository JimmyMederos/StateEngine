//! Temporary external agents: short-lived seats the Owner opens for a client
//! of their own. Unlike a temporary helper, which sits below its creator and
//! counts its lifetime from registration, one roots its own delegation tree
//! and its lifetime counts only time without a live session.
use crate::{error::*, *};

/// The idle lifetime of a temporary external agent created without one.
pub const DEFAULT_IDLE_TTL_SECONDS: u32 = 86_400;
/// The longest idle lifetime a temporary external agent may be given.
pub const MAX_IDLE_TTL_SECONDS: u32 = 30 * 86_400;
const MAX_HELPER_TTL_SECONDS: u32 = 86_400;

/// SQL true when principal row `alias` is a temporary external agent. The
/// fact lives in its registration, which `first_seq` names.
pub(crate) fn counts_idle(alias: &str) -> String {
    format!(
        "EXISTS(SELECT 1 FROM aux_data idle WHERE idle.event_seq={alias}.first_seq AND json_extract(idle.facts,'$.ephemeral_idle')=1)"
    )
}

/// SQL true when principal row `alias` is a temporary helper, which sits below
/// its creator in a delegation tree instead of rooting one.
pub(crate) fn is_helper(alias: &str) -> String {
    format!(
        "(({alias}.ephemeral_ttl_seconds IS NOT NULL OR {alias}.ephemeral_one_shot!=0) AND NOT {})",
        counts_idle(alias)
    )
}

/// Bound a new temporary agent's lifetime. Only the Owner registers one whose
/// lifetime counts idle time, and it carries no other temporary policy.
pub(crate) fn check_lifetime(spec: &EphemeralSpec, by_owner: bool) -> StoreResult<()> {
    if !spec.idle_ttl {
        return match (1..=MAX_HELPER_TTL_SECONDS).contains(&spec.ttl_seconds) {
            true => Ok(()),
            false => Err(invalid("ephemeral ttl_seconds must be within 1..=86400")),
        };
    }
    if !by_owner {
        return Err(super::refused(
            "only the project Owner registers a temporary external agent",
        ));
    }
    if spec.one_shot || spec.worktree.is_some() {
        return Err(invalid(
            "an idle lifetime excludes a one-shot task and a worktree",
        ));
    }
    if !(1..=MAX_IDLE_TTL_SECONDS).contains(&spec.ttl_seconds) {
        return Err(invalid("idle ttl_seconds must be within 1..=2592000"));
    }
    Ok(())
}
