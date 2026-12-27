//! Per-recipient send rate cap, enforced inside the append transaction.
//! One sender may not bury one recipient in messages: the count is the
//! pair's own direct rows inside the window, read under the write lock
//! after the event is stamped, so two competing sends can never both read
//! the same total. Only direct messages count, per sender-to-recipient
//! pair, and floor fan-out never counts against a recipient. The owner
//! door, notes to yourself, host background mail and imported history are
//! exempt. Return mail relayed from a peer enters through the host door, so
//! its pages are counted against the same pair limit before they apply.
use super::*;

/// Most messages one sender may put on one recipient inside the window.
pub const LIMIT: u64 = 10;
/// Rolling window the limit counts, in minutes.
pub(super) const WINDOW_MINUTES: u64 = 10;

/// The owner door, host background mail and imported history never bury a
/// recipient; a note to yourself is exempt per pair.
fn exempt(header: &EventHeader, recipient: &Actor) -> bool {
    matches!(header.door, Door::Host | Door::Import)
        || matches!(header.actor, Actor::Human(_))
        || recipient == &header.actor
}

fn refusal(from: &Actor, to: &str, count: u64, cause: String) -> Box<StoreError> {
    let from = from.wire();
    let mut error = fail(StoreErrorCode::MessageRateOverCap, cause);
    error.detail = StoreDetail::MessageRateOverCap {
        from: from.to_owned(),
        to: to.to_owned(),
        count,
        limit: LIMIT,
        window_minutes: WINDOW_MINUTES,
    };
    error
}

/// Direct pair: count exactly the pair's rows inside the window. The
/// window is a lower time bound on the append stamp, and the stamp can
/// move backwards when the system clock steps, so the lookup is bounded
/// by that time through the pair's time index, never by a fixed number of
/// newest rows. Floor fan-out toward the recipient is delivery of the
/// sender's floor broadcast, not a direct message, so it never counts
/// against the pair.
pub(super) fn direct(x: Ctx<'_>, recipient: &Actor) -> StoreResult<()> {
    let (header, sender) = (x.header, &x.header.actor);
    if exempt(header, recipient) {
        return Ok(());
    }
    let count = pair_count(
        x.c,
        x.info,
        x.project()?,
        x.s,
        sender,
        recipient,
        header.occurred_at_us,
    )?;
    if count >= LIMIT {
        let (from, to) = (sender.wire(), recipient.wire());
        let cause = format!(
            "{from} has sent {count} messages to {to} in the last {WINDOW_MINUTES} minutes (limit {LIMIT})"
        );
        return Err(refusal(sender, to, count, cause));
    }
    Ok(())
}

/// Relayed return mail commits one atomic page through the host door, so the
/// page is judged whole: its messages and the pair's rows inside the window
/// stay within the direct limit. A looping peer agent cannot bury its source
/// agent, and a refused page is never acknowledged, so the peer keeps every
/// message for a later retry instead of anything being dropped.
pub(crate) fn returned(
    c: &Connection,
    scope: &Scope,
    peer: &Actor,
    recipient: &Actor,
    now_us: i64,
    page: u64,
) -> StoreResult<()> {
    let s = scope_key(c, scope, false)?;
    let project = project_id(c, scope, false)?;
    let count = pair_count(
        c,
        &crate::connection::info(c)?,
        &project,
        &s,
        peer,
        recipient,
        now_us,
    )?;
    if count.saturating_add(page) > LIMIT {
        let (from, to) = (peer.wire(), recipient.wire());
        let cause = format!(
            "a return page of {page} messages from {from} to {to} would pass {LIMIT} in {WINDOW_MINUTES} minutes ({count} already received); the peer keeps the page and the courier retries after the window drains"
        );
        return Err(refusal(peer, to, count, cause));
    }
    Ok(())
}

/// The pair's direct rows recorded inside the window ending at `now_us`.
fn pair_count(
    c: &Connection,
    info: &StoreInfo,
    project: &[u8],
    scope: &[u8],
    sender: &Actor,
    recipient: &Actor,
    now_us: i64,
) -> StoreResult<u64> {
    let since_us = now_us - WINDOW_MINUTES as i64 * 60 * 1_000_000;
    let from = actor_key(c, sender, scope, false)?;
    let to = actor_key(c, recipient, scope, false)?;
    // Homes older than schema 15 lack the stamp column, so their count joins
    // the event stamp; it stays exact by time, not by sequence, until a host
    // open migrates the home.
    let count: i64 = if info.schema_version >= 15 {
        c.query_row(
            "SELECT COUNT(*) FROM messages
             WHERE project_id = ? AND sender_id = ? AND recipient_id = ?
               AND recorded_at_us >= ?",
            crate::sql_value::sql_params![project, from, to, since_us],
            |r| r.get(0),
        )
        .map_err(sql)?
    } else {
        c.query_row(
            "SELECT COUNT(*)
             FROM messages m
             JOIN events e ON e.seq = m.sent_seq
             WHERE m.project_id = ? AND m.sender_id = ? AND m.recipient_id = ?
               AND e.recorded_at_us >= ?",
            crate::sql_value::sql_params![project, from, to, since_us],
            |r| r.get(0),
        )
        .map_err(sql)?
    };
    u64::try_from(count).map_err(invalid)
}
