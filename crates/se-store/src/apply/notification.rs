//! Notification projections belong to each addressed recipient, independently
//! of accepted input, read/dismiss marks and immutable message content.
use super::*;

pub(super) fn require_schema(info: &StoreInfo, quiet: bool) -> StoreResult<()> {
    if quiet && info.schema_version < 4 {
        return Err(fail(
            StoreErrorCode::MigrationFailed,
            "quiet notification intent requires schema 4; start se up for the verified migration",
        ));
    }
    Ok(())
}

/// Mail to a different coordination home cannot wake a local session.
pub(super) fn sent(x: Ctx<'_>, recipient: &[u8], quiet: bool, elsewhere: bool) -> StoreResult<()> {
    let (c, seq) = (x.c, x.seq);
    if x.info.schema_version < 4 {
        return Ok(());
    }
    let human: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM principals p JOIN message_deliveries d ON d.project_id=p.project_id AND d.recipient_id=p.principal_id WHERE d.sent_seq=? AND d.recipient_id=? AND p.principal_kind='human')", crate::sql_value::sql_params![seq,recipient], |r|r.get(0)).map_err(sql)?;
    let remote = if x.info.schema_version >= 12 {
        c.query_row(
            "SELECT EXISTS(SELECT 1 FROM remote_reply_outbox WHERE event_seq=?)",
            [seq],
            |r| r.get::<_, bool>(0),
        )
        .map_err(sql)?
    } else {
        false
    };
    let state = if human || remote || elsewhere {
        "not-applicable"
    } else if quiet {
        "quiet"
    } else {
        "pending"
    };
    let n=c.execute("UPDATE message_deliveries SET quiet=?,wake_state=?,wake_event_seq=? WHERE sent_seq=? AND recipient_id=?",crate::sql_value::sql_params![quiet,state,seq,seq,recipient]).map_err(sql)?;
    if n != 1 {
        return Err(fail(
            StoreErrorCode::ProjectionInconsistent,
            "notification recipient projection missing",
        ));
    }
    Ok(())
}

pub(super) fn reserved(x: Ctx<'_>, notice: &crate::mail::MailNotice) -> StoreResult<()> {
    let (c, seq) = (x.c, x.seq);
    if x.info.schema_version >= 4 {
        let project = x.project()?;
        let recipient = key(c, "agent", notice.target_agent.as_str(), x.s, false)?;
        // A committed notice makes older quiet mail eligible for continuation.
        // Later quiet mail retains its original no-wake intent.
        c.execute("UPDATE message_deliveries SET wake_event_seq=? WHERE project_id=? AND recipient_id=? AND quiet=1 AND wake_state='quiet' AND wake_event_seq=sent_seq AND delivered_seq IS NULL AND read_seq IS NULL AND dismissed_seq IS NULL AND superseded_by IS NULL AND sent_seq<=?", crate::sql_value::sql_params![seq,project,recipient,notice.through.sequence]).map_err(sql)?;
    }
    project(x, notice, "reserved", None)
}

pub(super) fn observed(
    x: Ctx<'_>,
    notice: &crate::mail::MailNotice,
    observation: &crate::mail::OfferObservation,
) -> StoreResult<()> {
    use crate::mail::OfferReport::*;
    let (state, code) = match &observation.report {
        Held => ("held", None),
        Failed { code } => ("failed", Some(code.as_str())),
        Unknown { code } => ("unknown", Some(code.as_str())),
        TransportWritten { .. } | VendorReported { .. } | NativeAdmitted { .. } => {
            ("offered", None)
        }
    };
    project(x, notice, state, code)
}

fn project(
    x: Ctx<'_>,
    notice: &crate::mail::MailNotice,
    state: &str,
    code: Option<&str>,
) -> StoreResult<()> {
    let (c, seq) = (x.c, x.seq);
    if x.info.schema_version < 4 {
        return Ok(());
    }
    let p = x.project()?;
    let recipient = key(c, "agent", notice.target_agent.as_str(), x.s, false)?;
    for message in &notice.ids {
        let id = key(c, "message", message.as_str(), x.s, false)?;
        let n=c.execute("UPDATE message_deliveries SET wake_state=CASE WHEN quiet=0 THEN ? ELSE wake_state END,wake_event_seq=CASE WHEN quiet=0 THEN ? ELSE wake_event_seq END,wake_code=CASE WHEN quiet=0 THEN ? ELSE wake_code END WHERE project_id=? AND message_id=? AND recipient_id=? AND (quiet=1 OR wake_event_seq IS NULL OR wake_event_seq<?)",crate::sql_value::sql_params![state,seq,code,p,id,recipient,seq]).map_err(sql)?;
        if n != 1 {
            return Err(fail(
                StoreErrorCode::ProjectionInconsistent,
                "notice names a missing or stale recipient notification",
            ));
        }
    }
    Ok(())
}
