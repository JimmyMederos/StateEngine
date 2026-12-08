//! The saved reply route an older build left behind. Reads only: no caller in
//! this build records a channel fact, so a route can only predate it.
use super::*;
use crate::connection::project_id;

impl SqliteSnapshot {
    pub(super) fn read_channel_route(
        &mut self,
        message: &se_types::MessageId,
    ) -> StoreResult<Option<crate::channel::ReplyRoute>> {
        if self.info.schema_version < 6 {
            return Ok(None);
        }
        let record = match self.message(message.clone())? {
            Read::Present { value } => value,
            Read::Absent { .. } => return Ok(None),
            _ => return Err(fail(StoreErrorCode::Unreadable, "mail route unreadable")),
        };
        if !matches!(self.scope.visibility, Visibility::Owner)
            && self.scope.admission.actor != record.recipient
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "phone reply route belongs to its exact recipient",
            ));
        }
        let p = project_id(&self.db, &self.scope.admission.scope, false)?;
        let s = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let m = key(&self.db, "message", message.as_str(), &s, false)?;
        let saved: Option<(Option<String>, Option<String>)> = self
            .db
            .query_row(
                "SELECT json_extract(cc.state_json,'$.owner'), json_extract(cc.state_json,'$.pairing.kind') FROM channel_updates u JOIN channel_connections cc ON cc.id=u.connection_id WHERE cc.project_id=? AND u.message_id=? AND u.receipt_id IS NOT NULL",
                crate::sql_value::sql_params![p, m],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| self.read_sql(e))?;
        let Some((owner, pairing)) = saved else {
            return Ok(None);
        };
        let owner = owner.ok_or_else(|| {
            fail(
                StoreErrorCode::Unreadable,
                "saved channel route lost its owner",
            )
        })?;
        Ok(Some(crate::channel::ReplyRoute {
            owner: owner.parse().map_err(invalid)?,
            original: message.clone(),
            active: pairing.as_deref() == Some("paired"),
        }))
    }
}
