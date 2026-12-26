use super::*;
impl SqliteSnapshot {
    /// Did this exact session already address the requester? Only the local
    /// owner planning a host notice may inspect both sides of this exchange.
    pub fn session_sent_to(
        &self,
        session: &se_types::SessionId,
        sender: &AgentId,
        recipient: &AgentId,
    ) -> StoreResult<bool> {
        self.require_local_port()?;
        if !matches!(self.scope.visibility, Visibility::Owner)
            || !matches!(self.scope.admission.actor, Actor::Human(_))
            || self.scope.admission.session.is_some()
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "owner mail snapshot required",
            ));
        }
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let session = key(&self.db, "session", session.as_str(), &scope, false)?;
        let from = self.agent_bytes(sender)?;
        let to = self.agent_bytes(recipient)?;
        let deliveries = connection::mail_table(&self.db)?;
        self.db
            .query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM events e JOIN {deliveries} d ON d.sent_seq=e.seq
                      WHERE e.project_id=? AND e.session_id=? AND d.project_id=e.project_id
                      AND d.sender_id=? AND d.recipient_id=?)"
                ),
                crate::sql_value::sql_params![project, session, from, to],
                |row| crate::sql_value::value(row, 0),
            )
            .map_err(|error| self.read_sql(error))
    }

    pub(super) fn count_messages(&mut self, query: MessageQuery) -> StoreResult<u64> {
        self.mail_source()?;
        let project = self.project_bytes()?;
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let actor_key = |actor: &Actor| crate::apply::actor_key(&self.db, actor, &scope, false);
        let to = query.recipient.as_ref().map(actor_key).transpose()?;
        let from = query.sender.as_ref().map(actor_key).transpose()?;
        let own = self
            .self_agent()
            .map(|agent| self.agent_bytes(&agent))
            .transpose()?;
        // The common inbox count is a maintained projection, so it remains O(1).
        // Filtered counts traverse matching index entries, never mail bodies/events.
        let home_owner = query
            .recipient
            .as_ref()
            .map(|actor| crate::chief::is_home_owner(&self.db, &project, actor))
            .transpose()?
            .unwrap_or(false);
        if query.unread_only
            && !matches!(query.recipient, Some(Actor::Remote(_) | Actor::Chief(_)))
            && !home_owner
            && query.kind.is_none()
            && from.is_none()
            && let Some(recipient) = to.as_ref()
            && own.as_ref().is_none_or(|agent| agent == recipient)
        {
            let total: Option<Option<u64>> = self.db.query_row(
                "SELECT h.unread_count FROM principals p LEFT JOIN resume_heads h ON h.project_id=p.project_id AND h.principal_id=p.principal_id WHERE p.project_id=? AND p.principal_id=?",
                crate::sql_value::sql_params![project, recipient], |r| crate::sql_value::value(r,0)
            ).optional().map_err(|error| self.read_sql(error))?;
            return match total {
                Some(Some(total)) => Ok(total),
                None => Ok(0), // No registered recipient can own matching messages.
                Some(None) => Err(fail(
                    StoreErrorCode::ProjectionInconsistent,
                    "registered recipient resume head absent",
                )),
            };
        }
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        self.db
            .progress_handler(1000, Some(move || Instant::now() >= deadline))
            .map_err(|error| self.read_sql(error))?;
        let result = (|| {
            if let Some(own) = own.as_deref() {
                let sent_visible = from.as_ref().is_none_or(|sender| sender == own);
                let received_visible = to.as_ref().is_none_or(|recipient| recipient == own);
                let sent = if sent_visible {
                    self.count_mail(&project, &query, to.as_deref(), Some(own))?
                } else {
                    0
                };
                let received = if received_visible {
                    self.count_mail(&project, &query, Some(own), from.as_deref())?
                } else {
                    0
                };
                let overlap = if sent_visible && received_visible {
                    self.count_mail(&project, &query, Some(own), Some(own))?
                } else {
                    0
                };
                sent.checked_add(received)
                    .and_then(|n| n.checked_sub(overlap))
                    .ok_or_else(|| {
                        fail(
                            StoreErrorCode::ProjectionInconsistent,
                            "mail visibility count overflow/overlap",
                        )
                    })
            } else {
                self.count_mail(&project, &query, to.as_deref(), from.as_deref())
            }
        })();
        self.db
            .progress_handler(0, None::<fn() -> bool>)
            .map_err(|error| self.read_sql(error))?;
        result
    }

    pub(crate) fn count_mail(
        &self,
        project: &[u8],
        query: &MessageQuery,
        recipient: Option<&[u8]>,
        sender: Option<&[u8]>,
    ) -> StoreResult<u64> {
        let h = self.info.head.as_ref().map_or(0, StorePosition::sequence);
        let window = MailWindow {
            project,
            to: recipient,
            from: sender,
            query,
            high: h,
            after: 0,
        };
        let (statement, args) = message::mail_sql(
            window,
            "COUNT(DISTINCT d.sent_seq)",
            self.info.schema_version,
        );
        self.db
            .query_row(&statement, rusqlite::params_from_iter(args), |r| {
                crate::sql_value::value::<u64>(r, 0)
            })
            .map_err(|error| self.read_sql(error))
    }
}
