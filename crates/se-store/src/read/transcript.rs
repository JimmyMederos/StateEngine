//! Finite, authority-scoped provider metadata reads; no provider payload is searched.
use super::*;
impl SqliteSnapshot {
    pub(super) fn read_transcript_events(
        &mut self,
        agent: AgentId,
        session: Option<SessionId>,
        budget: ReadBudget,
    ) -> StoreResult<TranscriptRecords> {
        if budget.page.after.is_some() {
            return Err(fail(
                StoreErrorCode::CursorInvalid,
                "transcript metadata returns a bounded newest window without a continuation cursor",
            ));
        }
        let until = query::deadline(&budget)?;
        let p = self.project_bytes()?;
        let a = self.agent_bytes(&agent)?;
        let (head, _) = self.window(&budget, &format!("transcript-events:{agent}"), false)?;
        // Schema 19 indexes notice rows alone; an older store being migrated
        // by its host still answers through the agent index.
        let index = if self.info.schema_version >= 19 {
            "turn_data_agent_notice"
        } else {
            "turn_data_agent_seq"
        };
        let mut filter = format!(
            "t.project_id=? AND t.agent_id=? AND t.event_seq<=? AND {}",
            crate::NOTICE_ROW_SQL
        );
        let mut params = vec![
            rusqlite::types::Value::Blob(p),
            rusqlite::types::Value::Blob(a),
            rusqlite::types::Value::Integer(head as i64),
        ];
        if let Some(session) = session {
            let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
            let id = key(&self.db, "session", session.as_str(), &scope, false)?;
            filter.push_str(" AND t.session_id=?");
            params.push(rusqlite::types::Value::Blob(id.clone()));
            // A turn commits only into an existing session of the same agent,
            // so its sequence is after the session's first one. Bounding the
            // agent index there scans one session, not every session's notices.
            let first = self.query_seqs_before(
                "SELECT 1,first_seq,1 FROM sessions WHERE project_id=? AND session_id=? AND agent_id=?",
                vec![
                    params[0].clone(),
                    rusqlite::types::Value::Blob(id),
                    params[1].clone(),
                ],
                until,
            )?;
            // No such session for this agent: there is nothing to scan for.
            let Some((_, first, _)) = first.first() else {
                return Ok(TranscriptRecords {
                    events: Vec::new(),
                    omitted: 0,
                    last_compaction: self.absent("recorded provider compaction"),
                });
            };
            filter.push_str(" AND t.event_seq>=?");
            params.push(rusqlite::types::Value::Integer(*first));
        }
        let mut limited = params.clone();
        limited.push(rusqlite::types::Value::Integer(i64::from(
            budget.page.limit.get(),
        )));
        let select = format!(
            "SELECT 1,t.event_seq,t.event_seq FROM turn_data t INDEXED BY {index} WHERE {filter} ORDER BY t.event_seq DESC LIMIT ?"
        );
        let rows = self.query_seqs_before(&select, limited, until)?;
        let mut bytes = 0;
        let mut events = Vec::new();
        for (_, seq, _) in rows {
            query::check_deadline(until)?;
            let event = self.record(seq)?;
            bytes += query::event_size(&event)?;
            if bytes > u64::from(budget.page.max_bytes.get()) {
                if events.is_empty() {
                    return Err(query::budget_failure(
                        &budget,
                        bytes,
                        "the newest transcript event exceeds the read byte budget",
                    ));
                }
                break;
            }
            events.push(event);
        }
        let count = self.query_seqs_before(
            &format!("SELECT 1,count(*),1 FROM turn_data t INDEXED BY {index} WHERE {filter}"),
            params.clone(),
            until,
        )?;
        let count = count.first().map_or(0, |r| r.1 as u64);
        let last_compaction = self.last_compaction(index, &filter, params, until)?;
        query::check_deadline(until)?;
        Ok(TranscriptRecords {
            omitted: count.saturating_sub(events.len() as u64),
            events,
            last_compaction,
        })
    }

    /// The newest compaction, as it was first saved. A reopened conversation
    /// is read from its start and saves its notices again; the first copy tells
    /// when the compaction was seen, and what the provider wrote about it
    /// follows that one. Another conversation may have one at the same place, so
    /// only copies from the same transcript count, or without one, the session.
    fn last_compaction(
        &mut self,
        index: &str,
        filter: &str,
        mut params: Vec<rusqlite::types::Value>,
        until: std::time::Instant,
    ) -> StoreResult<Read<StoredEvent>> {
        let select = format!(
            "SELECT 1,t.event_seq,t.event_seq FROM turn_data t INDEXED BY {index} WHERE {filter} AND"
        );
        let latest = self.query_seqs_before(
            &format!(
                "{select} {} ORDER BY t.event_seq DESC LIMIT 1",
                crate::COMPACTION_NOTICE_SQL
            ),
            params.clone(),
            until,
        )?;
        let Some((_, latest, _)) = latest.first() else {
            return Ok(self.absent("recorded provider compaction"));
        };
        let seq = *latest;
        let latest = self.record(seq)?;
        let compact = format!("{}compact/", crate::TRANSCRIPT_EVENT_PREFIX);
        let EventBody::SessionTurn {
            vendor_ref,
            evidence,
            ..
        } = &latest.body
        else {
            return Ok(Read::Present { value: latest });
        };
        let place = vendor_ref.strip_prefix(&compact);
        let Some((offset, _)) = place.and_then(|place| place.split_once('/')) else {
            return Ok(Read::Present { value: latest });
        };
        let source = if evidence.path.is_some() {
            "source_path"
        } else {
            "session_id"
        };
        params.push(format!("{compact}{offset}/").into());
        params.push(format!("{compact}{offset}0").into());
        params.push(seq.into());
        let first = self.query_seqs_before(
            &format!("{select} t.vendor_ref>=? AND t.vendor_ref<? AND t.{source}=(SELECT {source} FROM turn_data WHERE event_seq=?) ORDER BY t.event_seq LIMIT 1"),
            params,
            until,
        )?;
        let value = match first.first() {
            Some((_, first, _)) => self.record(*first)?,
            None => latest,
        };
        Ok(Read::Present { value })
    }
}
