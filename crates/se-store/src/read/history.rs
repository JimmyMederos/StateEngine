//! One authorized, fixed-high-water candidate stream for history and search.
use super::*;
use rusqlite::types::Value;

pub(super) struct HistoryStream {
    pub binding: String,
    pub high: u64,
    pub after: u64,
    pub sql: String,
    pub params: Vec<Value>,
    exact_session: Option<SessionId>,
    /// Metadata readers get published turns without their chat text.
    metadata: bool,
}
struct HistoryWindow {
    scope: Vec<u8>,
    binding: String,
    high: u64,
    after: u64,
    upper_op: &'static str,
    upper: u64,
}

impl SqliteSnapshot {
    pub(super) fn history_stream(
        &self,
        query: &HistoryQuery,
        budget: &ReadBudget,
        search: Option<&str>,
    ) -> StoreResult<HistoryStream> {
        let win = self.history_window(query, budget, search)?;
        let p = match &self.scope.admission.scope {
            Scope::Registry => None,
            _ => Some(self.project_bytes()?),
        };
        let exact_session = query.session.as_ref().filter(|_| {
            !query.kinds.is_empty() && query.kinds.iter().all(|k| *k == EventKind::SessionTurn)
        });
        let mut sql = if exact_session.is_some() {
            format!(
                "SELECT e.entity_revision,e.seq,e.seq FROM turn_data t INDEXED BY turn_data_session_seq JOIN events e ON e.seq=t.event_seq WHERE t.project_id IS ? AND t.event_seq>? AND t.event_seq{}?",
                win.upper_op
            )
        } else {
            format!(
                "SELECT e.entity_revision,e.seq,e.seq FROM events e WHERE e.project_id IS ? AND e.seq>? AND e.seq{}? AND e.kind NOT IN ('runtime.owner','runtime.handover')",
                win.upper_op
            )
        };
        let mut params = vec![
            p.clone().map(Value::Blob).unwrap_or(Value::Null),
            Value::Integer(win.after as i64),
            Value::Integer(win.upper as i64),
        ];
        if let Some(agent) = &query.agent {
            if query.session.is_some() {
                // The session bounds the candidates; test each one for agent
                // membership instead of materializing the agent's lifetime.
                self.append_agent_membership(agent, &win, &mut sql, &mut params)?;
            } else {
                self.append_history_agent_filter(agent, &win, &mut sql, &mut params)?;
            }
        }
        if let Some(session) = &query.session {
            let k = key(&self.db, "session", session.as_str(), &win.scope, false)?;
            if exact_session.is_some() {
                sql.push_str(" AND t.session_id=?");
                params.push(Value::Blob(k));
            } else if self.info.schema_version >= 18
                && let Some(project) = &p
            {
                // An owner-published turn is attributed to the owner, with no
                // session header, yet belongs to the session it names. Seek
                // both indexed streams; an OR here would visit every project event.
                let upper_op = win.upper_op;
                sql.push_str(&format!(" AND e.seq IN (
            SELECT seq FROM events INDEXED BY events_session_seq WHERE project_id=? AND session_id=? AND seq>? AND seq{upper_op}?
            UNION SELECT event_seq FROM published_turns INDEXED BY published_turns_session_time WHERE project_id=? AND session_id=? AND event_seq>? AND event_seq{upper_op}?)"));
                for _ in 0..2 {
                    params.extend([
                        Value::Blob(project.clone()),
                        Value::Blob(k.clone()),
                        Value::Integer(win.after as i64),
                        Value::Integer(win.upper as i64),
                    ]);
                }
            } else if self.info.schema_version >= 18 {
                sql.push_str(" AND (e.session_id=? OR EXISTS(SELECT 1 FROM published_turns pt WHERE pt.event_seq=e.seq AND pt.session_id=?))");
                params.push(Value::Blob(k.clone()));
                params.push(Value::Blob(k));
            } else {
                sql.push_str(" AND e.session_id=?");
                params.push(Value::Blob(k));
            }
        }
        if let Some(agent) = self.self_agent() {
            self.append_agent_membership(&agent, &win, &mut sql, &mut params)?;
        }
        append_history_kind_filters(query, exact_session.is_some(), &mut sql, &mut params);
        if let Some(text) = search {
            sql.push_str(
                " AND (EXISTS(SELECT 1 FROM payloads p WHERE p.event_seq=e.seq AND p.encoding='utf8' AND p.field IN ('body','statement','rationale','reason') AND se_contains_ci(p.content,?)=1) OR EXISTS(SELECT 1 FROM erased_fields ef WHERE ef.event_seq=e.seq))",
            );
            params.push(Value::Text(text.to_lowercase()));
        }
        sql.push_str(if exact_session.is_some() {
            " ORDER BY t.event_seq"
        } else {
            " ORDER BY e.seq"
        });
        if query.direction == HistoryDirection::NewestFirst {
            sql.push_str(" DESC");
        }
        sql.push_str(" LIMIT ?");
        Ok(HistoryStream {
            binding: win.binding,
            high: win.high,
            after: win.after,
            sql,
            params,
            exact_session: exact_session.cloned(),
            metadata: matches!(query.transcript, TranscriptFilter::Metadata),
        })
    }

    fn history_window(
        &self,
        query: &HistoryQuery,
        budget: &ReadBudget,
        search: Option<&str>,
    ) -> StoreResult<HistoryWindow> {
        let scope = scope_key(&self.db, &self.scope.admission.scope, false)?;
        let mut binding = format!(
            "history:{}:{:?}:{:?}:{:?}:{:?}:{:?}:{:?}",
            codec::encode(&scope)?,
            self.scope.admission.actor,
            query.agent,
            query.session,
            (&query.kinds, &query.families, query.transcript),
            query.since.as_ref().map(StorePosition::sequence),
            query.direction
        );
        if let Some(text) = search {
            binding.push_str(&format!(":search:{}", codec::encode(&text)?));
        }
        let (high, cursor_last) = self.window(budget, &binding, false)?;
        // A newest-first cursor carries the page frontier (its oldest
        // returned event); `since` stays the shared exclusive floor.
        let frontier = (query.direction == HistoryDirection::NewestFirst
            && budget.page.after.is_some())
        .then_some(cursor_last);
        let mut after = cursor_last;
        if let Some(position) = &query.since {
            if !position.belongs(&self.info) {
                return Err(fail(
                    StoreErrorCode::CursorStale,
                    "history position belongs to another store/incarnation",
                ));
            }
            after = after.max(position.sequence());
        }
        if after > high {
            return Err(fail(
                StoreErrorCode::CursorInvalid,
                "history start is beyond snapshot",
            ));
        }
        // Newest-first resumes below the frontier from the shared floor.
        if frontier.is_some() {
            after = query
                .since
                .as_ref()
                .map(StorePosition::sequence)
                .unwrap_or(0);
        }
        // Newest-first resumes strictly below the cursor frontier; every other
        // read includes the snapshot high.
        let (upper_op, upper) = match frontier {
            Some(frontier) => ("<", frontier),
            None => ("<=", high),
        };
        Ok(HistoryWindow {
            scope,
            binding,
            high,
            after,
            upper_op,
            upper,
        })
    }

    /// Per-row form of the agent's streams: the event is the agent's own, mail
    /// delivered to it, its turn, its process fact or a turn published for it.
    fn append_agent_membership(
        &self,
        agent: &AgentId,
        win: &HistoryWindow,
        sql: &mut String,
        params: &mut Vec<Value>,
    ) -> StoreResult<()> {
        let a = self.agent_bytes(agent)?;
        let project = self.project_bytes()?;
        let mail = if self.info.schema_version >= 3 {
            "message_deliveries"
        } else {
            "messages"
        };
        let upper_op = win.upper_op;
        let published = if self.info.schema_version >= 18 {
            "\n                OR EXISTS(SELECT 1 FROM published_turns d WHERE d.event_seq=e.seq AND d.project_id=? AND d.agent_id=?)"
        } else {
            ""
        };
        sql.push_str(&format!(" AND (e.actor_id=?
                OR EXISTS(SELECT 1 FROM {mail} d WHERE d.sent_seq=e.seq AND d.project_id=? AND d.recipient_id=? AND d.sent_seq>? AND d.sent_seq{upper_op}?)
                OR EXISTS(SELECT 1 FROM turn_data d WHERE d.event_seq=e.seq AND d.project_id=? AND d.agent_id=? AND d.event_seq>? AND d.event_seq{upper_op}?)
                OR EXISTS(SELECT 1 FROM process_data d WHERE d.event_seq=e.seq AND d.principal_id=?){published})"));
        params.extend([
            Value::Blob(a.clone()),
            Value::Blob(project.clone()),
            Value::Blob(a.clone()),
            Value::Integer(win.after as i64),
            Value::Integer(win.upper as i64),
            Value::Blob(project.clone()),
            Value::Blob(a.clone()),
            Value::Integer(win.after as i64),
            Value::Integer(win.upper as i64),
            Value::Blob(a.clone()),
        ]);
        if !published.is_empty() {
            params.extend([Value::Blob(project), Value::Blob(a)]);
        }
        Ok(())
    }

    fn append_history_agent_filter(
        &self,
        agent: &AgentId,
        win: &HistoryWindow,
        sql: &mut String,
        params: &mut Vec<Value>,
    ) -> StoreResult<()> {
        let a = self.agent_bytes(agent)?;
        let project = self.project_bytes()?;
        let (mail, recipient_index) = if self.info.schema_version >= 3 {
            ("message_deliveries", "mail_recipient_seq")
        } else {
            ("messages", "messages_recipient_seq")
        };
        let upper_op = win.upper_op;
        let published = if self.info.schema_version >= 18 {
            format!(
                "\n            UNION SELECT event_seq FROM published_turns INDEXED BY published_turns_agent_seq WHERE project_id=? AND agent_id=? AND event_seq>? AND event_seq{upper_op}?"
            )
        } else {
            String::new()
        };
        // Seek the agent's indexed streams before applying the caller's
        // visibility below. A correlated OR would visit every project event
        // to find even an empty agent history. UNION also deduplicates mail
        // the agent sent to itself and shared-work deliveries.
        sql.push_str(&format!(" AND e.seq IN (
            SELECT seq FROM events INDEXED BY events_actor_seq WHERE project_id=? AND actor_id=? AND seq>? AND seq{upper_op}?
            UNION SELECT sent_seq FROM {mail} INDEXED BY {recipient_index} WHERE project_id=? AND recipient_id=? AND sent_seq>? AND sent_seq{upper_op}?
            UNION SELECT event_seq FROM turn_data INDEXED BY turn_data_agent_seq WHERE project_id=? AND agent_id=? AND event_seq>? AND event_seq{upper_op}?
            UNION SELECT event_seq FROM process_data WHERE principal_id=? AND event_seq>? AND event_seq{upper_op}?{published})"));
        for _ in 0..3 {
            params.extend([
                Value::Blob(project.clone()),
                Value::Blob(a.clone()),
                Value::Integer(win.after as i64),
                Value::Integer(win.upper as i64),
            ]);
        }
        params.extend([
            Value::Blob(a.clone()),
            Value::Integer(win.after as i64),
            Value::Integer(win.upper as i64),
        ]);
        if !published.is_empty() {
            params.extend([
                Value::Blob(project),
                Value::Blob(a),
                Value::Integer(win.after as i64),
                Value::Integer(win.upper as i64),
            ]);
        }
        Ok(())
    }
    pub(super) fn history_event(
        &self,
        seq: i64,
        stream: &HistoryStream,
    ) -> StoreResult<StoredEvent> {
        let mut event = self.record(seq)?;
        if stream.metadata
            && let EventBody::SessionTurnPublished {
                body: Some(StoredText::Present(doc)),
                ..
            } = &mut event.body
        {
            *doc = without_chat(doc)?;
        }
        if let Some(session) = &stream.exact_session
            && !(matches!(&event.body, EventBody::SessionTurn { session: actual, .. } if actual == session)
                && event.header.session.as_ref() == Some(session)
                && event.header.scope == self.scope.admission.scope)
        {
            return Err(fail(
                StoreErrorCode::ProjectionInconsistent,
                "session-turn index differs from its immutable event",
            ));
        }
        Ok(event)
    }
    pub(super) fn read_history(
        &mut self,
        mut query: HistoryQuery,
        budget: ReadBudget,
    ) -> StoreResult<Page<StoredEvent>> {
        let deadline = query::deadline(&budget)?;
        normalize(&mut query);
        let stream = self.history_stream(&query, &budget, None)?;
        let mut params = stream.params.clone();
        params.push(Value::Integer(i64::from(budget.page.limit.get()) + 1));
        let rows = self.query_seqs_before(&stream.sql, params, deadline)?;
        self.collect_page(
            rows,
            page::PageCollect {
                budget: &budget,
                binding: &stream.binding,
                h: stream.high,
                after: stream.after,
                deadline,
                oversize_cause: "first event exceeds history bytes",
            },
            |(_, seq, _)| {
                let event = self.history_event(seq, &stream)?;
                let cost = query::event_size(&event)?;
                Ok((event, cost, seq as u64))
            },
        )
    }
}
fn append_history_kind_filters(
    query: &HistoryQuery,
    exact_session: bool,
    sql: &mut String,
    params: &mut Vec<Value>,
) {
    match query.transcript {
        TranscriptFilter::All => {}
        TranscriptFilter::Chat => sql.push_str(&format!(" AND NOT EXISTS(SELECT 1 FROM turn_data t WHERE t.event_seq=e.seq AND {})", crate::NOTICE_ROW_SQL)),
        TranscriptFilter::Metadata => sql.push_str(&format!(" AND (e.kind<>'session.turn' OR EXISTS(SELECT 1 FROM turn_data t WHERE t.event_seq=e.seq AND {}))", crate::NOTICE_ROW_SQL)),
    }
    if !query.kinds.is_empty() && !exact_session {
        sql.push_str(" AND e.kind IN (");
        sql.push_str(&vec!["?"; query.kinds.len()].join(","));
        sql.push(')');
        for k in &query.kinds {
            params.push(Value::Text(query::kind_name(*k).into()));
        }
    }
    if exact_session && !query.families.is_empty() {
        if !query.families.contains(&HistoryFamily::Turns) {
            sql.push_str(" AND 0");
        }
    } else if !query.families.is_empty() {
        let mut prefixes = Vec::new();
        for f in &query.families {
            prefixes.extend(family_prefixes(*f));
        }
        sql.push_str(" AND (");
        sql.push_str(&vec!["e.kind LIKE ?"; prefixes.len()].join(" OR "));
        sql.push(')');
        for prefix in prefixes {
            params.push(Value::Text(format!("{prefix}%")));
        }
    }
}

fn family_prefixes(f: HistoryFamily) -> Vec<&'static str> {
    match f {
        HistoryFamily::Identity => vec!["project.", "principal.", "profile.", "grant.", "alias."],
        HistoryFamily::Sessions => vec![
            "session.prepared",
            "session.activated",
            "session.ended",
            "session.revoked",
            "credential.",
        ],
        HistoryFamily::Messages => vec!["message."],
        HistoryFamily::Decisions => vec!["decision."],
        HistoryFamily::Turns => vec!["session.turn", "capture."],
        HistoryFamily::Processes => vec!["process."],
        HistoryFamily::WorkingState => vec!["working_state."],
        HistoryFamily::Cursors => vec!["cursor."],
        HistoryFamily::Effects => vec!["effect.", "integration."],
        HistoryFamily::Import => vec!["import.", "legacy."],
        HistoryFamily::Recovery => vec!["recovery.", "erasure.", "backup."],
    }
}

pub(super) fn normalize(query: &mut HistoryQuery) {
    query.kinds.sort_by_key(|kind| query::kind_name(*kind));
    query.kinds.dedup();
    query.families.sort_by_key(|family| format!("{family:?}"));
    query.families.dedup();
}
/// A published turn's prose without its chat text: the decision and paths that
/// validation keeps within 64 KiB, so metadata pages stay small.
fn without_chat(doc: &str) -> StoreResult<String> {
    let mut prose: serde_json::Value = serde_json::from_str(doc).map_err(invalid)?;
    if let Some(fields) = prose.as_object_mut() {
        fields.remove("text");
    }
    Ok(prose.to_string())
}
