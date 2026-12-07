use super::*;
impl SqliteSnapshot {
    pub fn import_run(&self, id: RecordId) -> StoreResult<Read<ProjectionRecord>> {
        self.import_owner()?;
        self.head(
            "import_runs",
            "import_id=?",
            &[id.as_bytes()],
            Some("first_seq"),
        )
    }
    pub fn import_source(
        &self,
        id: RecordId,
        family: ImportFamily,
        source_key: &[u8],
    ) -> StoreResult<Read<ProjectionRecord>> {
        self.import_owner()?;
        let tag = serde_json::to_value(family).map_err(invalid)?;
        let tag = tag.as_str().ok_or_else(|| invalid("import family tag"))?;
        self.head(
            "import_progress",
            "import_id=? AND family=? AND source_key=?",
            &[id.as_bytes(), &tag, &source_key],
            None,
        )
    }
    pub fn import_legacy(
        &self,
        id: RecordId,
        family: ImportFamily,
        legacy_id: &str,
    ) -> StoreResult<Read<StoredEvent>> {
        self.import_owner()?;
        let tag = serde_json::to_value(family).map_err(invalid)?;
        let tag = tag.as_str().ok_or_else(|| invalid("import family tag"))?;
        let seq:Option<i64>=self.db.query_row("SELECT imported_seq FROM legacy_ids WHERE import_id=? AND family=? AND legacy_id=?",rusqlite::params![id.as_bytes().as_slice(),tag,legacy_id],|r|r.get(0)).optional().map_err(sql)?;
        match seq {
            Some(seq) => Ok(Read::Present {
                value: self.record(seq)?,
            }),
            None => Ok(self.absent("legacy source row")),
        }
    }
    fn import_owner(&self) -> StoreResult<()> {
        if !matches!(self.scope.visibility, Visibility::Owner)
            || !matches!(self.scope.admission.actor, Actor::Human(_))
            || self.scope.admission.session.is_some()
        {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "user-history import is owner-only",
            ));
        }
        Ok(())
    }
    pub(super) fn read_import_progress(
        &mut self,
        id: RecordId,
        budget: ReadBudget,
    ) -> StoreResult<Page<ImportCheckpoint>> {
        self.import_owner()?;
        let deadline = query::deadline(&budget)?;
        let binding = format!("live:import-source-key:{}", codec::encode(&id)?);
        let (h, after) = self.window(&budget, &binding, true)?;
        // The numeric cursor names the immutable checkpoint carrying its typed
        // last key. Updates of that source cannot change the continuation key,
        // and legacy source keys never need to fit inside a wire cursor.
        let previous = if after == 0 {
            None
        } else {
            let event = self.record(i64::try_from(after).map_err(invalid)?)?;
            let EventBody::ImportProgress { checkpoint, .. } = event.body else {
                return Err(fail(
                    StoreErrorCode::CursorInvalid,
                    "import cursor is not a checkpoint",
                ));
            };
            if checkpoint.import != id {
                return Err(fail(
                    StoreErrorCode::CursorInvalid,
                    "import cursor names another run",
                ));
            }
            Some(checkpoint)
        };
        let mut params = vec![rusqlite::types::Value::Blob(id.as_bytes().to_vec())];
        let mut sql =
            "SELECT revision,last_seq,last_seq FROM import_progress WHERE import_id=?".to_string();
        if let Some(previous) = previous {
            let family = serde_json::to_value(previous.family).map_err(invalid)?;
            let family = family
                .as_str()
                .ok_or_else(|| invalid("import family tag"))?;
            sql.push_str(" AND (family,source_key)>(?,?)");
            params.push(rusqlite::types::Value::Text(family.into()));
            params.push(rusqlite::types::Value::Blob(previous.source_key));
        }
        sql.push_str(" ORDER BY family,source_key LIMIT ?");
        params.push(rusqlite::types::Value::Integer(
            i64::from(budget.page.limit.get()) + 1,
        ));
        let rows = self.query_seqs_before(&sql, params, deadline)?;
        let (items, bytes, last, stop) = page::collect_page_rows(
            rows,
            &budget,
            after,
            deadline,
            "first import checkpoint exceeds bytes",
            |(revision, seq, _)| {
                let event = self.record(seq)?;
                let cost = query::event_size(&event)?;
                let EventBody::ImportProgress { mut checkpoint, .. } = event.body else {
                    return Err(fail(
                        StoreErrorCode::ProjectionInconsistent,
                        "import checkpoint head has another kind",
                    ));
                };
                if checkpoint.import != id {
                    return Err(fail(
                        StoreErrorCode::ProjectionInconsistent,
                        "import checkpoint head has another run",
                    ));
                }
                checkpoint.expected = Expected::Revision(codec::revision(revision)?);
                Ok((checkpoint, cost, seq as u64))
            },
        )?;
        self.page(
            items,
            &budget,
            &binding,
            page::PageFacts {
                h,
                after: 0,
                last,
                bytes,
                stop,
                remaining: None,
            },
        )
    }
}
impl crate::import::ImportSnapshot for SqliteSnapshot {
    fn import_root_claim(
        &mut self,
        canonical_key: &[u8],
    ) -> StoreResult<Option<se_types::ProjectId>> {
        self.import_owner()?;
        if self.scope.admission.scope != Scope::Registry {
            return Err(fail(
                StoreErrorCode::ScopeMismatch,
                "source root adoption requires owner registry scope",
            ));
        }
        let project: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT project_id FROM roots WHERE canonical_key=?",
                [canonical_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        project
            .map(|id| crate::identity::project_from_key(&self.db, &id))
            .transpose()
    }
}
