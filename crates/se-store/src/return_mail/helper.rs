//! Helpers started on a paired machine, kept until their sender hears the end.
//! The sender's notice and the end of the wait are one commit.
use super::*;
use se_types::remote::{RemoteAgentAddress, RemoteTarget};

/// The first schema that keeps these rows.
const SCHEMA: u32 = 23;
const NAME_BYTES: usize = 64;

pub(super) fn started(
    c: &Connection,
    h: &EventHeader,
    record: &RemoteHelper,
    seq: i64,
) -> StoreResult<()> {
    let label = |text: &str| {
        !text.is_empty() && text.len() <= NAME_BYTES && !text.contains(char::is_control)
    };
    if crate::connection::info(c)?.schema_version < SCHEMA
        || h.scope != Scope::Project(record.source.project.clone())
        || h.actor != Actor::Agent(record.source.agent.clone())
        || h.session.is_none()
        || !label(&record.alias)
        || !label(&record.name)
    {
        return Err(denied());
    }
    c.execute(
        "INSERT INTO remote_helpers(source_address,peer_host,target,session_id,facts,event_seq) VALUES(?,?,?,?,?,?)",
        rusqlite::params![
            encode(&record.source)?,
            encode(&record.peer)?,
            encode(&record.target)?,
            key(record.session.as_str())?,
            encode(record)?,
            seq
        ],
    )
    .map_err(sql)?;
    Ok(())
}

pub(super) fn ended(c: &Connection, h: &EventHeader, helper: &RemoteHelperId) -> StoreResult<()> {
    if crate::connection::info(c)?.schema_version < SCHEMA
        || h.scope != Scope::Project(helper.source.project.clone())
        || !matches!(h.actor, Actor::Human(_))
        || h.session.is_some()
    {
        return Err(denied());
    }
    let waiting = c
        .execute(
            "DELETE FROM remote_helpers WHERE source_address=? AND peer_host=? AND target=? AND session_id=?",
            rusqlite::params![
                encode(&helper.source)?,
                encode(&helper.peer)?,
                encode(&helper.target)?,
                key(helper.session.as_str())?
            ],
        )
        .map_err(sql)?;
    if waiting == 1 { Ok(()) } else { Err(denied()) }
}

/// A helper's wait ends only together with the one notice that tells its
/// sender, so neither can be kept without the other.
pub(super) fn validate_endings(batch: &AtomicBatch) -> StoreResult<()> {
    let Some(helper) = batch.events.iter().find_map(|event| match &event.body {
        EventBody::RemoteMailboxRecorded {
            change: MailboxChange::HelperEnded { helper },
        } => Some(helper),
        _ => None,
    }) else {
        return Ok(());
    };
    let told = batch.events.len() == 2
        && batch.request.is_some()
        && matches!(
            &batch.events[0].body,
            EventBody::MessageSent { recipient: Actor::Agent(agent), .. }
                if *agent == helper.source.agent
        );
    if told { Ok(()) } else { Err(denied()) }
}

/// Nobody is left to tell once the sender is retired.
pub(crate) fn sender_retired(
    c: &Connection,
    scope: &Scope,
    agent: &se_types::AgentId,
) -> StoreResult<()> {
    let Scope::Project(project) = scope else {
        return Ok(());
    };
    if crate::connection::info(c)?.schema_version < SCHEMA {
        return Ok(());
    }
    c.execute(
        "DELETE FROM remote_helpers WHERE json_extract(source_address,'$.project')=? AND json_extract(source_address,'$.agent')=?",
        rusqlite::params![project.as_str(), agent.as_str()],
    )
    .map_err(sql)?;
    Ok(())
}

/// How one temporary agent ended here.
pub struct HelperEnding {
    pub reason: RetirementReason,
    /// The completion notice committed with the retirement.
    pub notice: se_types::Read<String>,
}

impl ReadPhase {
    /// The helpers `source` still waits on, oldest first after event `after`.
    pub fn remote_helper_page(
        &self,
        source: &RemoteAgentAddress,
        after: u64,
        limit: u16,
    ) -> StoreResult<(Vec<(RemoteHelper, u64)>, bool)> {
        ready(&self.info)?;
        if !(1..=20).contains(&limit) {
            return Err(invalid("remote helper page limit"));
        }
        if self.info.schema_version < SCHEMA {
            return Ok((Vec::new(), false));
        }
        super::mail_routes::facts_page(
            &self.db,
            "SELECT facts,event_seq FROM remote_helpers WHERE source_address=? AND event_seq>? ORDER BY event_seq LIMIT ?",
            source,
            after,
            limit,
        )
    }

    /// Whether any helper still has a waiting sender, or this `source` does.
    pub(super) fn has_remote_helpers(
        &self,
        source: Option<&RemoteAgentAddress>,
    ) -> StoreResult<bool> {
        if self.info.schema_version < SCHEMA {
            return Ok(false);
        }
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_helpers WHERE ?1 IS NULL OR source_address=?1)",
                [source.map(encode).transpose()?],
                |r| r.get(0),
            )
            .map_err(sql)
    }

    /// How a temporary agent of this store ended; `None` until it is retired.
    pub fn helper_ending(&self, helper: &RemoteTarget) -> StoreResult<Option<HelperEnding>> {
        ready(&self.info)?;
        if self.info.schema_version < 17 {
            return Ok(None);
        }
        let (project, agent) =
            crate::remote::principal_key(&self.db, &helper.project, &helper.agent)?;
        let retired: Option<i64> = self
            .db
            .query_row(
                "SELECT retired_seq FROM principals WHERE project_id=? AND principal_id=?",
                rusqlite::params![project, agent],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?
            .flatten();
        let Some(retired) = retired else {
            return Ok(None);
        };
        let event = crate::read::load_event(&self.db, retired, &self.info)?;
        let EventBody::AgentRetired { reason, .. } = event.body else {
            return Err(fail(
                StoreErrorCode::Unreadable,
                "the retirement recorded for this temporary agent is not a retirement event",
            ));
        };
        Ok(Some(HelperEnding {
            reason,
            notice: self.retirement_notice(retired)?,
        }))
    }

    /// The host's own completion notice from the commit that retired an agent.
    fn retirement_notice(&self, retired: i64) -> StoreResult<se_types::Read<String>> {
        let absent = |checked: &str| se_types::Read::Absent {
            checked: checked.into(),
        };
        let notice: Option<i64> = self
            .db
            .query_row(
                "SELECT e.seq FROM operation_events r JOIN operation_events o ON o.operation_id=r.operation_id JOIN events e ON e.seq=o.event_seq WHERE r.event_seq=?1 AND e.kind='message.sent' ORDER BY o.ordinal LIMIT 1",
                [retired],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        let Some(notice) = notice else {
            return Ok(absent("it was retired without a completion notice"));
        };
        let event = crate::read::load_event(&self.db, notice, &self.info)?;
        Ok(match event.body {
            EventBody::MessageSent {
                body: StoredText::Present(value),
                ..
            } if event.header.door == Door::Host => se_types::Read::Present { value },
            EventBody::MessageSent {
                body: StoredText::Erased { .. },
                ..
            } => absent("its completion notice was forgotten on that machine"),
            _ => absent("the mail sent when it was retired is not a completion notice"),
        })
    }
}
