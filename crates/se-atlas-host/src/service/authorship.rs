//! Who made an indexed change, stored only when someone witnessed it.
//!
//! Two witnesses count. An edit hook says an agent is about to change a file:
//! that intent stays in memory and names an author only if the file then
//! really changes, soon after, with no other agent about to edit it. A
//! captured edit says a provider's edit succeeded at a given time: it names
//! the author of the one change seen around that time. An intent whose edit
//! never lands expires and leaves nothing behind.
//!
//! A change nobody witnessed has no `authors` row. One whose evidence names
//! rival agents keeps an explicit `Unknown`, so later evidence cannot turn a
//! dispute into a guess.
use crate::service::{dirty::DirtyPath, error::sqlite, root::Shared};
use rusqlite::{Connection, params};
use se_atlas::index::{extract::file_key, store::now_unix_ms};
use se_types::{
    AgentId, Result,
    code::{AtlasText as _, AuthorHint, CapturedEdit},
};
use std::time::{Duration, Instant};

/// How long after its hook an edit may land and still be that agent's.
const INTENT_TTL: Duration = Duration::from_secs(30);
/// The longest a change may wait for the writer and still be judged: every
/// intent that could dispute it is kept this much longer than its own life.
const MAX_LAG: Duration = Duration::from_secs(60);
const MAX_INTENTS: usize = 256;
/// Intents kept per agent and file; only that agent's own claim needs them.
const MAX_REPEATS: usize = 4;
/// A captured edit's change is observed between these offsets of its
/// completion: the provider may log late, and the writer debounces.
const CAPTURE_BEFORE_MS: i64 = 2_000;
const CAPTURE_AFTER_MS: i64 = 3_000;
/// Captured edits waiting for a change the writer has not committed yet.
const MAX_CLAIMS: usize = 256;
/// Changes to one file judged per captured edit; past it nothing is claimed.
const MAX_CANDIDATES: usize = 16;
/// Newest attributed changes a heads-up reads for one file.
const MAX_RECENT: i64 = 128;

#[derive(Debug)]
struct Intent {
    path: String,
    agent: AgentId,
    name: Option<String>,
    at: Instant,
}

/// One captured edit of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Claim {
    path: String,
    agent: AgentId,
    name: Option<String>,
    evidence: se_types::EventId,
    completed_unix_ms: i64,
}

/// Evidence waiting for the change it explains. Bounded, and never stored.
#[derive(Debug, Default)]
pub(crate) struct Witnesses {
    intents: Vec<Intent>,
    claims: Vec<Claim>,
    /// An intent the full list refused may name any file, so until it would
    /// have expired no change is attributed from the intents that did fit.
    blind_until: Option<Instant>,
}

impl Witnesses {
    /// `agent` is about to edit `path`.
    fn expect(&mut self, path: String, agent: AgentId, name: Option<String>, now: Instant) {
        self.intents
            .retain(|held| now.saturating_duration_since(held.at) <= INTENT_TTL + MAX_LAG);
        let same = |held: &Intent| held.path == path && held.agent == agent;
        if self.intents.iter().filter(|held| same(held)).count() >= MAX_REPEATS
            && let Some(oldest) = self.intents.iter().position(same)
        {
            self.intents.remove(oldest);
        }
        if self.intents.len() >= MAX_INTENTS {
            self.blind_until = Some(now + INTENT_TTL);
            return;
        }
        self.intents.push(Intent {
            path,
            agent,
            name,
            at: now,
        });
    }

    /// The author of a change to `path` first seen at `since` and committed
    /// at `now`, or `None` when no hook announced it. The intents it proves
    /// are spent; disputed ones stay, since the other edit may still land.
    fn author(&mut self, path: &str, since: Instant, now: Instant) -> Option<AuthorHint> {
        if now.saturating_duration_since(since) > MAX_LAG {
            return None;
        }
        let live = |held: &Intent| {
            held.path == path && since.saturating_duration_since(held.at) <= INTENT_TTL
        };
        let mut found = self.intents.iter().filter(|held| live(held));
        let first = found.next()?;
        if found.any(|held| held.agent != first.agent) {
            return Some(AuthorHint::Unknown);
        }
        if self.blind_until.is_some_and(|until| since <= until) {
            return None;
        }
        // An intent newer than the change cannot have made it.
        let proven = |held: &Intent| live(held) && held.at <= since;
        let author =
            self.intents
                .iter()
                .rfind(|held| proven(held))
                .map(|held| AuthorHint::Witnessed {
                    agent: held.agent.clone(),
                    name: held.name.clone(),
                })?;
        self.intents.retain(|held| !proven(held));
        Some(author)
    }

    fn defer(&mut self, claim: Claim) {
        if self.claims.contains(&claim) {
            return;
        }
        if self.claims.len() >= MAX_CLAIMS {
            self.claims.remove(0);
        }
        self.claims.push(claim);
    }

    fn claims_of(&mut self, path: &str) -> Vec<Claim> {
        self.claims
            .extract_if(.., |held| held.path == path)
            .collect()
    }
}

/// Note that `agent` is about to edit the repository-relative `path`.
pub(super) fn expect(
    shared: &Shared,
    path: &str,
    agent: &AgentId,
    name: Option<String>,
) -> Result<()> {
    shared
        .witnesses()?
        .expect(path.to_owned(), agent.clone(), name, Instant::now());
    Ok(())
}

/// Attribute the change `generation` that committing `path` recorded, if it
/// recorded one, then retry the captured edits that waited for it.
pub(super) fn settle(
    shared: &Shared,
    conn: &Connection,
    path: &DirtyPath,
    generation: Option<i64>,
) -> Result<()> {
    let (hint, claims) = {
        let mut witnesses = shared.witnesses()?;
        let hint =
            generation.and_then(|_| witnesses.author(&path.path, path.since, Instant::now()));
        (hint, witnesses.claims_of(&path.path))
    };
    if let (Some(generation), Some(hint)) = (generation, hint) {
        store(conn, generation, &hint).map_err(|e| sqlite(&e))?;
    }
    for claim in claims {
        if !explain(conn, &claim).map_err(|e| sqlite(&e))? && claim.is_open() {
            shared.witnesses()?.defer(claim);
        }
    }
    Ok(())
}

/// Weigh one captured edit against the changes already indexed. A file with
/// changes still pending waits for them, so an older change is never blamed.
pub(super) fn claim(shared: &Shared, conn: &Connection, edit: &CapturedEdit) -> Result<()> {
    for path in &edit.paths {
        let claim = Claim {
            path: path.as_str().to_owned(),
            agent: edit.agent.clone(),
            name: edit.name.clone(),
            evidence: edit.evidence.clone(),
            completed_unix_ms: edit.completed_unix_ms,
        };
        let pending = shared.dirty()?.holds(&claim.path);
        if (pending || !explain(conn, &claim).map_err(|e| sqlite(&e))?) && claim.is_open() {
            shared.witnesses()?.defer(claim);
        }
    }
    Ok(())
}

impl Claim {
    /// Whether the change it explains may still be on its way to the store.
    fn is_open(&self) -> bool {
        let lag = i64::try_from(MAX_LAG.as_millis()).unwrap_or(i64::MAX);
        now_unix_ms().saturating_sub(self.completed_unix_ms) <= lag
    }

    fn hint(&self) -> AuthorHint {
        AuthorHint::Captured {
            agent: self.agent.clone(),
            name: self.name.clone(),
            evidence: self.evidence.clone(),
        }
    }
}

/// A change to the claimed file near the edit's completion.
struct Candidate {
    generation: i64,
    observed: i64,
    /// `None` while nobody is known to have made it.
    author: Option<AuthorHint>,
}

/// Whether `claim` is accounted for by the changes near its completion:
/// attributed, already explained, or too ambiguous to attribute. False when
/// no change is there yet.
fn explain(conn: &Connection, claim: &Claim) -> rusqlite::Result<bool> {
    let near = candidates(conn, claim)?;
    if near.is_empty() {
        return Ok(false);
    }
    if near.len() > MAX_CANDIDATES {
        return Ok(true);
    }
    let own = |found: &&Candidate| {
        let author = found.author.as_ref().and_then(AuthorHint::agent);
        author.is_some_and(|(agent, _)| *agent == claim.agent)
    };
    // The change this agent's own hook announced, now confirmed.
    let announced = near
        .iter()
        .filter(own)
        .filter(|found| matches!(found.author, Some(AuthorHint::Witnessed { .. })))
        .min_by_key(|found| found.observed.abs_diff(claim.completed_unix_ms));
    if let Some(found) = announced {
        store(conn, found.generation, &claim.hint())?;
        return Ok(true);
    }
    // Two quick edits of one agent can land in one change.
    if near
        .iter()
        .filter(own)
        .any(|found| found.observed >= claim.completed_unix_ms)
    {
        return Ok(true);
    }
    let mut open = near.iter().filter(|found| found.author.is_none());
    match (open.next(), open.next()) {
        (Some(only), None) => store(conn, only.generation, &claim.hint())?,
        (Some(_), Some(_)) => {}
        // Every change near this edit is credited to someone else, so one of
        // them holds both agents' work: name nobody.
        (None, _) => {
            for found in near.iter().filter(|found| !own(found)) {
                store(conn, found.generation, &AuthorHint::Unknown)?;
            }
        }
    }
    Ok(true)
}

fn candidates(conn: &Connection, claim: &Claim) -> rusqlite::Result<Vec<Candidate>> {
    // One generation holds one file's changes; its first row stands for it.
    // A removal is never the result of an edit that left the file there.
    let mut select = conn.prepare_cached(
        "SELECT c.generation, g.observed_unix_ms, a.hint_json
         FROM changes c JOIN generations g ON g.generation = c.generation
         LEFT JOIN authors a ON a.generation = c.generation AND a.ordinal = 0
         WHERE c.file_key = ?1 AND c.ordinal = 0 AND c.current_hash IS NOT NULL
           AND g.observed_unix_ms BETWEEN ?2 AND ?3
         ORDER BY c.generation DESC LIMIT ?4",
    )?;
    let rows = select.query_map(
        params![
            file_key(&claim.path).as_slice(),
            claim.completed_unix_ms.saturating_sub(CAPTURE_BEFORE_MS),
            claim.completed_unix_ms.saturating_add(CAPTURE_AFTER_MS),
            MAX_CANDIDATES as i64 + 1,
        ],
        |row| {
            Ok(Candidate {
                generation: row.get(0)?,
                observed: row.get(1)?,
                author: row.get::<_, Option<String>>(2)?.map(|json| parse(&json)),
            })
        },
    )?;
    rows.collect()
}

/// A stored hint this version cannot read names nobody.
pub(super) fn parse(json: &str) -> AuthorHint {
    serde_json::from_str(json).unwrap_or(AuthorHint::Unknown)
}

fn store(conn: &Connection, generation: i64, hint: &AuthorHint) -> rusqlite::Result<()> {
    let json = serde_json::to_string(hint)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    conn.prepare_cached(
        "INSERT OR REPLACE INTO authors(generation, ordinal, resolved_at_generation, hint_json)
         SELECT ?1, 0, generation, ?2 FROM meta WHERE singleton = 1",
    )?
    .execute(params![generation, json])?;
    Ok(())
}

/// The newest attributed change per agent to `path` at or after `since`
/// (Unix milliseconds), newest first, leaving `except` out.
pub(super) fn recent(
    conn: &Connection,
    path: &str,
    since: i64,
    except: Option<&AgentId>,
) -> rusqlite::Result<Vec<RecentEdit>> {
    let mut select = conn.prepare_cached(
        "SELECT a.hint_json, g.observed_unix_ms
         FROM changes c JOIN generations g ON g.generation = c.generation
         JOIN authors a ON a.generation = c.generation AND a.ordinal = 0
         WHERE c.file_key = ?1 AND c.ordinal = 0 AND g.observed_unix_ms >= ?2
         ORDER BY c.generation DESC LIMIT ?3",
    )?;
    let rows = select.query_map(
        params![file_key(path).as_slice(), since, MAX_RECENT],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
    )?;
    let mut found: Vec<RecentEdit> = Vec::new();
    for row in rows {
        let (json, at_unix_ms) = row?;
        let hint = parse(&json);
        let Some((agent, name)) = hint.agent() else {
            continue;
        };
        if except != Some(agent) && found.iter().all(|seen| seen.agent != *agent) {
            found.push(RecentEdit {
                agent: agent.clone(),
                name: name.to_owned(),
                at_unix_ms,
            });
        }
    }
    Ok(found)
}

/// An agent's latest witnessed edit of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecentEdit {
    pub(crate) agent: AgentId,
    pub(crate) name: String,
    pub(crate) at_unix_ms: i64,
}

/// The latest edit of every file changed since `since` (Unix milliseconds),
/// newest first, whoever made it. A rebuild or a checkout edits no one file.
pub(super) fn latest(
    conn: &Connection,
    since: i64,
    limit: usize,
) -> rusqlite::Result<Vec<LatestEdit>> {
    let mut select = conn.prepare_cached(
        "SELECT c.path, max(c.generation), g.observed_unix_ms, a.hint_json
         FROM changes c JOIN generations g ON g.generation = c.generation
         LEFT JOIN authors a ON a.generation = c.generation AND a.ordinal = 0
         WHERE c.path IS NOT NULL AND c.bulk_json IS NULL AND g.observed_unix_ms >= ?1
         GROUP BY c.path ORDER BY max(c.generation) DESC LIMIT ?2",
    )?;
    let rows = select.query_map(
        params![since, i64::try_from(limit).unwrap_or(i64::MAX)],
        |row| {
            let author = row
                .get::<_, Option<String>>(3)?
                .map_or(AuthorHint::Unknown, |json| parse(&json));
            Ok(LatestEdit {
                path: row.get(0)?,
                at_unix_ms: row.get(2)?,
                author,
            })
        },
    )?;
    rows.collect()
}

/// A file's latest edit, and who made it when that was seen.
pub(crate) struct LatestEdit {
    pub(crate) path: String,
    pub(crate) at_unix_ms: i64,
    pub(crate) author: AuthorHint,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(n: u8) -> Result<AgentId> {
        AgentId::from_parts(1_700_000_000_000, [n; 10])
    }

    fn named(hint: Option<&AuthorHint>) -> Option<&str> {
        hint.and_then(AuthorHint::agent).map(|(_, name)| name)
    }

    /// Protects: an intent is spent on the one change it announced, and never
    /// explains a change from before it, after it, or past its life.
    #[test]
    fn an_intent_names_only_the_change_that_follows_it_in_time() -> Result<()> {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut held = Witnesses::default();
        held.expect("a.rs".into(), agent(1)?, Some("writer".into()), at(10));
        assert_eq!(held.author("a.rs", at(9), at(11)), None);
        assert_eq!(held.author("b.rs", at(11), at(11)), None);
        let found = held.author("a.rs", at(11), at(12));
        assert_eq!(named(found.as_ref()), Some("writer"));
        assert_eq!(held.author("a.rs", at(12), at(12)), None);

        held.expect("a.rs".into(), agent(1)?, None, at(20));
        assert_eq!(held.author("a.rs", at(51), at(51)), None);
        // A change the writer reached too late may have lost its rivals.
        held.expect("a.rs".into(), agent(1)?, None, at(60));
        assert_eq!(held.author("a.rs", at(61), at(130)), None);
        Ok(())
    }

    /// Protects: two agents about to edit one file leave every change in that
    /// time unattributed, whichever edit lands first.
    #[test]
    fn rival_intents_name_nobody_until_one_expires() -> Result<()> {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut held = Witnesses::default();
        held.expect("a.rs".into(), agent(1)?, None, at(0));
        held.expect("a.rs".into(), agent(2)?, None, at(20));
        assert_eq!(
            held.author("a.rs", at(19), at(21)),
            Some(AuthorHint::Unknown)
        );
        assert_eq!(
            held.author("a.rs", at(22), at(22)),
            Some(AuthorHint::Unknown)
        );
        let left = held.author("a.rs", at(31), at(31));
        assert_eq!(
            left.as_ref().and_then(AuthorHint::agent).map(|(a, _)| a),
            Some(&agent(2)?)
        );
        Ok(())
    }

    /// Protects: a full list never credits one agent because a rival's intent
    /// did not fit, and stays bounded.
    #[test]
    fn a_full_list_attributes_nothing_until_the_refused_intent_expires() -> Result<()> {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut held = Witnesses::default();
        for n in 0..MAX_INTENTS {
            held.expect(format!("f{n}"), agent(1)?, None, at(0));
        }
        held.expect("f0".into(), agent(2)?, None, at(1));
        assert_eq!(held.intents.len(), MAX_INTENTS);
        assert_eq!(held.author("f0", at(2), at(2)), None);
        for _ in 0..MAX_REPEATS * 2 {
            held.expect("f1".into(), agent(1)?, None, at(120));
        }
        assert_eq!(held.intents.len(), MAX_REPEATS);
        assert!(named(held.author("f1", at(121), at(121)).as_ref()).is_some());
        Ok(())
    }
}
