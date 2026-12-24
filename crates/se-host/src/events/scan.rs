//! Bounded store scanning, multi-project pagination, and cursor/authority
//! verification for `events.subscribe`.
//!
//! Every scan captures `StoreInfo` (`upper_seq`) and the scoped project list
//! from the SAME pinned SQLite snapshot so concurrent commits landing between
//! per-project snapshots can never advance the stream cursor past unread
//! projects. Cross-project buffering is strictly bounded by both event count
//! and estimated byte budget.
use super::{
    EventPushFrame,
    admit::{AdmittedSubscribe, SubscribePrincipal},
    changes,
    cursor::{self, Position},
    project,
};
use crate::runtime::{HostedRouter, admission::AdmissionContext};
use se_core::store_error::store_error;
use se_store::{
    Actor, Admission, EventKind, HistoryDirection, HistoryQuery, ReadScope, ReadStore, Scope,
    Snapshot, StoreInfo, StorePosition, TranscriptFilter, Visibility,
};
use se_types::{ProjectId, Result};
use std::{sync::Arc, time::Duration};

const SCAN_LIMIT: u32 = 128;
const SCAN_BYTES: u32 = 2 * 1024 * 1024;
const SCAN_DEADLINE_SECS: u64 = 5;
const PROJECT_PAGE_LIMIT: u32 = 256;
const MAX_PROJECT_PAGES: usize = 64;
/// What a frame weighs besides its event ID and payload, estimated.
const CURSOR_BYTES: usize = 192;
const FRAME_BYTES: usize = 128;

pub(crate) struct ScanOutcome {
    pub(crate) frames: Vec<EventPushFrame>,
    pub(crate) next: Position,
    pub(crate) safe_cursor: String,
    pub(crate) has_more: bool,
}

/// One frame with the stored event it came from and its estimated size.
struct Found {
    seq: u64,
    bytes: usize,
    frame: EventPushFrame,
}

impl Found {
    fn new(seq: u64, frame: EventPushFrame) -> Self {
        let bytes = CURSOR_BYTES
            + frame.event_id.as_str().len()
            + frame.payload.to_string().len()
            + FRAME_BYTES;
        Self { seq, bytes, frame }
    }
}

struct SourceScan {
    items: Vec<Found>,
    truncated_at: Option<u64>,
    saw_newer: bool,
}

struct ScanWindow<'a> {
    context: &'a AdmissionContext,
    sub: &'a AdmittedSubscribe,
    kinds: &'a [EventKind],
    since: Option<&'a StorePosition>,
}

/// Where a stream starts, and what every later cursor of it is bound to.
pub(crate) struct StreamStart {
    pub(crate) info: StoreInfo,
    pub(crate) position: Position,
    pub(crate) cursor: String,
    /// The caller's cursor names live changes this host no longer has.
    pub(crate) live_expired: bool,
}

pub(crate) async fn resolve_start_cursor(
    router: &HostedRouter,
    sub: &AdmittedSubscribe,
) -> Result<StreamStart> {
    router.check_open()?;
    let context = router.context.clone();
    let reader = Arc::clone(&router.execution.reader);
    let after = sub.after_cursor.clone();
    let live_head = sub.wants_live().then(|| router.execution.live.head());
    let deadline = crate::runtime::serve::options(Duration::from_secs(SCAN_DEADLINE_SECS))?;
    router
        .execution
        .blocking
        .run_owned(&deadline, move || {
            let phase = context.reads.read_phase().map_err(|e| store_error(&e))?;
            let res = (|| {
                context.check_generation(&phase)?;
                let info = reader.info().map_err(|e| store_error(&e))?;
                let head_seq = info.head.as_ref().map_or(0, StorePosition::sequence);
                let resume = after
                    .as_deref()
                    .map(|raw| cursor::decode_and_verify(raw, &info, context.generation))
                    .transpose()?;
                let position = Position {
                    seq: resume.map_or(head_seq, |resume| resume.position.seq),
                    live: live_head
                        .map(|head| resume.and_then(|r| r.position.live).unwrap_or(head)),
                };
                // Initialize heartbeat at the start (caller's input cursor on replay,
                // or the head on fresh tail) so heartbeats never advance ahead of coverage.
                Ok(StreamStart {
                    cursor: cursor::encode(&info, context.generation, position)?,
                    position,
                    live_expired: live_head.is_some() && resume.is_some_and(|r| r.live_expired),
                    info,
                })
            })();
            crate::runtime::executor::close_read(res, phase.close())
        })
        .await
}

pub(crate) async fn verify_live_authority(
    router: &HostedRouter,
    sub: &AdmittedSubscribe,
) -> Result<()> {
    router.check_open()?;
    let SubscribePrincipal::Session {
        secret,
        purpose,
        external_peer,
        ..
    } = &sub.principal
    else {
        return Ok(());
    };
    let context = router.context.clone();
    let secret = Arc::clone(secret);
    let purpose = *purpose;
    let external_peer = external_peer.clone();
    let deadline = crate::runtime::serve::options(Duration::from_secs(SCAN_DEADLINE_SECS))?;
    router
        .execution
        .blocking
        .run_owned(&deadline, move || {
            let phase = context.reads.read_phase().map_err(|e| store_error(&e))?;
            let res = (|| {
                context.check_generation(&phase)?;
                if purpose == crate::external::EXTERNAL_SESSION_CAPABILITY {
                    let peer = external_peer.as_ref().ok_or_else(|| {
                        se_types::SeError::invalid(
                            "external seat",
                            "native peer identity proof for external session subscription",
                        )
                    })?;
                    context
                        .external_session_for_peer(&phase, peer, &secret)
                        .map(drop)
                } else {
                    context.verify_session(&phase, &secret).map(drop)
                }
            })();
            crate::runtime::executor::close_read(res, phase.close())
        })
        .await
}

pub(crate) async fn scan_events(
    router: &HostedRouter,
    sub: Arc<AdmittedSubscribe>,
    after: Position,
    max_items: usize,
) -> Result<ScanOutcome> {
    router.check_open()?;
    let context = router.context.clone();
    let deadline = crate::runtime::serve::options(Duration::from_secs(SCAN_DEADLINE_SECS))?;
    router
        .execution
        .blocking
        .run_owned(&deadline, move || {
            scan_events_blocking(&context, &sub, after, max_items)
        })
        .await
}

fn scan_events_blocking(
    context: &AdmissionContext,
    sub: &AdmittedSubscribe,
    after: Position,
    max_items: usize,
) -> Result<ScanOutcome> {
    let phase = context.reads.read_phase().map_err(|e| store_error(&e))?;
    if let Err(err) = verify_scan_phase(context, &sub.principal, &phase) {
        return crate::runtime::executor::close_read(Err(err), phase.close());
    }
    let kinds = project::event_kinds(sub.kinds());
    let (info, projects) = resolve_pinned_inventory(context, phase, sub, !kinds.is_empty())?;
    let at = |seq| Position { seq, ..after };

    let upper_seq = info.head.as_ref().map_or(0, StorePosition::sequence);
    if upper_seq <= after.seq {
        return Ok(ScanOutcome {
            frames: Vec::new(),
            next: at(upper_seq),
            safe_cursor: cursor::encode(&info, context.generation, at(upper_seq))?,
            has_more: false,
        });
    }

    let since = (after.seq > 0)
        .then(|| {
            StorePosition::new_internal(info.id.clone(), info.incarnation, after.seq)
                .map_err(|e| store_error(&e))
        })
        .transpose()?;
    let window = ScanWindow {
        context,
        sub,
        kinds: &kinds,
        since: since.as_ref(),
    };

    let mut collected = Collected::new(upper_seq, max_items);
    for proj in &projects {
        collected.add(read_project_events(&window, proj, collected.upper_seq)?);
    }
    let change_kinds = changes::event_kinds(sub.kinds());
    if !change_kinds.is_empty() {
        collected.add(read_changes(
            &window,
            &change_kinds,
            after.seq,
            collected.upper_seq,
        )?);
    }

    let (found, next_seq, has_more) = collected.finish();
    let frames = with_cursors(found, |seq| {
        cursor::encode(&info, context.generation, at(seq))
    })?;
    Ok(ScanOutcome {
        frames,
        next: at(next_seq),
        safe_cursor: cursor::encode(&info, context.generation, at(next_seq))?,
        has_more,
    })
}

/// Set each frame's cursor. Frames of one stored event share its position, so
/// all but the last point just before it: a reader that stops between them
/// receives that event again rather than never.
fn with_cursors(
    found: Vec<Found>,
    encode: impl Fn(u64) -> Result<String>,
) -> Result<Vec<EventPushFrame>> {
    let mut rest = found.into_iter().peekable();
    let mut frames = Vec::with_capacity(rest.len());
    while let Some(Found { seq, mut frame, .. }) = rest.next() {
        let shared = rest.peek().is_some_and(|next| next.seq == seq);
        frame.cursor = encode(if shared { seq.saturating_sub(1) } else { seq })?;
        frames.push(frame);
    }
    Ok(frames)
}

/// Frames from every source up to one shared position. A source that could not
/// read that far lowers it for all of them.
struct Collected {
    items: Vec<Found>,
    bytes: usize,
    max_items: usize,
    upper_seq: u64,
    truncated: bool,
    saw_newer: bool,
}

impl Collected {
    fn new(upper_seq: u64, max_items: usize) -> Self {
        Self {
            items: Vec::new(),
            bytes: 0,
            max_items: max_items.max(1),
            upper_seq,
            truncated: false,
            saw_newer: false,
        }
    }

    fn add(&mut self, scan: SourceScan) {
        self.saw_newer |= scan.saw_newer;
        if let Some(limit) = scan.truncated_at {
            self.lower(limit);
        }
        self.items.extend(scan.items);
        self.items.retain(|found| found.seq <= self.upper_seq);
        self.items.sort_by_key(|found| found.seq);
        self.bytes = self.items.iter().map(|found| found.bytes).sum();
        self.prune();
    }

    fn lower(&mut self, limit: u64) {
        self.upper_seq = self.upper_seq.min(limit);
        self.truncated = true;
    }

    /// Drop whole events from the end until the batch fits. The oldest event
    /// always stays, with every frame it has.
    fn prune(&mut self) {
        let Some(first) = self.items.first().map(|found| found.seq) else {
            return;
        };
        while self.items.len() > self.max_items || self.bytes > SCAN_BYTES as usize {
            let Some(last) = self.items.last().map(|found| found.seq) else {
                return;
            };
            if last == first {
                return;
            }
            while let Some(found) = self.items.pop_if(|found| found.seq == last) {
                self.bytes = self.bytes.saturating_sub(found.bytes);
            }
            if let Some(frontier) = self.items.last().map(|found| found.seq) {
                self.lower(frontier);
            }
        }
    }

    /// The frames, how far they reach, and whether another scan has more.
    fn finish(self) -> (Vec<Found>, u64, bool) {
        (self.items, self.upper_seq, self.truncated || self.saw_newer)
    }
}

/// Project and agent changes, read as the Owner from the whole home and then
/// held to what this subscriber selected or may see.
fn read_changes(
    window: &ScanWindow<'_>,
    kinds: &[EventKind],
    after_seq: u64,
    upper_seq: u64,
) -> Result<SourceScan> {
    let context = window.context;
    let owner = ReadScope {
        admission: Admission {
            scope: Scope::Registry,
            actor: Actor::Human(context.owner.clone()),
            session: None,
            generation: context.generation.get(),
        },
        visibility: Visibility::Owner,
    };
    let mut snap = context
        .reads
        .read_phase()
        .and_then(|phase| phase.into_snapshot(owner))
        .map_err(|e| store_error(&e))?;
    let read = snap
        .changes(se_store::ChangesQuery {
            project: window.sub.project_filter.as_ref(),
            kinds,
            after: after_seq,
            through: upper_seq,
            limit: SCAN_LIMIT,
            timeout: Duration::from_secs(SCAN_DEADLINE_SECS),
        })
        .map_err(|e| store_error(&e));
    let read = crate::runtime::executor::close_read(read, snap.close())?;
    let session = session_scope(&window.sub.principal);
    let subjects = changes::Subjects {
        project: window.sub.project_filter.as_ref(),
        agent: window.sub.agent_filter.as_ref(),
        session: session.as_ref(),
    };
    let truncated_at = read
        .more
        .then(|| read.items.last())
        .flatten()
        .map(|change| change.event.position.sequence());
    let items = read
        .items
        .iter()
        .filter_map(|change| {
            let frame = changes::frame(change, &subjects)?;
            Some(Found::new(change.event.position.sequence(), frame))
        })
        .collect();
    Ok(SourceScan {
        items,
        truncated_at,
        saw_newer: false,
    })
}

/// The exact session a subscriber is held to; the Owner is held to none.
fn session_scope(principal: &SubscribePrincipal) -> Option<project::SessionScope<'_>> {
    match principal {
        SubscribePrincipal::Owner { .. } => None,
        SubscribePrincipal::Session {
            agent,
            session,
            credential,
            ..
        } => Some(project::SessionScope {
            agent,
            session,
            credential: *credential,
        }),
    }
}

fn verify_scan_phase(
    context: &AdmissionContext,
    principal: &SubscribePrincipal,
    phase: &se_store::ReadPhase,
) -> Result<()> {
    context.check_generation(phase)?;
    if let SubscribePrincipal::Session {
        secret,
        purpose,
        external_peer,
        ..
    } = principal
    {
        if *purpose == crate::external::EXTERNAL_SESSION_CAPABILITY {
            let peer = external_peer.as_ref().ok_or_else(|| {
                se_types::SeError::invalid(
                    "external seat",
                    "native peer identity proof for external session subscription",
                )
            })?;
            context.external_session_for_peer(phase, peer, secret)?;
        } else {
            context.verify_session(phase, secret)?;
        }
    }
    Ok(())
}

/// Capture `StoreInfo` (the common upper watermark) and the scoped project list
/// from the SAME pinned SQLite snapshot so newly registered projects or commits
/// can never fall behind `upper_seq` while missing from the inventory. The list
/// is empty unless `needs_projects`: some kinds are not read by project.
fn resolve_pinned_inventory(
    context: &AdmissionContext,
    phase: se_store::ReadPhase,
    sub: &AdmittedSubscribe,
    needs_projects: bool,
) -> Result<(StoreInfo, Vec<ProjectId>)> {
    let scope = match (&sub.principal, sub.project_filter.as_ref()) {
        (SubscribePrincipal::Owner { human }, Some(project)) => ReadScope {
            admission: Admission {
                scope: Scope::Project(project.clone()),
                actor: Actor::Human(human.clone()),
                session: None,
                generation: context.generation.get(),
            },
            visibility: Visibility::Owner,
        },
        (SubscribePrincipal::Owner { human }, None) => ReadScope {
            admission: Admission {
                scope: Scope::Registry,
                actor: Actor::Human(human.clone()),
                session: None,
                generation: context.generation.get(),
            },
            visibility: Visibility::Owner,
        },
        (
            SubscribePrincipal::Session {
                project,
                agent,
                session,
                ..
            },
            _,
        ) => ReadScope {
            admission: Admission {
                scope: Scope::Project(project.clone()),
                actor: Actor::Agent(agent.clone()),
                session: Some(session.clone()),
                generation: context.generation.get(),
            },
            visibility: Visibility::SelfOnly(agent.clone()),
        },
    };
    let mut snap = phase.into_snapshot(scope).map_err(|e| store_error(&e))?;
    let info = snap.info();
    let list = match (&sub.principal, sub.project_filter.as_ref()) {
        _ if !needs_projects => Ok(Vec::new()),
        (_, Some(project)) => Ok(vec![project.clone()]),
        (SubscribePrincipal::Session { project, .. }, None) => Ok(vec![project.clone()]),
        (SubscribePrincipal::Owner { .. }, None) => enumerate_all_projects(&mut snap),
    };
    let projects = crate::runtime::executor::close_read(list, snap.close())?;
    Ok((info, projects))
}

fn enumerate_all_projects(snap: &mut se_store::SqliteSnapshot) -> Result<Vec<ProjectId>> {
    let mut all = Vec::new();
    let mut next_cursor = None;
    for _ in 0..MAX_PROJECT_PAGES {
        let budget = se_store::read_budget(
            next_cursor.take(),
            PROJECT_PAGE_LIMIT,
            SCAN_BYTES,
            Duration::from_secs(SCAN_DEADLINE_SECS),
        );
        let page = snap.projects(budget).map_err(|e| store_error(&e))?;
        for rec in page.items() {
            match &rec.current.body {
                se_store::EventBody::ProjectRegistered { project, .. }
                | se_store::EventBody::ProjectUpdated { project, .. }
                | se_store::EventBody::ProjectMoved { project, .. } => {
                    all.push(project.clone());
                }
                _ => {}
            }
        }
        match page.next() {
            Some(cursor) => next_cursor = Some(cursor.clone()),
            None => return Ok(all),
        }
    }
    Err(se_core::scope::unreadable(
        "project list",
        "registered project count exceeds all-project stream enumeration cap; pass an explicit project_id",
    ))
}

fn read_project_events(
    window: &ScanWindow<'_>,
    project_id: &ProjectId,
    upper_seq: u64,
) -> Result<SourceScan> {
    let p_phase = window
        .context
        .reads
        .read_phase()
        .map_err(|e| store_error(&e))?;
    let session_scope = session_scope(&window.sub.principal);
    let read_scope = match &window.sub.principal {
        SubscribePrincipal::Owner { human } => ReadScope {
            admission: Admission {
                scope: Scope::Project(project_id.clone()),
                actor: Actor::Human(human.clone()),
                session: None,
                generation: window.context.generation.get(),
            },
            visibility: Visibility::Owner,
        },
        SubscribePrincipal::Session { agent, session, .. } => ReadScope {
            admission: Admission {
                scope: Scope::Project(project_id.clone()),
                actor: Actor::Agent(agent.clone()),
                session: Some(session.clone()),
                generation: window.context.generation.get(),
            },
            visibility: Visibility::SelfOnly(agent.clone()),
        },
    };
    let mut snap = p_phase
        .into_snapshot(read_scope)
        .map_err(|e| store_error(&e))?;
    let query = HistoryQuery {
        agent: window.sub.agent_filter.clone(),
        session: None,
        kinds: window.kinds.to_vec(),
        families: Vec::new(),
        transcript: TranscriptFilter::All,
        since: window.since.cloned(),
        direction: HistoryDirection::OldestFirst,
    };
    let budget = se_store::read_budget(
        None,
        SCAN_LIMIT,
        SCAN_BYTES,
        Duration::from_secs(SCAN_DEADLINE_SECS),
    );
    let page = snap.history(query, budget).map_err(|e| store_error(&e));
    let page = crate::runtime::executor::close_read(page, snap.close())?;
    let mut out = Vec::new();
    let mut last_seq = None;
    let mut saw_newer = false;
    for event in page.items() {
        let seq = event.position.sequence();
        if seq > upper_seq {
            saw_newer = true;
            break;
        }
        last_seq = Some(seq);
        if let Some(frame) =
            project::project_event(event, window.sub.kinds(), session_scope.as_ref())
        {
            out.push(Found::new(seq, frame));
        }
    }
    let truncated_at = (!saw_newer && page.next().is_some())
        .then_some(last_seq)
        .flatten();
    Ok(SourceScan {
        items: out,
        truncated_at,
        saw_newer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventStreamKind;

    fn found(seq: u64, kind: EventStreamKind) -> Result<Found> {
        let frame = EventPushFrame {
            cursor: String::new(),
            event_id: se_types::EventId::from_parts(1_700_000_000_000 + seq, [1; 10])?,
            kind,
            occurred_at_us: 1,
            payload: serde_json::json!({}),
        };
        Ok(Found::new(seq, frame))
    }

    fn source(items: Vec<Found>, truncated_at: Option<u64>) -> SourceScan {
        SourceScan {
            items,
            truncated_at,
            saw_newer: false,
        }
    }

    /// Protects: a full batch ends between stored events, never inside one, and
    /// a cursor kept from inside one brings that event again.
    #[test]
    fn frames_of_one_event_are_never_split() -> Result<()> {
        use EventStreamKind::{AgentChanged, AgentState};
        let mut batch = Collected::new(9, 2);
        batch.add(source(
            vec![found(3, AgentState)?, found(5, AgentState)?],
            None,
        ));
        batch.add(source(
            vec![found(3, AgentChanged)?, found(5, AgentChanged)?],
            None,
        ));
        let (items, next, has_more) = batch.finish();
        assert_eq!((next, has_more), (3, true));
        let frames = with_cursors(items, |seq| Ok(seq.to_string()))?;
        let read: Vec<_> = frames.iter().map(|f| (f.cursor.as_str(), f.kind)).collect();
        assert_eq!(read, [("2", AgentState), ("3", AgentChanged)]);

        // Even a batch of one takes the whole oldest event, so it always moves.
        let mut batch = Collected::new(9, 1);
        batch.add(source(
            vec![found(3, AgentState)?, found(3, AgentChanged)?],
            None,
        ));
        let (items, next, has_more) = batch.finish();
        assert_eq!((items.len(), next, has_more), (2, 9, false));
        Ok(())
    }

    /// Protects: no source reports past what another could not read yet.
    #[test]
    fn a_source_cut_short_holds_back_the_others() -> Result<()> {
        use EventStreamKind::{AgentChanged, AgentState};
        let mut batch = Collected::new(9, 10);
        batch.add(source(
            vec![found(2, AgentState)?, found(8, AgentState)?],
            None,
        ));
        batch.add(source(vec![found(4, AgentChanged)?], Some(4)));
        let (items, next, has_more) = batch.finish();
        let seqs: Vec<_> = items.iter().map(|found| found.seq).collect();
        assert_eq!((seqs, next, has_more), (vec![2, 4], 4, true));
        Ok(())
    }
}
