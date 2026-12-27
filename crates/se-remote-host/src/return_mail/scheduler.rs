//! Keyset pages give every retained contact a turn without resident route tasks.
use super::*;
use se_store::{StoreResult, remote::RemoteHelper};
use std::{collections::HashSet, time::Duration};
use tokio::{task::JoinSet, time::Instant};

/// Healthy scans repeat at this cadence. A failing catalog read, route or
/// pending contact instead waits out a delay that doubles to the ceiling.
const SCAN: Duration = Duration::from_secs(2);
const FAILURE_CEILING: Duration = Duration::from_secs(60);
/// The longest a running helper goes unasked, which bounds how late its sender
/// hears that it ended.
const LATER_CEILING: Duration = Duration::from_secs(15);
/// Hard memory ceiling on retained per-route backoff entries.
const MAX_HELD_JOBS: usize = 1024;
/// Maximum concurrent in-flight peer exchanges across pages so slow timeouts
/// never stall healthy routes.
const MAX_IN_FLIGHT: usize = 8;
/// Rows read from one catalog at a time.
const PAGE: u16 = 20;

enum Job {
    Recover(PendingContact),
    Exchange(Route),
    Follow(RemoteHelper),
}
impl Job {
    /// The peer exchange this job attempts, stable across scans.
    fn key(&self) -> Result<String> {
        match self {
            Self::Recover(c) => serde_json::to_string(&(
                "recover",
                &c.peer,
                &c.target,
                &c.original_grant,
                &c.request_key,
            )),
            Self::Exchange(r) => serde_json::to_string(&("exchange", &r.peer, &r.target)),
            Self::Follow(h) => serde_json::to_string(&("follow", &h.peer, &h.target, &h.session)),
        }
        .map_err(|_| poisoned())
    }
}

/// Why a job waits before its next attempt.
#[derive(Clone)]
enum Hold {
    Failed(se_types::ErrorBody),
    Later,
}
impl Hold {
    fn ceiling(&self) -> Duration {
        match self {
            Self::Failed(_) => FAILURE_CEILING,
            Self::Later => LATER_CEILING,
        }
    }
    fn error(self) -> Option<se_types::ErrorBody> {
        match self {
            Self::Failed(error) => Some(error),
            Self::Later => None,
        }
    }
}

struct HeldEntry {
    backoff: se_types::Backoff,
    retry_at: Instant,
    hold: Hold,
    seen_cycle: u64,
}

/// Bounded per-route backoff. Tracks `seen_cycle` per failed entry so
/// catalog scans never allocate a per-cycle set over every healthy route.
#[derive(Default)]
struct Held {
    jobs: HashMap<String, HeldEntry>,
}
impl Held {
    /// Why this job still waits, else `None`.
    fn waiting(&mut self, key: &str, now: Instant, cycle: u64) -> Option<Hold> {
        let entry = self.jobs.get_mut(key)?;
        entry.seen_cycle = cycle;
        (entry.retry_at > now).then(|| entry.hold.clone())
    }
    fn finished(&mut self, key: String, hold: Option<Hold>, cycle: u64) {
        let Some(hold) = hold else {
            self.jobs.remove(&key);
            return;
        };
        let now = Instant::now();
        if !self.jobs.contains_key(&key) && self.jobs.len() >= MAX_HELD_JOBS {
            self.jobs
                .retain(|_, entry| entry.seen_cycle == cycle && entry.retry_at > now);
            if self.jobs.len() >= MAX_HELD_JOBS
                && let Some(evict) = self
                    .jobs
                    .iter()
                    .min_by_key(|(_, entry)| entry.retry_at)
                    .map(|(k, _)| k.clone())
            {
                self.jobs.remove(&evict);
            }
        }
        let entry = self.jobs.entry(key).or_insert_with(|| HeldEntry {
            backoff: se_types::Backoff::new(SCAN, hold.ceiling()),
            retry_at: now,
            hold: hold.clone(),
            seen_cycle: cycle,
        });
        if std::mem::discriminant(&entry.hold) != std::mem::discriminant(&hold) {
            entry.backoff = se_types::Backoff::new(SCAN, hold.ceiling());
        }
        entry.retry_at = now + entry.backoff.failed();
        entry.hold = hold;
        entry.seen_cycle = cycle;
    }
    /// After a full pass, forget routes and contacts that were neither seen nor in flight.
    fn end_cycle(&mut self, cycle: u64, in_flight: &HashSet<String>) {
        self.jobs
            .retain(|key, entry| entry.seen_cycle == cycle || in_flight.contains(key));
    }
}

struct CourierPool {
    running: JoinSet<(String, Result<Progress>)>,
    in_flight: HashSet<String>,
    in_flight_ids: HashMap<tokio::task::Id, String>,
}
impl CourierPool {
    fn new() -> Self {
        Self {
            running: JoinSet::new(),
            in_flight: HashSet::new(),
            in_flight_ids: HashMap::new(),
        }
    }
    fn record_join(
        &mut self,
        result: std::result::Result<(String, Result<Progress>), tokio::task::JoinError>,
        held: &mut Held,
        cycle: u64,
    ) -> Option<se_types::ErrorBody> {
        match result {
            Ok((key, outcome)) => {
                self.in_flight.remove(&key);
                self.in_flight_ids.retain(|_, k| k != &key);
                let hold = match outcome {
                    Ok(Progress::Done) => None,
                    Ok(Progress::Later) => Some(Hold::Later),
                    Err(error) => Some(Hold::Failed(error.into_body())),
                };
                held.finished(key, hold.clone(), cycle);
                hold.and_then(Hold::error)
            }
            Err(join_error) => {
                let body = refused(
                    "return-mail contact task ended without a completion witness; saved mail remains pending",
                )
                .into_body();
                if let Some(key) = self.in_flight_ids.remove(&join_error.id()) {
                    self.in_flight.remove(&key);
                    held.finished(key, Some(Hold::Failed(body.clone())), cycle);
                }
                Some(body)
            }
        }
    }
    fn drain_ready(&mut self, held: &mut Held, cycle: u64) -> Option<se_types::ErrorBody> {
        let mut first = None;
        while let Some(result) = self.running.try_join_next() {
            if let Some(body) = self.record_join(result, held, cycle)
                && first.is_none()
            {
                first = Some(body);
            }
        }
        first
    }
    async fn wait_one(&mut self, held: &mut Held, cycle: u64) -> Option<se_types::ErrorBody> {
        let result = self.running.join_next().await?;
        self.record_join(result, held, cycle)
    }
}

/// One catalog's place in the current pass.
#[derive(Clone)]
enum Place<C> {
    At(C),
    Read,
}
impl<C> Place<C> {
    fn page<T>(
        &self,
        read: impl FnOnce(&C) -> StoreResult<(Vec<T>, bool)>,
    ) -> StoreResult<(Vec<T>, bool)> {
        match self {
            Self::At(cursor) => read(cursor),
            Self::Read => Ok((Vec::new(), false)),
        }
    }
    fn after(last: Option<C>, more: bool) -> Self {
        match last {
            Some(cursor) if more => Self::At(cursor),
            _ => Self::Read,
        }
    }
}

/// One finite pass over everything saved for a source.
struct Pass {
    routes: Place<Option<Route>>,
    pending: Place<u64>,
    helpers: Place<u64>,
    empty: bool,
    /// How much had been saved when the pass began.
    saved: u64,
}
impl Pass {
    fn new(saved: u64) -> Self {
        Self {
            routes: Place::At(None),
            pending: Place::At(0),
            helpers: Place::At(0),
            empty: true,
            saved,
        }
    }
    fn over(&self) -> bool {
        matches!(
            (&self.routes, &self.pending, &self.helpers),
            (Place::Read, Place::Read, Place::Read)
        )
    }
    /// The next page of each catalog, taking turns so that none starves another.
    async fn jobs(
        &mut self,
        host: &impl ReturnMailHost,
        source: RemoteAgentAddress,
    ) -> Result<Vec<Job>> {
        let places = (
            self.routes.clone(),
            self.pending.clone(),
            self.helpers.clone(),
        );
        let (routes, pending, helpers) = background_read(host, move |p| {
            Ok((
                places
                    .0
                    .page(|after| p.remote_mail_catalog(&source, after.as_ref(), PAGE))?,
                places
                    .1
                    .page(|after| p.remote_pending_contact_page(&source, *after, PAGE))?,
                places
                    .2
                    .page(|after| p.remote_helper_page(&source, *after, PAGE))?,
            ))
        })
        .await?;
        self.routes = Place::after(routes.0.last().cloned().map(Some), routes.1);
        self.pending = Place::after(pending.0.last().map(|(_, seq)| *seq), pending.1);
        self.helpers = Place::after(helpers.0.last().map(|(_, seq)| *seq), helpers.1);
        let mut streams: [std::vec::IntoIter<Job>; 3] = [
            pending
                .0
                .into_iter()
                .map(|(c, _)| Job::Recover(c))
                .collect(),
            routes.0.into_iter().map(Job::Exchange).collect(),
            helpers.0.into_iter().map(|(h, _)| Job::Follow(h)).collect(),
        ]
        .map(|jobs: Vec<Job>| jobs.into_iter());
        let mut jobs = Vec::with_capacity(streams.iter().map(ExactSizeIterator::len).sum());
        while streams.iter().any(|stream| stream.len() > 0) {
            jobs.extend(streams.iter_mut().filter_map(Iterator::next));
        }
        self.empty &= jobs.is_empty();
        Ok(jobs)
    }
}

impl CourierPool {
    fn spawn(
        &mut self,
        key: String,
        job: Job,
        mailboxes: Arc<Mailboxes>,
        host: Arc<impl ReturnMailHost>,
        source: VerifiedSourceSession,
    ) {
        self.in_flight.insert(key.clone());
        let task_key = key.clone();
        let handle = self.running.spawn(async move {
            let result = tokio::time::timeout(Duration::from_secs(10), async {
                source.context().check_current()?;
                match job {
                    Job::Recover(contact) => mailboxes
                        .recover_contact(host.as_ref(), &source, contact)
                        .await
                        .map(|()| Progress::Done),
                    Job::Exchange(route) => mailboxes
                        .mail_cycle(host.as_ref(), &source, &route)
                        .await
                        .map(|()| Progress::Done),
                    Job::Follow(helper) => {
                        mailboxes
                            .follow_helper(host.as_ref(), &source, &helper)
                            .await
                    }
                }
            })
            .await
            .unwrap_or_else(|_| {
                Err(refused(
                    "return-mail contact timed out; saved messages and original send keys remain available for retry",
                ))
            });
            (key, result)
        });
        self.in_flight_ids.insert(handle.id(), task_key);
    }
}

impl Mailboxes {
    pub(super) async fn courier(
        self: Arc<Self>,
        host: Arc<impl ReturnMailHost>,
        source: VerifiedSourceSession,
        name: String,
        status: Arc<Mutex<Option<se_types::ErrorBody>>>,
    ) -> Result<()> {
        let mut scan_failure = None;
        let mut held = Held::default();
        let mut pool = CourierPool::new();
        let mut cycle: u64 = 1;
        let mut scan = se_types::Backoff::new(SCAN, FAILURE_CEILING);
        let mut pass = Pass::new(self.saved.load(Ordering::Acquire));
        loop {
            if host.check_open().is_err() || source.context().check_current().is_err() {
                return Ok(());
            }
            if let Some(body) = pool.drain_ready(&mut held, cycle) {
                *status.lock().map_err(|_| poisoned())? = Some(body.clone());
                scan_failure.get_or_insert(body);
            }
            let jobs = match pass.jobs(host.as_ref(), source.source().address()).await {
                Ok(jobs) => {
                    scan.succeeded();
                    jobs
                }
                Err(error) => {
                    *status.lock().map_err(|_| poisoned())? = Some(error.into_body());
                    tokio::time::sleep(scan.failed()).await;
                    continue;
                }
            };
            let now = Instant::now();
            for job in jobs {
                let key = job.key()?;
                if pool.in_flight.contains(&key) {
                    continue;
                }
                if let Some(hold) = held.waiting(&key, now, cycle) {
                    scan_failure = scan_failure.or(hold.error());
                    continue;
                }
                while pool.running.len() >= MAX_IN_FLIGHT {
                    if let Some(body) = pool.wait_one(&mut held, cycle).await {
                        *status.lock().map_err(|_| poisoned())? = Some(body.clone());
                        scan_failure.get_or_insert(body);
                    }
                    if source.context().check_current().is_err() {
                        return Ok(());
                    }
                }
                pool.spawn(key, job, self.clone(), host.clone(), source.clone());
            }
            if let Some(body) = pool.drain_ready(&mut held, cycle) {
                *status.lock().map_err(|_| poisoned())? = Some(body.clone());
                scan_failure.get_or_insert(body);
            }
            if !pass.over() {
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
            *status.lock().map_err(|_| poisoned())? = scan_failure.take();
            held.end_cycle(cycle, &pool.in_flight);
            cycle = cycle.wrapping_add(1).max(1);
            if pass.empty && pool.running.is_empty() && self.end_idle(&name, pass.saved)? {
                return Ok(());
            }
            tokio::time::sleep(SCAN).await;
            pass = Pass::new(self.saved.load(Ordering::Acquire));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_retry_state_stays_bounded_and_prunes_stale_entries() {
        let mut held = Held::default();
        let err = refused("peer unreachable").into_body();
        for i in 0..(MAX_HELD_JOBS + 256) {
            held.finished(format!("route-{i}"), Some(Hold::Failed(err.clone())), 1);
        }
        assert!(held.jobs.len() <= MAX_HELD_JOBS);
        let kept = held.jobs.keys().next().cloned();
        if let Some(key) = kept {
            assert!(held.waiting(&key, Instant::now(), 2).is_some());
            held.end_cycle(2, &HashSet::new());
            assert_eq!(held.jobs.len(), 1);
            assert!(held.jobs.contains_key(&key));
        }
    }

    #[tokio::test]
    async fn join_error_releases_in_flight_key_and_records_backoff() {
        let mut pool = CourierPool::new();
        let mut held = Held::default();
        let key = "route-abort".to_owned();
        pool.in_flight.insert(key.clone());
        let handle = pool.running.spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            (key, Ok(Progress::Done))
        });
        let id = handle.id();
        pool.in_flight_ids.insert(id, "route-abort".to_owned());
        handle.abort();
        let body = pool.wait_one(&mut held, 1).await;
        assert!(body.is_some());
        assert!(!pool.in_flight.contains("route-abort"));
        assert!(pool.in_flight_ids.is_empty());
        assert!(held.waiting("route-abort", Instant::now(), 1).is_some());
    }
}
