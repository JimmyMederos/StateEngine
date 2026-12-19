//! Keyset pages give every retained contact a turn without resident route tasks.
use super::*;
use std::{collections::HashSet, time::Duration};
use tokio::{task::JoinSet, time::Instant};

/// Healthy scans repeat at this cadence. A failing catalog read, route or
/// pending contact instead waits out a delay that doubles to the ceiling.
const SCAN: Duration = Duration::from_secs(2);
const FAILURE_CEILING: Duration = Duration::from_secs(60);
/// Hard memory ceiling on retained per-route backoff entries.
const MAX_HELD_JOBS: usize = 1024;
/// Maximum concurrent in-flight peer exchanges across pages so slow timeouts
/// never stall healthy routes.
const MAX_IN_FLIGHT: usize = 8;

enum Job {
    Recover(PendingContact),
    Exchange(Route),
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
        }
        .map_err(|_| poisoned())
    }
}

struct HeldEntry {
    backoff: se_types::Backoff,
    retry_at: Instant,
    error: se_types::ErrorBody,
    seen_cycle: u64,
}

/// Bounded per-route failure backoff. Tracks `seen_cycle` per failed entry so
/// catalog scans never allocate a per-cycle set over every healthy route.
#[derive(Default)]
struct Held {
    jobs: HashMap<String, HeldEntry>,
}
impl Held {
    /// The retained refusal while this job still waits, else `None`.
    fn waiting(&mut self, key: &str, now: Instant, cycle: u64) -> Option<se_types::ErrorBody> {
        let entry = self.jobs.get_mut(key)?;
        entry.seen_cycle = cycle;
        (entry.retry_at > now).then(|| entry.error.clone())
    }
    fn finished(&mut self, key: String, failure: Option<&se_types::ErrorBody>, cycle: u64) {
        let Some(error) = failure else {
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
            backoff: se_types::Backoff::new(SCAN, FAILURE_CEILING),
            retry_at: now,
            error: error.clone(),
            seen_cycle: cycle,
        });
        entry.retry_at = now + entry.backoff.failed();
        entry.error = error.clone();
        entry.seen_cycle = cycle;
    }
    /// After a full pass, forget routes and contacts that were neither seen nor in flight.
    fn end_cycle(&mut self, cycle: u64, in_flight: &HashSet<String>) {
        self.jobs
            .retain(|key, entry| entry.seen_cycle == cycle || in_flight.contains(key));
    }
}

struct CourierPool {
    running: JoinSet<(String, Result<()>)>,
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
        result: std::result::Result<(String, Result<()>), tokio::task::JoinError>,
        held: &mut Held,
        cycle: u64,
    ) -> Option<se_types::ErrorBody> {
        match result {
            Ok((key, outcome)) => {
                self.in_flight.remove(&key);
                self.in_flight_ids.retain(|_, k| k != &key);
                let body = outcome.err().map(SeError::into_body);
                held.finished(key, body.as_ref(), cycle);
                body
            }
            Err(join_error) => {
                let body = refused(
                    "return-mail contact task ended without a completion witness; saved mail remains pending",
                )
                .into_body();
                if let Some(key) = self.in_flight_ids.remove(&join_error.id()) {
                    self.in_flight.remove(&key);
                    held.finished(key, Some(&body), cycle);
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

fn interleave_jobs(routes: Vec<Route>, pending: Vec<(PendingContact, u64)>) -> Vec<Job> {
    let mut routes = routes.into_iter();
    let mut pending = pending.into_iter();
    let mut jobs = Vec::with_capacity(40);
    // Interleave recovery and delivery so neither stream can starve the other.
    loop {
        let next_pending = pending.next();
        let next_route = routes.next();
        if next_pending.is_none() && next_route.is_none() {
            break;
        }
        if let Some((contact, _)) = next_pending {
            jobs.push(Job::Recover(contact));
        }
        if let Some(route) = next_route {
            jobs.push(Job::Exchange(route));
        }
    }
    jobs
}

impl CourierPool {
    fn spawn(
        &mut self,
        key: String,
        job: Job,
        mailboxes: Arc<Mailboxes>,
        host: Arc<dyn ReturnMailHost>,
        source: VerifiedSourceSession,
    ) {
        self.in_flight.insert(key.clone());
        let task_key = key.clone();
        let handle = self.running.spawn(async move {
            let result = tokio::time::timeout(Duration::from_secs(10), async {
                source.context().check_current()?;
                match job {
                    Job::Recover(contact) => {
                        mailboxes
                            .recover_contact(host.as_ref(), &source, contact)
                            .await
                    }
                    Job::Exchange(route) => {
                        mailboxes.mail_cycle(host.as_ref(), &source, &route).await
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
        host: Arc<dyn ReturnMailHost>,
        source: VerifiedSourceSession,
        status: Arc<Mutex<Option<se_types::ErrorBody>>>,
    ) -> Result<()> {
        let mut route_cursor = None;
        let mut pending_cursor = 0;
        let mut scan_failure = None;
        let mut routes_done = false;
        let mut pending_done = false;
        let mut held = Held::default();
        let mut pool = CourierPool::new();
        let mut cycle: u64 = 1;
        let mut scan = se_types::Backoff::new(SCAN, FAILURE_CEILING);
        loop {
            if host.check_open().is_err() || source.context().check_current().is_err() {
                return Ok(());
            }
            if let Some(body) = pool.drain_ready(&mut held, cycle) {
                *status.lock().map_err(|_| poisoned())? = Some(body.clone());
                scan_failure.get_or_insert(body);
            }
            let address = source.source().address();
            let after = route_cursor.clone();
            let pages = background_read(host.as_ref(), move |p| {
                Ok((
                    if routes_done {
                        (Vec::new(), false)
                    } else {
                        p.remote_mail_catalog(&address, after.as_ref(), 20)?
                    },
                    if pending_done {
                        (Vec::new(), false)
                    } else {
                        p.remote_pending_contact_page(&address, pending_cursor, 20)?
                    },
                ))
            })
            .await;
            let ((routes, more_routes), (pending, more_pending)) = match pages {
                Ok(pages) => {
                    scan.succeeded();
                    pages
                }
                Err(error) => {
                    *status.lock().map_err(|_| poisoned())? = Some(error.into_body());
                    tokio::time::sleep(scan.failed()).await;
                    continue;
                }
            };
            routes_done = !more_routes;
            pending_done = !more_pending;
            route_cursor = if more_routes {
                routes.last().cloned()
            } else {
                None
            };
            pending_cursor = if more_pending {
                pending.last().map_or(0, |(_, seq)| *seq)
            } else {
                0
            };
            let now = Instant::now();
            for job in interleave_jobs(routes, pending) {
                let key = job.key()?;
                if pool.in_flight.contains(&key) {
                    continue;
                }
                if let Some(error) = held.waiting(&key, now, cycle) {
                    scan_failure.get_or_insert(error);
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
            if !more_routes && !more_pending {
                *status.lock().map_err(|_| poisoned())? = scan_failure.take();
                routes_done = false;
                pending_done = false;
                held.end_cycle(cycle, &pool.in_flight);
                cycle = cycle.wrapping_add(1).max(1);
            }
            let pause = if more_routes || more_pending {
                Duration::from_millis(25)
            } else {
                SCAN
            };
            tokio::time::sleep(pause).await;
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
            held.finished(format!("route-{i}"), Some(&err), 1);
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
            (key, Ok(()))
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
