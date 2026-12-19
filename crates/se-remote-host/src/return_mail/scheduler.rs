//! Keyset pages give every retained contact a turn without resident route tasks.
use super::*;
use std::{collections::HashSet, time::Duration};
use tokio::{task::JoinSet, time::Instant};

/// Healthy scans repeat at this cadence. A failing catalog read, route or
/// pending contact instead waits out a delay that doubles to the ceiling.
const SCAN: Duration = Duration::from_secs(2);
const FAILURE_CEILING: Duration = Duration::from_secs(60);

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

/// A failed route or contact waits out its own doubling delay, so one
/// unreachable peer neither costs an SSH attempt every scan nor slows the
/// healthy routes; its last refusal stays reported while it waits.
#[derive(Default)]
struct Held {
    jobs: HashMap<String, (se_types::Backoff, Instant, se_types::ErrorBody)>,
    seen: HashSet<String>,
}
impl Held {
    /// The retained refusal while this job still waits, else `None`.
    fn waiting(&mut self, key: &str, now: Instant) -> Option<se_types::ErrorBody> {
        self.seen.insert(key.to_owned());
        self.jobs
            .get(key)
            .filter(|(_, at, _)| *at > now)
            .map(|(_, _, error)| error.clone())
    }
    fn finished(&mut self, key: String, failure: Option<&se_types::ErrorBody>) {
        let Some(error) = failure else {
            self.jobs.remove(&key);
            return;
        };
        let (backoff, at, last) = self.jobs.entry(key).or_insert_with(|| {
            (
                se_types::Backoff::new(SCAN, FAILURE_CEILING),
                Instant::now(),
                error.clone(),
            )
        });
        *at = Instant::now() + backoff.failed();
        *last = error.clone();
    }
    /// After a full pass, forget routes and contacts that no longer exist.
    fn end_cycle(&mut self) {
        let seen = std::mem::take(&mut self.seen);
        self.jobs.retain(|key, _| seen.contains(key));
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
        let mut scan = se_types::Backoff::new(SCAN, FAILURE_CEILING);
        loop {
            if host.check_open().is_err() || source.context().check_current().is_err() {
                return Ok(());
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
            let now = Instant::now();
            let mut due = Vec::with_capacity(jobs.len());
            for job in jobs {
                let key = job.key()?;
                match held.waiting(&key, now) {
                    Some(error) => {
                        scan_failure.get_or_insert(error);
                    }
                    None => due.push((key, job)),
                }
            }
            if let Some(body) = self.run_mail_jobs(&host, &source, due, &mut held).await? {
                *status.lock().map_err(|_| poisoned())? = Some(body.clone());
                if scan_failure.is_none() {
                    scan_failure = Some(body);
                }
            }
            if !more_routes && !more_pending {
                *status.lock().map_err(|_| poisoned())? = scan_failure.take();
                routes_done = false;
                pending_done = false;
                held.end_cycle();
            }
            tokio::time::sleep(if more_routes || more_pending {
                Duration::from_millis(25)
            } else {
                SCAN
            })
            .await;
        }
    }
}

impl Mailboxes {
    async fn run_mail_jobs(
        self: &Arc<Self>,
        host: &Arc<dyn ReturnMailHost>,
        source: &VerifiedSourceSession,
        jobs: Vec<(String, Job)>,
        held: &mut Held,
    ) -> Result<Option<se_types::ErrorBody>> {
        let mut failure = None;
        let mut queued = jobs.into_iter();
        let mut running = JoinSet::new();
        loop {
            while running.len() < 4 {
                let Some((key, job)) = queued.next() else {
                    break;
                };
                let mailboxes = self.clone();
                let host = host.clone();
                let source = source.clone();
                running.spawn(async move {
                        let result = tokio::time::timeout(Duration::from_secs(10), async {
                            source.context().check_current()?;
                            match job {
                                Job::Recover(contact) => mailboxes.recover_contact(host.as_ref(), &source, contact).await,
                                Job::Exchange(route) => mailboxes.mail_cycle(host.as_ref(), &source, &route).await,
                            }
                        }).await.unwrap_or_else(|_| Err(refused(
                            "return-mail contact timed out; saved messages and original send keys remain available for retry",
                        )));
                        (key, result)
                    });
            }
            let Some(result) = running.join_next().await else {
                break;
            };
            let error = match result {
                Ok((key, result)) => {
                    let body = result.err().map(SeError::into_body);
                    held.finished(key, body.as_ref());
                    body
                }
                Err(_) => Some(
                    refused(
                        "return-mail contact task ended without a completion witness; saved mail remains pending",
                    )
                    .into_body(),
                ),
            };
            if let Some(body) = error
                && failure.is_none()
            {
                failure = Some(body);
            }
            if source.context().check_current().is_err() {
                return Ok(failure);
            }
        }
        Ok(failure)
    }
}
