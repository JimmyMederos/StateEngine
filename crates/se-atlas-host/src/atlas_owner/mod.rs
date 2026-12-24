//! The host's Atlas owner: one v5 engine per registered worktree, started
//! after readiness. Registration comes from the authoritative catalogue and
//! from queries; the owner loop feeds committed records into each engine.
//! No SQL handle crosses an await, and all disk work runs off the runtime.
mod feed;
mod read;
pub mod records;
mod roots;
mod worktrees;
use crate::host::AtlasHost;
use crate::service::{Root, RootSpec, report};
use se_core::store_error::store_error;
use se_store::{Actor, Admission, Scope, Snapshot};
use se_types::{AgentId, HumanId, ProjectId, Result, SeError, code::RootId};
use std::{
    any::Any,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tokio::sync::watch;

pub struct Service {
    home: PathBuf,
    owner: HumanId,
    enabled: bool,
    interests: Arc<crate::atlas_runtime::record_fence::RecordFeedFence>,
    roots: Mutex<Vec<Registered>>,
    /// Released worktrees whose writer or index folder is not gone yet.
    closing: Mutex<Vec<worktrees::Closing>>,
    /// Projects whose committed records may not all be in their engines.
    feeding: Mutex<Vec<ProjectId>>,
    /// Lock order everywhere: this, then `roots`, then `closing`.
    pending_feed: Mutex<feed::Queue>,
}

/// Why a worktree is registered, and so what ends its registration.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RootOrigin {
    /// One of the project's saved roots, for as long as the catalogue lists it.
    Project,
    /// A temporary agent's own worktree, until it is settled or that agent
    /// retires. The catalogue never lists it, so a scan never ends it.
    DelegateWorktree(AgentId),
    /// A worktree someone made with Git, since a question came from it. It
    /// ends once its folder is gone or its questions have stopped.
    Asked {
        last: Instant,
        /// When Git made the worktree: another one can take its path.
        made: Option<std::time::SystemTime>,
    },
}

/// One registered worktree; `root` is absent while Atlas is disabled.
struct Registered {
    spec: RootSpec,
    origin: RootOrigin,
    root: Option<Arc<Root>>,
}

impl Registered {
    fn is_saved_root_of(&self, project: &ProjectId) -> bool {
        &self.spec.project == project
            && match self.origin {
                RootOrigin::Project => true,
                RootOrigin::DelegateWorktree(_) | RootOrigin::Asked { .. } => false,
            }
    }
}

/// Bound for stopping one replaced worktree's writer.
const REPLACE_STOP: Duration = Duration::from_secs(2);
/// Yield after a bounded pass that made progress.
const FEED_AGAIN: Duration = Duration::from_millis(50);
/// Time one pass spends feeding before it yields.
const FEED_PASS: Duration = Duration::from_millis(250);

impl Service {
    pub fn new(
        state_directory: &std::path::Path,
        owner: HumanId,
        enabled: bool,
        interests: Arc<crate::atlas_runtime::record_fence::RecordFeedFence>,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            home: state_directory.join(se_types::code::ATLAS_STATE_DIRECTORY),
            owner,
            enabled,
            interests,
            roots: Mutex::new(Vec::new()),
            closing: Mutex::new(Vec::new()),
            feeding: Mutex::new(Vec::new()),
            pending_feed: Mutex::new(feed::Queue::default()),
        }))
    }

    fn roots(&self) -> Result<MutexGuard<'_, Vec<Registered>>> {
        // Every step under this lock leaves the list whole, so a panic beside
        // one worktree does not take the others away.
        self.roots.clear_poison();
        self.roots.lock().map_err(|_| busy())
    }

    /// Start `spec`'s engine, or none while Atlas is disabled.
    fn start_root(&self, spec: &RootSpec) -> Result<Option<Arc<Root>>> {
        if !self.enabled {
            return Ok(None);
        }
        let interests = self.interests.clone();
        Root::start_notifying(spec.clone(), move || interests.wake_owner()).map(Some)
    }

    /// Make `specs` the project's saved roots, starting new engines and
    /// stopping ones whose root left or moved. Temporary agents' worktrees
    /// are left alone. True when anything changed.
    fn register(&self, project: &ProjectId, specs: Vec<RootSpec>) -> Result<bool> {
        let mut retired = Vec::new();
        let mut failed = None;
        let changed = {
            let mut roots = self.roots()?;
            let before = roots.len();
            let mut changed = false;
            roots.retain_mut(|registered| {
                let keep = !registered.is_saved_root_of(project)
                    || specs.iter().any(|spec| spec == &registered.spec);
                if !keep {
                    changed = true;
                    retired.extend(registered.root.take());
                }
                keep
            });
            for spec in specs {
                if roots.iter().any(|registered| registered.spec == spec) {
                    continue;
                }
                let root = match self.start_root(&spec) {
                    Ok(root) => root,
                    Err(error) => {
                        // Retired writers still stop below.
                        failed.get_or_insert(error);
                        continue;
                    }
                };
                let origin = RootOrigin::Project;
                roots.push(Registered { spec, origin, root });
                changed = true;
            }
            changed || roots.len() != before
        };
        for root in retired {
            if let Err(error) = root.stop(REPLACE_STOP) {
                report("Removed worktree's code index writer did not stop", &error);
            }
        }
        if changed && self.enabled {
            self.need_feed([project.clone()])?;
        }
        failed.map_or(Ok(changed), Err)
    }

    /// The project's selected worktree. A temporary agent's worktree is only
    /// ever selected by its ID, never as the project's one default root.
    fn select(
        &self,
        project: &ProjectId,
        selected: Option<&RootId>,
    ) -> Result<(RootSpec, Option<Arc<Root>>)> {
        let roots = self.roots()?;
        let mut matching = roots.iter().filter(|registered| {
            selected.map_or_else(
                || registered.is_saved_root_of(project),
                |id| &registered.spec.project == project && id == &registered.spec.root,
            )
        });
        let first = matching.next().ok_or_else(not_registered)?;
        if matching.next().is_some() {
            return Err(SeError::invalid(
                "Atlas query root",
                "an explicit root when the project has several worktrees",
            ));
        }
        Ok((first.spec.clone(), first.root.clone()))
    }

    fn started(&self) -> Result<Vec<Arc<Root>>> {
        Ok(self
            .roots()?
            .iter()
            .filter_map(|registered| registered.root.clone())
            .collect())
    }
}

fn not_registered() -> SeError {
    SeError::invalid(
        "Atlas query root",
        "a current registered worktree of this project",
    )
}

fn busy() -> SeError {
    se_core::scope::unreadable(
        "Atlas owner",
        "the owner's worktree list lock is poisoned; restart the host, the index stores are kept",
    )
}

/// What one background pass found.
#[derive(Default)]
struct Pass {
    next: Option<Instant>,
    /// The catalogue changed; scan it on the next pass.
    rescan: bool,
}

impl Pass {
    fn schedule(&mut self, at: Instant) {
        self.next = Some(self.next.map_or(at, |due| due.min(at)));
    }
}

impl Service {
    pub async fn run<T: Send + Sync + 'static>(
        self: Arc<Self>,
        host: Arc<dyn AtlasHost>,
        mut stopped: watch::Receiver<Option<T>>,
    ) -> Result<()> {
        let mut scan = true;
        let mut failures = 0;
        loop {
            if stopped.borrow().is_some() {
                break;
            }
            let result = if self.enabled {
                self.background(&host, scan).await
            } else {
                Ok(Pass::default())
            };
            let pass = match result {
                Ok(pass) => {
                    failures = 0;
                    pass
                }
                Err(error) => {
                    report("Code index maintenance paused", &error);
                    let next = feed::retry_delay(failures).map(|delay| Instant::now() + delay);
                    failures += usize::from(next.is_some());
                    Pass { next, rescan: true }
                }
            };
            scan = pass.rescan;
            let retry = async {
                match pass.next {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                biased;
                changed = stopped.changed() => {
                    if changed.is_err() || stopped.borrow().is_some() {
                        break;
                    }
                }
                () = host.records().changed() => failures = 0,
                () = retry => {}
            }
        }
        Ok(())
    }

    async fn background(self: &Arc<Self>, host: &Arc<dyn AtlasHost>, scan: bool) -> Result<Pass> {
        let service = self.clone();
        let job = host.clone();
        host.run_background_owned(
            Duration::from_secs(5),
            Box::new(move || {
                let pass = service.work(job.as_ref(), scan)?;
                Ok(Box::new(pass) as Box<dyn Any + Send>)
            }),
        )
        .await
        .and_then(|value| {
            value
                .downcast::<Pass>()
                .map(|pass| *pass)
                .map_err(|_| busy())
        })
    }

    /// One bounded pass: register the catalogue when asked, then feed each
    /// started worktree its project's committed records, several chunks per
    /// worktree within [`FEED_PASS`].
    fn work(&self, host: &dyn AtlasHost, scan: bool) -> Result<Pass> {
        let mut pass = Pass::default();
        if let Some(activity) = host.records().take_activity()? {
            pass.rescan = activity.registry_changed || activity.overflow;
            if activity.overflow {
                // Lost activity names no project: every one may be behind.
                let all: Vec<ProjectId> = self
                    .roots()?
                    .iter()
                    .map(|registered| registered.spec.project.clone())
                    .collect();
                self.need_feed(all)?;
            }
            self.need_feed(activity.projects)?;
        }
        if scan {
            let mut catalogue = roots::Scan::default();
            let until = Instant::now() + Duration::from_secs(2);
            while !catalogue.page(host, &self.owner, self)? {
                if Instant::now() >= until {
                    pass.rescan = true;
                    break;
                }
            }
        }
        if pass.rescan {
            pass.schedule(Instant::now() + FEED_AGAIN);
        }
        // Read before the feed queue is taken: a failed read keeps it queued.
        let changed = self.feeding.lock().map_err(|_| busy())?.clone();
        self.close_retired(host, &changed)?;
        self.close_unasked(Instant::now(), &mut pass)?;
        self.finish_closing(&mut pass)?;
        // The queue first: a root released after this look waits for this pass
        // and then leaves the queue, so it is never queued again.
        let mut pending = self.pending_feed.lock().map_err(|_| busy())?;
        let started = self.started()?;
        let waiting = std::mem::take(&mut *self.feeding.lock().map_err(|_| busy())?);
        pending.update(&started, &waiting);
        pending.advance(host, &self.owner, &mut pass);
        Ok(pass)
    }

    /// Mark projects whose records may be ahead of their engines.
    fn need_feed(&self, projects: impl IntoIterator<Item = ProjectId>) -> Result<()> {
        let mut feeding = self.feeding.lock().map_err(|_| busy())?;
        for project in projects {
            if !feeding.contains(&project) {
                feeding.push(project);
            }
        }
        Ok(())
    }

    /// Stop every worktree's writer: signal them all first, then join each
    /// within the shared deadline. One slow writer never leaves the others
    /// running; the first failure is reported after every join.
    pub async fn close(self: Arc<Self>, host: &dyn AtlasHost, remaining: Duration) -> Result<()> {
        let close_at = Instant::now() + remaining;
        host.run_owned(
            remaining,
            Box::new(move || {
                let mut started = self.started()?;
                started.extend(self.closing_roots()?);
                for root in &started {
                    root.signal_stop();
                }
                let mut first = None;
                for root in &started {
                    if let Err(error) = root.join(close_at) {
                        first.get_or_insert(error);
                    }
                }
                first.map_or(Ok(()), Err)?;
                Ok(Box::new(()) as Box<dyn Any + Send>)
            }),
        )
        .await?;
        Ok(())
    }
}

fn close_read<T>(result: Result<T>, closed: se_store::StoreResult<()>) -> Result<T> {
    match (result, closed) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(store_error(&error)),
        (Err(original), Err(error)) => Err(original.with_cause(error)),
    }
}

/// Build the initial v5 Atlas index for one initialized repository root without
/// acquiring the host's runtime lease, exiting early if a live host appears.
pub fn warm_root(
    state_directory: &std::path::Path,
    project: &ProjectId,
    source: &std::path::Path,
) -> Result<()> {
    if state_directory.join("endpoint.json").exists() || !source.exists() {
        return Ok(());
    }
    let native = se_types::NativePath::from_local(source.to_path_buf())?;
    let canonical_key = serde_json::to_vec(&native)
        .map_err(|error| SeError::invalid("Atlas warm root", &error.to_string()))?;
    let atlas_home = state_directory.join(se_types::code::ATLAS_STATE_DIRECTORY);
    let specs = roots::specs(
        project,
        &[se_store::Root {
            path: native,
            canonical_key,
        }],
        &atlas_home,
    )?;
    let Some(spec) = specs.into_iter().next() else {
        return Ok(());
    };
    let root = Root::start(spec)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if state_directory.join("endpoint.json").exists() || !state_directory.exists() {
            break;
        }
        if let Ok(summary) = root.summary()
            && matches!(
                summary.state,
                se_types::code::IndexState::Current
                    | se_types::code::IndexState::Partial { .. }
                    | se_types::code::IndexState::VerificationNeeded { .. }
                    | se_types::code::IndexState::Suspended { .. }
                    | se_types::code::IndexState::Unreadable { .. }
                    | se_types::code::IndexState::Closed
            )
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = root.stop(REPLACE_STOP);
    Ok(())
}

fn admission(host: &dyn AtlasHost, owner: &HumanId, scope: Scope) -> Admission {
    Admission {
        scope,
        actor: Actor::Human(owner.clone()),
        session: None,
        generation: host.generation().get(),
    }
}
