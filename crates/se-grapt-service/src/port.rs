//! Narrow host port trait and shared runtime helpers for Grapt services.
use crate::{Prepared, Service};
use se_harness::{Deadline, SessionIdentity};
use se_proc::{ExitNotice, ExitSink};
use se_store::{Admission, CommitReceipt, SqliteSnapshot};
use se_types::{Read, Result};
use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub type PortFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Journal retries only need bounded I/O and the native acquisition policy.
pub trait JournalIo: Send + Sync {
    fn run_blocking<'a, T: Send + 'static>(
        &'a self,
        deadline: &'a Deadline,
        op: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> PortFuture<'a, T>;

    fn open_owned_file(
        path: &Path,
        subject: &str,
        deadline: &Deadline,
    ) -> Result<Option<se_proc::OwnedFile>>;
}

/// Host-supplied runtime, store, and rebind capabilities required by Grapt service management.
pub trait HostPort: JournalIo {
    fn runtime_handle(&self) -> tokio::runtime::Handle;

    fn store_read<'a, T: Send + 'static>(
        &'a self,
        admission: Admission,
        deadline: &'a Deadline,
        op: impl FnOnce(&mut se_core::commit::Cx<'_, SqliteSnapshot>) -> Result<T> + Send + 'static,
    ) -> PortFuture<'a, T>;

    fn commit_step<'a, O: Send + 'static, T: Send + 'static>(
        &'a self,
        admission: Admission,
        deadline: &'a Deadline,
        plan: impl FnOnce(
            &se_core::dispatch::Kernel,
            &mut se_core::commit::Cx<'_, SqliteSnapshot>,
        ) -> Result<se_core::commit::OpStep<O, T>>
        + Send
        + 'static,
        finish: impl FnOnce(
            &se_core::dispatch::Kernel,
            &mut se_core::commit::Cx<'_, SqliteSnapshot>,
            T,
            CommitReceipt,
        ) -> Result<O>
        + Send
        + 'static,
    ) -> PortFuture<'a, O>;

    fn resolve_grapt_provider<'a>(&'a self, deadline: &'a Deadline) -> PortFuture<'a, PathBuf>;

    fn saved_session_capability<'a>(
        &'a self,
        profile: PathBuf,
        policy_hash: Option<se_types::Sha256>,
        expected: SessionIdentity,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, se_types::Secret>;

    fn is_job_unsettled(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> Result<bool>;

    fn mark_job_mail_pending(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> Result<()>;

    fn observe_client_stream(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> Result<Read<String>>;

    fn adopt_restart<'a>(
        &'a self,
        service: &'a mut Service,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, ()>;

    fn restore_restart_state<'a>(
        &'a self,
        service: &'a mut Service,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, ()>;

    fn native_instance(
        &self,
        root: &se_proc::ProcessIdentity,
        argv: [u8; 32],
        boot: &se_types::BootId,
    ) -> Result<se_types::ProcessInstance>;

    fn allocate_facts() -> Result<se_core::dispatch::CallFacts>;
}

/// Borrow only the service's coordinates. Host lifecycle state stays with the supervisor.
#[derive(Clone, Copy)]
pub struct Client<'a> {
    pub project: &'a se_types::ProjectId,
    pub agent: &'a se_types::AgentId,
    pub session: &'a se_types::SessionId,
}

#[derive(Clone, Copy)]
pub struct NoticeWork<'a> {
    pub client: Client<'a>,
    pub prepared: Option<&'a Prepared>,
    pub admission: &'a Admission,
    pub in_flight: bool,
}

/// Recovery updates each field as its proof arrives, even if a later step fails.
pub struct Recovery<'a> {
    pub client: Client<'a>,
    pub activated: bool,
    pub conversation: &'a mut Read<se_types::ProviderSessionId>,
    pub prepared: &'a mut Option<Prepared>,
    pub binding: &'a mut Option<se_harness::HarnessBinding>,
    pub source: &'a mut Option<se_store::RecordId>,
    pub lost: &'a mut bool,
}

pub struct Capture<'a> {
    pub client: Client<'a>,
    pub prepared: Option<&'a Prepared>,
    pub recovery_owner: Option<&'a se_types::HumanId>,
    pub source: Option<se_store::RecordId>,
    pub last: &'a mut Option<se_types::EventId>,
    pub lost: &'a mut bool,
}

pub(crate) fn error(subject: &str, cause: impl std::fmt::Debug) -> se_types::SeError {
    se_core::scope::unreadable(subject, &format!("{cause:?}"))
}

/// A missing recorded root names its remedy instead of a generic unreadable
/// blob: a moved repository re-attaches with `se project move`.
pub fn prepare_error(e: se_proc::ProcError) -> se_types::SeError {
    let missing_root = matches!(
        e.detail.as_ref(),
        se_proc::ProcErrorDetail::Input { field, reason }
            if e.code == se_proc::ProcErrorCode::LaunchFailed
                && field == "native operation"
                && reason == "resolve cwd"
                && e.native
                    .as_ref()
                    .is_some_and(|n| n.api == "resolve cwd" && n.code == Some(2))
    );
    if missing_root {
        return se_types::SeError::new(se_types::Detail::SourceUnreadable(
            se_types::details::SourceUnreadable {
                subject: "native scope preparation".into(),
                reason: format!("the recorded project root is missing: {e:?}"),
                next_step: "If the repository was renamed or moved, run `se project move <new-folder>` (it verifies the recorded git identity) and retry; otherwise restore the folder at the recorded path and retry.".into(),
            },
        ));
    }
    error("native scope preparation", e)
}

/// Preserve native replacement/staging bytes without treating them as custody.
pub fn retain_recovery_artifact(path: &Path) -> Result<bool> {
    if !path
        .file_name()
        .is_some_and(se_proc::NativeStateFiles::is_recovery_artifact)
    {
        return Ok(false);
    }
    se_proc::OwnedFile::open(path)
        .map_err(|e| error("retained native recovery artifact", e))?
        .ok_or_else(|| {
            error(
                "retained native recovery artifact",
                "listed file disappeared",
            )
        })?
        .read(1024 * 1024)
        .map_err(|e| error("retained native recovery artifact", e))?;
    Ok(true)
}

pub fn call_context(
    generation: se_types::Generation,
    deadline: &Deadline,
) -> Result<se_harness::CallContext> {
    Ok(se_harness::CallContext {
        generation,
        timeout: deadline.remaining()?,
        cancellation: Arc::new(se_harness::CancellationState { _private: () }),
    })
}

#[derive(Default)]
pub struct Wake {
    pub event: Arc<tokio::sync::Notify>,
    startup_stop: AtomicBool,
    pub awaiting_window: AtomicBool,
}

impl Wake {
    /// Keep ordinary launches asleep until native readiness. Only an
    /// inconclusive image read needs a fallback wake at its grace limit.
    pub async fn wait_launch(
        &self,
        ticket: &se_proc::LaunchTicket,
        deadline: &Deadline,
    ) -> Result<()> {
        let wait = wait_wake(self, deadline);
        match ticket.image_recheck_at() {
            Some(at) if at < deadline.at() => {
                tokio::time::timeout_at(tokio::time::Instant::from_std(at), wait)
                    .await
                    .unwrap_or(Ok(()))
            }
            _ => wait.await,
        }
    }

    pub fn request_startup_stop(&self) {
        self.startup_stop.store(true, Ordering::Release);
        self.event.notify_waiters();
        self.event.notify_one();
    }

    pub fn require_startup(&self) -> Result<()> {
        if self.startup_stop.load(Ordering::Acquire) {
            return Err(se_types::SeError::new(se_types::Detail::Cancelled(
                se_types::details::Cancelled {
                    op: "agent launch readiness".into(),
                },
            )));
        }
        Ok(())
    }

    /// Interrupt only lock waits, reply waits and provider readiness.
    /// The coordinator retains native custody, joins accepted effects and
    /// runs cleanup. Never wrap native allocation or an accepted store commit.
    pub async fn readiness<T>(&self, future: impl Future<Output = Result<T>>) -> Result<T> {
        use std::task::Poll;
        let mut future = std::pin::pin!(future);
        loop {
            let changed = self.event.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            self.require_startup()?;
            let result = std::future::poll_fn(|cx| {
                if let Poll::Ready(value) = future.as_mut().poll(cx) {
                    return Poll::Ready(Some(value));
                }
                changed.as_mut().poll(cx).map(|()| None)
            })
            .await;
            if let Some(result) = result {
                return result;
            }
        }
    }
}

impl ExitSink for Wake {
    fn notify(&self, _notice: ExitNotice) {
        self.event.notify_waiters();
        self.event.notify_one();
    }
}

pub async fn wait_wake(wake: &Wake, deadline: &Deadline) -> Result<()> {
    tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline.at()),
        wake.event.notified(),
    )
    .await
    .map_err(|_| {
        se_core::scope::unreadable(
            "native process wait",
            "original launch/stop deadline expired; native custody is retained",
        )
    })?;
    deadline.remaining()?;
    Ok(())
}
