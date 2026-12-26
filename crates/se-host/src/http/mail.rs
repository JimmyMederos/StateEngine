//! One bounded event-driven wait per authenticated session. Notifications are
//! hints: every response rereads current credentials and recipient-scoped mail.
use crate::{HostedRouter, client::lease::Deadline};
use se_types::{AgentId, ProjectId, Result, SeError, Secret, SessionId};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
pub(crate) mod bell;
pub(crate) mod wait;

pub(crate) struct Waits {
    #[cfg(feature = "remote")]
    return_mail: AtomicBool,
    pub(crate) client_activity: crate::runtime::client_activity::Activity,
    pub(crate) bells: Arc<bell::Bells>,
    #[cfg(feature = "remote")]
    remote_control: std::sync::OnceLock<Arc<crate::remote::control::Control>>,
    #[cfg(feature = "remote")]
    forwards: std::sync::OnceLock<Arc<crate::remote::ssh::Forwards>>,
    remote: std::sync::OnceLock<Arc<crate::remote::broker::RemoteBroker>>,
    pub(crate) commits: tokio::sync::watch::Sender<u64>,
    maximum: usize,
    sessions: Mutex<BTreeMap<WaitKey, Arc<Signal>>>,
    next_subscription_id: AtomicU64,
    subscriptions: Mutex<BTreeMap<u64, SubscriptionEntry>>,
    // Cancelled predecessors may still be encoding/closing their connection.
    // Bound those retained resources separately from the live session map.
    retained: Arc<Semaphore>,
    closed: AtomicBool,
    native: Mutex<
        Vec<(
            crate::runtime::MailRecipient,
            std::sync::Weak<crate::runtime::mail::NativeSignal>,
        )>,
    >,
}
type SubscriptionEntry = (ProjectId, SessionId, Arc<SubscriptionSignal>);

/// One parked wait per session, or per seat for the Owner waiting as an
/// external seat that has no live lease (and so no session to key it by).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum WaitKey {
    Session(ProjectId, SessionId),
    Mcp(ProjectId, SessionId),
    Seat(ProjectId, AgentId),
}

pub(crate) struct Signal {
    pub(crate) changed: Notify,
    pub(crate) cancelled: AtomicBool,
    recipient: crate::runtime::MailRecipient,
    /// The waiter's capability; a seat wait without a lease presents none.
    credential: Option<se_store::RecordId>,
}
/// Sticky broadcast cancellation signal for `events.subscribe` tasks so both
/// the producer and any blocked native write observe revocation simultaneously.
pub(crate) struct SubscriptionSignal {
    cancelled: tokio::sync::watch::Sender<bool>,
    credential: se_store::RecordId,
}
impl SubscriptionSignal {
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<bool> {
        self.cancelled.subscribe()
    }
    pub(crate) fn is_cancelled(&self) -> bool {
        *self.cancelled.borrow()
    }
    fn cancel(&self) {
        self.cancelled.send_replace(true);
    }
}
pub(crate) struct Wait {
    registry: Arc<Waits>,
    key: WaitKey,
    pub(crate) signal: Arc<Signal>,
    _permit: OwnedSemaphorePermit,
}
pub(crate) struct SubscriptionWait {
    registry: Arc<Waits>,
    id: u64,
    pub(crate) signal: Arc<SubscriptionSignal>,
    _permit: OwnedSemaphorePermit,
}
impl Waits {
    #[cfg(feature = "remote")]
    pub(crate) fn enable_return_mail(&self) {
        self.return_mail.store(true, Ordering::Release);
    }
    #[cfg(feature = "remote")]
    pub(crate) fn has_return_mail(&self) -> bool {
        self.return_mail.load(Ordering::Acquire)
    }
    #[cfg(feature = "remote")]
    pub(crate) fn forwards(&self) -> Arc<crate::remote::ssh::Forwards> {
        self.forwards
            .get_or_init(|| Arc::new(crate::remote::ssh::Forwards::default()))
            .clone()
    }
    #[cfg(feature = "remote")]
    pub(crate) fn remote_control(&self) -> Option<&Arc<crate::remote::control::Control>> {
        self.remote_control.get()
    }
    #[cfg(feature = "remote")]
    pub(crate) fn install_remote_control(
        &self,
        control: Arc<crate::remote::control::Control>,
    ) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SeError::invalid("remote control", "an open owning host"));
        }
        // A losing first-use initializer discards only its own key/public caches.
        let _ = self.remote_control.set(control);
        Ok(())
    }

    pub(crate) fn remote(&self) -> Option<&Arc<crate::remote::broker::RemoteBroker>> {
        self.remote.get()
    }
    pub(crate) fn install_remote(
        &self,
        broker: Arc<crate::remote::broker::RemoteBroker>,
    ) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SeError::invalid(
                "remote source broker",
                "an open source host before its shutdown fence",
            ));
        }
        self.remote.set(broker).map_err(|_| {
            SeError::invalid(
                "remote source broker",
                "one explicit installation before serving",
            )
        })
    }
    pub(crate) fn remote_fence_committed(
        &self,
        changes: &crate::runtime::mail::Revocations,
    ) -> Result<()> {
        if let Some(broker) = self.remote.get() {
            broker.fence_committed(changes)?;
        }
        Ok(())
    }
    pub(crate) fn fence_remote(&self, changes: &crate::runtime::mail::Revocations) -> Result<()> {
        if let Some(broker) = self.remote.get() {
            broker.fence(changes)?;
        }
        Ok(())
    }

    pub(crate) fn new(maximum: usize) -> Arc<Self> {
        Arc::new(Self {
            #[cfg(feature = "remote")]
            return_mail: AtomicBool::new(false),
            client_activity: crate::runtime::client_activity::Activity::new(),
            bells: bell::Bells::new(maximum),
            #[cfg(feature = "remote")]
            remote_control: std::sync::OnceLock::new(),
            #[cfg(feature = "remote")]
            forwards: std::sync::OnceLock::new(),
            remote: std::sync::OnceLock::new(),
            commits: tokio::sync::watch::channel(0).0,
            maximum,
            sessions: Mutex::new(BTreeMap::new()),
            next_subscription_id: AtomicU64::new(1),
            subscriptions: Mutex::new(BTreeMap::new()),
            retained: Arc::new(Semaphore::new(maximum.saturating_mul(2))),
            closed: AtomicBool::new(false),
            native: Mutex::new(Vec::new()),
        })
    }
    pub(crate) fn register(
        self: &Arc<Self>,
        session: SessionId,
        recipient: crate::runtime::MailRecipient,
        credential: se_store::RecordId,
    ) -> Result<Wait> {
        let key = WaitKey::Session(recipient.project.clone(), session);
        self.park(key, recipient, Some(credential))
    }
    /// Park a bounded `stateengine_msg_wait` MCP tool wait without displacing
    /// an HTTP bell or `se msg wait` watcher for the same `(project, session)`.
    pub(crate) fn register_mcp(
        self: &Arc<Self>,
        session: SessionId,
        recipient: crate::runtime::MailRecipient,
    ) -> Result<Wait> {
        let key = WaitKey::Mcp(recipient.project.clone(), session);
        self.park(key, recipient, None)
    }
    /// Park the Owner's lease-less wait as an external seat. It shares the
    /// session waits' capacity, commit wakes and shutdown; a newer wait for the
    /// same seat replaces it.
    pub(crate) fn register_seat(
        self: &Arc<Self>,
        recipient: crate::runtime::MailRecipient,
    ) -> Result<Wait> {
        let key = WaitKey::Seat(recipient.project.clone(), recipient.agent.clone());
        self.park(key, recipient, None)
    }
    fn park(
        self: &Arc<Self>,
        key: WaitKey,
        recipient: crate::runtime::MailRecipient,
        credential: Option<se_store::RecordId>,
    ) -> Result<Wait> {
        let permit = Arc::clone(&self.retained)
            .try_acquire_owned()
            .map_err(|_| {
                SeError::invalid("parked mail capacity", "retry after an earlier wait closes")
            })?;
        let mut sessions = self.sessions.lock().map_err(|_| poisoned())?;
        if self.closed.load(Ordering::Acquire) {
            return Err(SeError::invalid(
                "parked mail",
                "a running host before shutdown",
            ));
        }
        if !sessions.contains_key(&key) && sessions.len() >= self.maximum {
            return Err(SeError::invalid(
                "parked mail capacity",
                "one wait per negotiated session slot",
            ));
        }
        let signal = Arc::new(Signal {
            changed: Notify::new(),
            cancelled: AtomicBool::new(false),
            recipient,
            credential,
        });
        if let Some(previous) = sessions.insert(key.clone(), Arc::clone(&signal)) {
            previous.cancelled.store(true, Ordering::Release);
            previous.changed.notify_one();
        }
        Ok(Wait {
            registry: Arc::clone(self),
            key,
            signal,
            _permit: permit,
        })
    }
    /// Register an `events.subscribe` watcher without displacing a parked
    /// `se msg wait` / HTTP mail wait for the same `(project, session)`.
    pub(crate) fn register_subscription(
        self: &Arc<Self>,
        session: SessionId,
        recipient: crate::runtime::MailRecipient,
        credential: se_store::RecordId,
    ) -> Result<SubscriptionWait> {
        let permit = Arc::clone(&self.retained)
            .try_acquire_owned()
            .map_err(|_| {
                SeError::invalid(
                    "event subscription capacity",
                    "retry after an earlier stream closes",
                )
            })?;
        let mut subscriptions = self.subscriptions.lock().map_err(|_| poisoned())?;
        if self.closed.load(Ordering::Acquire) {
            return Err(SeError::invalid(
                "event subscription",
                "a running host before shutdown",
            ));
        }
        if subscriptions.len() >= self.maximum {
            return Err(SeError::invalid(
                "event subscription capacity",
                "retry after an earlier stream closes",
            ));
        }
        let signal = Arc::new(SubscriptionSignal {
            cancelled: tokio::sync::watch::channel(false).0,
            credential,
        });
        let id = self.next_subscription_id.fetch_add(1, Ordering::Relaxed);
        subscriptions.insert(id, (recipient.project, session, Arc::clone(&signal)));
        Ok(SubscriptionWait {
            registry: Arc::clone(self),
            id,
            signal,
            _permit: permit,
        })
    }
    pub(crate) fn committed(&self, recipients: &[crate::runtime::MailRecipient]) -> Result<()> {
        self.commits
            .send_modify(|revision| *revision = revision.wrapping_add(1));
        // Every successful completion, including quiet mail and captures, wakes
        // remote replay. The existing completion observer survives cancellation.
        #[cfg(feature = "remote")]
        if let Some(control) = self.remote_control.get()
            && let Some(publisher) = control.live()?
        {
            publisher.committed();
        }
        if recipients.is_empty() {
            return Ok(());
        }
        for signal in self.sessions.lock().map_err(|_| poisoned())?.values() {
            if recipients.contains(&signal.recipient) {
                signal.changed.notify_one();
            }
        }
        let mut native = self.native.lock().map_err(|_| poisoned())?;
        native.retain(|(_, signal)| signal.strong_count() > 0);
        for (recipient, signal) in native.iter() {
            if recipients.contains(recipient)
                && let Some(signal) = signal.upgrade()
            {
                signal.wake();
            }
        }
        Ok(())
    }
    pub(crate) fn register_native(
        &self,
        recipient: crate::runtime::MailRecipient,
        signal: &Arc<crate::runtime::mail::NativeSignal>,
    ) -> Result<()> {
        let mut native = self.native.lock().map_err(|_| poisoned())?;
        native.retain(|(_, signal)| signal.strong_count() > 0);
        if native
            .iter()
            .any(|(_, old)| old.ptr_eq(&Arc::downgrade(signal)))
        {
            return Ok(());
        }
        if self.closed.load(Ordering::Acquire) || native.len() >= self.maximum {
            return Err(SeError::invalid(
                "native mail subscriptions",
                "available session capacity before drain",
            ));
        }
        native.push((recipient, Arc::downgrade(signal)));
        Ok(())
    }
    pub(crate) fn catch_up_native(&self) -> Result<()> {
        for (_, signal) in self.native.lock().map_err(|_| poisoned())?.iter() {
            if let Some(signal) = signal.upgrade() {
                signal.wake();
            }
        }
        Ok(())
    }
    pub(crate) fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        self.commits.send_modify(|_| {}); // Recheck admission without advancing the revision.
        #[cfg(feature = "remote")]
        if let Some(control) = self.remote_control.get() {
            control.request_close();
        }
        for signal in self.sessions.lock().map_err(|_| poisoned())?.values() {
            signal.cancelled.store(true, Ordering::Release);
            signal.changed.notify_one();
        }
        for (_, _, signal) in self.subscriptions.lock().map_err(|_| poisoned())?.values() {
            signal.cancel();
        }
        for (_, signal) in self.native.lock().map_err(|_| poisoned())?.iter() {
            if let Some(signal) = signal.upgrade() {
                signal.wake();
            }
        }
        Ok(())
    }
    pub(crate) fn interrupt(&self, session: &SessionId) -> Result<()> {
        for (key, signal) in self.sessions.lock().map_err(|_| poisoned())?.iter() {
            if matches!(
                key,
                WaitKey::Session(_, found) | WaitKey::Mcp(_, found) if found == session
            ) {
                signal.cancelled.store(true, Ordering::Release);
                signal.changed.notify_one();
            }
        }
        for (_, found, signal) in self.subscriptions.lock().map_err(|_| poisoned())?.values() {
            if found == session {
                signal.cancel();
            }
        }
        Ok(())
    }
    pub(crate) fn wake_revoked(
        &self,
        changes: &crate::runtime::mail::Revocations,
    ) -> Result<BTreeSet<SessionId>> {
        if changes.sessions.is_empty() && changes.credentials.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut bells: BTreeSet<_> = changes.sessions.iter().map(|(_, id)| id.clone()).collect();
        for (project, session, signal) in
            self.subscriptions.lock().map_err(|_| poisoned())?.values()
        {
            if changes.affects(project, session, Some(signal.credential)) {
                bells.insert(session.clone());
                signal.cancel();
            }
        }
        for (key, signal) in self.sessions.lock().map_err(|_| poisoned())?.iter() {
            match key {
                WaitKey::Session(project, session) => {
                    if changes.affects(project, session, signal.credential) {
                        bells.insert(session.clone());
                        signal.changed.notify_one();
                    }
                }
                WaitKey::Mcp(project, session) => {
                    if changes.affects(project, session, signal.credential)
                        || changes.credentials.iter().any(|(p, _)| p == project)
                    {
                        signal.changed.notify_one();
                    }
                }
                WaitKey::Seat(_, _) => {}
            }
        }
        Ok(bells)
    }
}
impl Drop for Wait {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.registry.sessions.lock()
            && sessions
                .get(&self.key)
                .is_some_and(|signal| Arc::ptr_eq(signal, &self.signal))
        {
            sessions.remove(&self.key);
        }
    }
}
impl Drop for SubscriptionWait {
    fn drop(&mut self) {
        if let Ok(mut subscriptions) = self.registry.subscriptions.lock() {
            subscriptions.remove(&self.id);
        }
    }
}
fn poisoned() -> SeError {
    se_core::scope::unreadable("parked mail registry", "session registry is poisoned")
}

#[derive(serde::Serialize)]
pub(crate) struct Page {
    #[serde(skip)]
    pub session: SessionId,
    #[serde(skip)]
    pub recipient: crate::runtime::MailRecipient,
    #[serde(skip)]
    pub credential: se_store::RecordId,
    pub ids: Vec<se_types::MessageId>,
    pub cursor: se_types::Cursor,
    pub complete: bool,
    /// See `Inbox::sent_after`; decides freshness instead of cursor movement.
    #[serde(skip)]
    pub sent_after: bool,
}
impl HostedRouter {
    async fn mail_page(&self, secret: Arc<Secret>, deadline: &Deadline) -> Result<Page> {
        self.check_open()?;
        let context = self.context.clone();
        self.execution
            .blocking
            .run(crate::BlockingClass::Foreground, deadline, move || {
                context.mail_page(&secret)
            })
            .await
    }
    async fn mail_held(&self, session: SessionId, deadline: &Deadline) -> Result<bool> {
        let bells = Arc::clone(&self.execution.mail_waits.bells);
        self.execution
            .blocking
            .run(crate::BlockingClass::Foreground, deadline, move || {
                bells.held(&session)
            })
            .await
    }
    pub(crate) async fn next_mail(
        &self,
        secret: Arc<Secret>,
        after: Option<String>,
        active: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
        deadline: &Deadline,
    ) -> Result<Page> {
        let active = active.lock().map_err(|_| poisoned())?.take();
        let bounded = deadline.stage(Duration::from_secs(25))?;
        let deadline = &bounded;
        let until = tokio::time::Instant::from_std(deadline.at() - Duration::from_secs(1));
        let first = self.mail_page(Arc::clone(&secret), deadline).await?;
        if self.mail_held(first.session.clone(), deadline).await? {
            return Err(SeError::invalid(
                "Claude mail hold",
                "explicit /stateengine-mail-resume; new mail or reconnect never clears a human hold",
            ));
        }
        // Subscribe before the deciding read so a committed change cannot fall
        // between the snapshot and installing the event waiter.
        let wait =
            self.execution
                .mail_waits
                .register(first.session, first.recipient, first.credential)?;
        drop(active);
        loop {
            let mut changed = std::pin::pin!(wait.signal.changed.notified());
            changed.as_mut().enable();
            if wait.signal.cancelled.load(Ordering::Acquire) {
                return Err(SeError::invalid(
                    "parked mail",
                    "this session's current wait; replaced or stopped",
                ));
            }
            let page = self.mail_page(Arc::clone(&secret), deadline).await?;
            if self.mail_held(page.session.clone(), deadline).await? {
                return Err(SeError::invalid(
                    "Claude mail hold",
                    "explicit /stateengine-mail-resume",
                ));
            }
            if !page.ids.is_empty() && after.as_deref() != Some(page.cursor.as_str()) {
                return Ok(page);
            }
            if tokio::time::timeout_at(until, changed).await.is_err() {
                // Revocation/expiry and final inbox state are rechecked even on
                // timeout. The GET never marks any message read or delivered.
                return self.mail_page(secret, deadline).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_store::RecordIdentity;
    fn recipient() -> Result<crate::runtime::MailRecipient> {
        Ok(crate::runtime::MailRecipient {
            project: se_types::ProjectId::from_parts(1, [1; 10])?,
            agent: se_types::AgentId::from_parts(1, [2; 10])?,
        })
    }
    fn credential(n: u8) -> Result<se_store::RecordId> {
        let mut bytes = [n; 16];
        bytes[6] = 0x70 | (n & 0x0f);
        bytes[8] = 0x80 | (n & 0x3f);
        se_store::RecordId::from_bytes(bytes)
            .map_err(|error| se_core::store_error::store_error(&error))
    }
    #[test]
    fn revocations_wake_only_the_bound_session_or_credential_in_its_project() -> Result<()> {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        let registry = Waits::new(3);
        let own = recipient()?;
        let foreign = crate::runtime::MailRecipient {
            project: ProjectId::from_parts(1, [8; 10])?,
            agent: own.agent.clone(),
        };
        let session = SessionId::from_parts(1, [4; 10])?;
        let second_session = SessionId::from_parts(1, [5; 10])?;
        let first = registry.register(session.clone(), own.clone(), credential(1)?)?;
        let second = registry.register(second_session.clone(), own.clone(), credential(2)?)?;
        let other = registry.register(session.clone(), foreign, credential(1)?)?;
        let subscription = registry.register_subscription(session, own.clone(), credential(1)?)?;
        assert!(!first.signal.cancelled.load(Ordering::Acquire));
        let mut context = Context::from_waker(Waker::noop());
        let mut a = Box::pin(first.signal.changed.notified());
        let mut b = Box::pin(second.signal.changed.notified());
        let mut c = Box::pin(other.signal.changed.notified());
        assert!(a.as_mut().poll(&mut context).is_pending());
        assert!(b.as_mut().poll(&mut context).is_pending());
        assert!(c.as_mut().poll(&mut context).is_pending());
        let bells = registry.wake_revoked(&crate::runtime::mail::Revocations {
            sessions: vec![],
            credentials: vec![(own.project.clone(), credential(1)?)],
        })?;
        assert_eq!(bells.len(), 1);
        assert!(subscription.signal.is_cancelled());
        assert!(a.as_mut().poll(&mut context).is_ready());
        assert!(b.as_mut().poll(&mut context).is_pending());
        assert!(c.as_mut().poll(&mut context).is_pending());
        let mut again = Box::pin(first.signal.changed.notified());
        assert!(again.as_mut().poll(&mut context).is_pending());
        registry.wake_revoked(&crate::runtime::mail::Revocations {
            sessions: vec![(own.project, second_session)],
            credentials: vec![],
        })?;
        assert!(again.as_mut().poll(&mut context).is_pending());
        assert!(b.as_mut().poll(&mut context).is_ready());
        assert!(c.as_mut().poll(&mut context).is_pending());
        Ok(())
    }
    #[test]
    fn commits_wake_only_sessions_for_the_exact_recipient() -> Result<()> {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        let registry = Waits::new(3);
        let own = recipient()?;
        let foreign = crate::runtime::MailRecipient {
            project: se_types::ProjectId::from_parts(1, [3; 10])?,
            agent: own.agent.clone(),
        };
        let first = registry.register(
            SessionId::from_parts(1, [4; 10])?,
            own.clone(),
            credential(1)?,
        )?;
        let second = registry.register(
            SessionId::from_parts(1, [5; 10])?,
            own.clone(),
            credential(1)?,
        )?;
        let other =
            registry.register(SessionId::from_parts(1, [6; 10])?, foreign, credential(2)?)?;
        let mut context = Context::from_waker(Waker::noop());
        registry.committed(&[])?;
        let mut a = Box::pin(first.signal.changed.notified());
        let mut b = Box::pin(second.signal.changed.notified());
        let mut c = Box::pin(other.signal.changed.notified());
        assert!(a.as_mut().poll(&mut context).is_pending());
        assert!(b.as_mut().poll(&mut context).is_pending());
        assert!(c.as_mut().poll(&mut context).is_pending());
        registry.committed(&[own])?;
        assert!(a.as_mut().poll(&mut context).is_ready());
        assert!(b.as_mut().poll(&mut context).is_ready());
        assert!(c.as_mut().poll(&mut context).is_pending());
        Ok(())
    }
    #[test]
    fn replacement_cancels_only_its_predecessor_and_keeps_capacity_bounded() -> Result<()> {
        let registry = Waits::new(1);
        let session = SessionId::from_parts(1, [1; 10])?;
        let other = SessionId::from_parts(1, [2; 10])?;
        let first = registry.register(session.clone(), recipient()?, credential(1)?)?;
        assert!(
            registry
                .register(other.clone(), recipient()?, credential(1)?)
                .is_err()
        );
        let second = registry.register(session.clone(), recipient()?, credential(1)?)?;
        assert!(first.signal.cancelled.load(Ordering::Acquire));
        assert!(!second.signal.cancelled.load(Ordering::Acquire));
        assert!(
            registry
                .register(session.clone(), recipient()?, credential(1)?)
                .is_err()
        );
        drop(first);
        assert!(
            registry
                .register(other.clone(), recipient()?, credential(1)?)
                .is_err()
        );
        assert_eq!(registry.retained.available_permits(), 1);
        drop(second);
        let last = registry.register(other, recipient()?, credential(1)?)?;
        registry.close()?;
        assert!(last.signal.cancelled.load(Ordering::Acquire));
        assert!(
            registry
                .register(session, recipient()?, credential(1)?)
                .is_err()
        );
        drop(last);
        assert_eq!(registry.retained.available_permits(), 2);
        Ok(())
    }
    #[test]
    fn subscriptions_do_not_displace_parked_mail_wait_and_fence_on_revoke() -> Result<()> {
        let registry = Waits::new(2);
        let session = SessionId::from_parts(1, [7; 10])?;
        let cred = credential(1)?;
        let mail_wait = registry.register(session.clone(), recipient()?, cred)?;
        let sub_wait = registry.register_subscription(session.clone(), recipient()?, cred)?;
        assert!(!mail_wait.signal.cancelled.load(Ordering::Acquire));
        assert!(!sub_wait.signal.is_cancelled());
        registry.wake_revoked(&crate::runtime::mail::Revocations {
            sessions: vec![(recipient()?.project, session)],
            credentials: Vec::new(),
        })?;
        assert!(sub_wait.signal.is_cancelled());
        drop(sub_wait);
        drop(mail_wait);
        Ok(())
    }
}
