//! The owning host's closed list/watch/send/launch/stop adapter. No remote Owner snapshot.
use super::read::SecurityStoreRead;
use super::*;
use se_types::{Result, SeError};
use std::{sync::Arc, time::Duration};
mod approvals;
mod atlas;
mod delegate;
mod destination;
mod failure;
mod helper;
mod launch;
mod list;
mod send;
mod stop;
mod watch;
#[derive(Clone)]
pub struct Service {
    router: crate::runtime::HostedRouter,
    pub(crate) store: Arc<session::SecurityStore>,
    live: Arc<publish::LivePublisher>,
    pub(crate) cursors: cursor::Cursors,
}
impl Service {
    pub fn new(
        router: crate::runtime::HostedRouter,
        store: Arc<session::SecurityStore>,
        live: Arc<publish::LivePublisher>,
        cipher: Arc<keys::CursorCipher>,
        host: RemoteHostId,
    ) -> Self {
        let cursors = cursor::Cursors::new(cipher, host, store.info.clone());
        Self {
            router,
            store,
            live,
            cursors,
        }
    }
    pub(crate) fn watch_local(
        self,
        admission: se_store::Admission,
        input: RemoteWatch,
    ) -> Result<Box<dyn RemoteWatchStream>> {
        self.router.check_open()?;
        let request = view_request::ViewRequest::local(admission, input)?;
        Ok(Box::new(watch::Watch::from_request(self, request)?))
    }
    fn deadline(&self, timeout: Duration) -> Result<crate::client::lease::Deadline> {
        crate::client::lease::Deadline::from_options(&crate::client::ClientOptions {
            expected_generation: Some(self.router.execution.generation),
            timeout,
            cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }
    /// The native coordinator a remote peer's admitted work runs through, its
    /// admission to one project, and its bound.
    fn native(
        &self,
        subject: &str,
        principal: se_types::RemotePrincipalId,
        project: &se_types::ProjectId,
    ) -> Result<(
        Arc<dyn crate::CustodyExecutor>,
        se_store::Admission,
        crate::client::lease::Deadline,
    )> {
        let execution = &self.router.execution;
        let custody = execution.custody.get().cloned().ok_or_else(|| {
            SeError::invalid(subject, "the destination native process coordinator")
        })?;
        let admission = se_store::Admission {
            actor: se_store::Actor::Remote(principal),
            scope: se_store::Scope::Project(project.clone()),
            session: None,
            generation: execution.generation.get(),
        };
        Ok((custody, admission, self.deadline(Duration::from_secs(30))?))
    }
    pub(crate) async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.router.check_open()?;
        let deadline = self.deadline(Duration::from_secs(10))?;
        self.router
            .execution
            .blocking
            .run(crate::runtime::BlockingClass::Foreground, &deadline, work)
            .await
    }
}
impl listener::RemoteService for Service {
    fn execute(&self, request: auth::AuthorizedRemoteRequest) -> RemoteFuture<'_, wire::Reply> {
        Box::pin(async move {
            let _work = self.router.execution.mail_waits.client_work()?;
            match request.request() {
                RemoteRequest::List(input) => {
                    let input = input.clone();
                    let service = self.clone();
                    let request = view_request::ViewRequest::Remote(Box::new(request));
                    self.blocking(move || list::page(&service, &request, &input))
                        .await
                        .map(|value| wire::Reply::List(Box::new(value)))
                }
                RemoteRequest::Launch(_) => self
                    .launch(request)
                    .await
                    .map(|value| wire::Reply::Launch(Box::new(value))),
                RemoteRequest::Stop(_) => self
                    .stop(request)
                    .await
                    .map(|value| wire::Reply::Stop(Box::new(value))),
                RemoteRequest::Delegate(_) => self
                    .delegate(request)
                    .await
                    .map(|value| wire::Reply::Delegate(Box::new(value))),
                RemoteRequest::Send(_) | RemoteRequest::Reply(_) => self
                    .send(request)
                    .await
                    .map(|value| wire::Reply::Send(Box::new(value))),
                RemoteRequest::Replies(_) => self
                    .replies(request)
                    .await
                    .map(|value| wire::Reply::Replies(Box::new(value))),
                RemoteRequest::ResolveContact(_) => self
                    .contact(request)
                    .await
                    .map(|value| wire::Reply::Contact(Box::new(value))),
                RemoteRequest::Atlas(_) => self
                    .atlas(request)
                    .await
                    .map(|value| wire::Reply::Atlas(Box::new(value))),
                RemoteRequest::HelperOutcome(_) => self
                    .helper_outcome(request)
                    .await
                    .map(|value| wire::Reply::HelperOutcome(Box::new(value))),
                RemoteRequest::ApprovalList(_) => self
                    .approvals(request)
                    .await
                    .map(|value| wire::Reply::ApprovalList(Box::new(value))),
                RemoteRequest::ApprovalDecide(_) => self
                    .decide_approval(request)
                    .await
                    .map(|value| wire::Reply::ApprovalDecide(Box::new(value))),
                RemoteRequest::Watch(_) => Err(SeError::invalid(
                    "watch request",
                    "the retained bounded subscription path",
                )),
            }
        })
    }
    fn watch(
        &self,
        request: auth::AuthorizedRemoteRequest,
    ) -> RemoteFuture<'_, Box<dyn RemoteWatchStream>> {
        Box::pin(async move {
            self.router.check_open()?;
            Ok(Box::new(watch::Watch::new(self.clone(), request)?) as Box<dyn RemoteWatchStream>)
        })
    }
}
