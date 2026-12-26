//! Shared CLI/MCP connector: one pinned socket, per-call identity, bounded queues.
use super::channel::unavailable;
use super::wire::{ClientFrame, Phase, Reply, RequestId, ServerFrame};
use super::*;
use se_types::{Detail, Result, SeError, details};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Mutex;
mod connection;
mod negotiated;
mod watch;
use connection::Connection;

#[derive(Clone)]
pub struct ClientConnector {
    peer: Arc<dyn super::channel::PeerIo>,
}
impl ClientConnector {
    pub fn new(peer: Arc<dyn super::channel::PeerIo>) -> Self {
        Self { peer }
    }
    pub fn connect(
        &self,
        route: RemoteRoute,
        device: MachineSession,
        signer: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'_, Arc<dyn RemoteClient>> {
        Box::pin(async move {
            let client = Arc::new(Client {
                route,
                device,
                signer,
                peer: self.peer.clone(),
                connection: Arc::new(Mutex::new(None)),
                stopped: Arc::new(AtomicBool::new(false)),
            });
            client.connection().await?;
            Ok(client as Arc<dyn RemoteClient>)
        })
    }
}
impl RemoteConnector for ClientConnector {
    fn connect(
        &self,
        route: RemoteRoute,
        device: MachineSession,
        signer: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'_, Arc<dyn RemoteClient>> {
        ClientConnector::connect(self, route, device, signer)
    }
}
#[derive(Clone)]
struct Client {
    route: RemoteRoute,
    device: MachineSession,
    signer: Arc<dyn CredentialSource>,
    peer: Arc<dyn super::channel::PeerIo>,
    connection: Arc<Mutex<Option<Arc<Connection>>>>,
    stopped: Arc<AtomicBool>,
}
impl Client {
    async fn connection(&self) -> Result<Arc<Connection>> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(unavailable(
                "source connector has been closed by its owning host",
            ));
        }
        let mut current = self.connection.lock().await;
        if self.stopped.load(Ordering::Acquire) {
            return Err(unavailable(
                "source connector has been closed by its owning host",
            ));
        }
        if let Some(connection) = current.as_ref().filter(|c| !c.closed()) {
            return Ok(connection.clone());
        }
        if let Some(old) = current.as_ref() {
            old.close().await?;
            // Report a terminal failure once, then forget it: keeping the
            // closed connection would refuse every later call with it forever.
            let terminal = old.check_retry();
            *current = None;
            terminal?;
        }
        let socket = self
            .peer
            .open(self.route.clone(), &self.device, self.signer.clone())
            .await?;
        let connection = Connection::new(socket);
        *current = Some(connection.clone());
        Ok(connection)
    }
    fn invocation(
        &self,
        call: &RemoteCallContext,
        request: RemoteRequest,
    ) -> Result<RemoteInvocation> {
        let invocation = call.invocation(&self.device, request)?;
        if let RemoteRequest::Atlas(r) = &invocation.request {
            if !self
                .device
                .scope
                .allows_project(RemoteVerb::List, &r.project)
            {
                return Err(unavailable(
                    "requested project is outside this device's exact saved scope",
                ));
            }
            return Ok(invocation);
        }
        let (verb, targets) = match &invocation.request {
            RemoteRequest::Launch(r) => (RemoteVerb::Launch, std::slice::from_ref(&r.target)),
            RemoteRequest::Stop(r) => (RemoteVerb::Stop, std::slice::from_ref(&r.target)),
            RemoteRequest::Delegate(r) => (RemoteVerb::Launch, std::slice::from_ref(&r.target)),
            RemoteRequest::List(r) => (RemoteVerb::List, r.targets.as_slice()),
            RemoteRequest::Watch(r) => (RemoteVerb::Watch, r.targets.as_slice()),
            RemoteRequest::Send(r) => (RemoteVerb::Send, std::slice::from_ref(&r.target)),
            RemoteRequest::Reply(r) => (RemoteVerb::Send, std::slice::from_ref(&r.target)),
            RemoteRequest::Replies(r) => (RemoteVerb::Send, std::slice::from_ref(&r.target)),
            RemoteRequest::ResolveContact(r) => (RemoteVerb::Send, std::slice::from_ref(&r.target)),
            RemoteRequest::ApprovalList(r) => (RemoteVerb::List, r.targets.as_slice()),
            // The destination answers from its record of this agent's launch.
            RemoteRequest::HelperOutcome(_) => return Ok(invocation),
            RemoteRequest::ApprovalDecide(r) => (RemoteVerb::Send, std::slice::from_ref(&r.target)),
            RemoteRequest::Atlas(_) => {
                return Err(unavailable("unexpected remote Atlas scope path"));
            }
        };
        // Launch consent and stop authority live on the destination, separately
        // from the legacy saved scope. Asking never grants either.
        if !matches!(verb, RemoteVerb::Launch | RemoteVerb::Stop)
            && (!self.device.scope.verbs.contains(&verb)
                || targets.iter().any(|t| {
                    !self.device.scope.targets.is_empty() && !self.device.scope.targets.contains(t)
                }))
        {
            return Err(unavailable(
                "request is outside this device's exact saved scope",
            ));
        }
        Ok(invocation)
    }
    /// Ask once more, on a new connection, when the host hangs up on a kind
    /// of question it may be too old to read. Such a host hangs up again; one
    /// that was only restarting answers, and one that ended this machine's
    /// access says so.
    async fn ask_atlas(
        &self,
        call: Arc<RemoteCallContext>,
        invocation: RemoteInvocation,
        kind: RemoteAtlasKind,
    ) -> Result<Reply> {
        for _ in 0..2 {
            let connection = self.connection().await?;
            let result = connection.once(call.clone(), invocation.clone()).await;
            if result.is_ok() || !kind.may_be_unknown() || !connection.hung_up() {
                return result;
            }
        }
        Err(SeError::new(Detail::RuntimeIncompatible(
            details::RuntimeIncompatible {
                subject: "on the remote machine".into(),
                reason: format!(
                    "it closed the connection both times it was asked for {kind}, as versions without it do"
                ),
                next_step: "Update StateEngine on that machine. Its other remote Atlas queries need no update.".into(),
            },
        )))
    }
}
impl RemoteClient for Client {
    fn reply(
        &self,
        call: RemoteCallContext,
        request: RemoteSendReply,
    ) -> RemoteFuture<'_, RemoteSendResult> {
        Box::pin(async move {
            let key = request.idempotency_key.to_string();
            let invocation = self.invocation(&call, RemoteRequest::Reply(request))?;
            match self
                .connection()
                .await?
                .once(Arc::new(call), invocation)
                .await?
            {
                Reply::Send(value) if value.schema == RemoteSendResult::SCHEMA => Ok(*value),
                _ => Err(unknown_send(key)),
            }
        })
    }
    fn resolve_contact(
        &self,
        call: RemoteCallContext,
        request: RemoteResolveContact,
    ) -> RemoteFuture<'_, RemoteContactResult> {
        Box::pin(async move {
            let invocation = self.invocation(&call, RemoteRequest::ResolveContact(request))?;
            match self
                .connection()
                .await?
                .once(Arc::new(call), invocation)
                .await?
            {
                Reply::Contact(value) if value.schema == RemoteContactResult::SCHEMA => Ok(*value),
                _ => Err(unavailable(
                    "remote contact recovery is incompatible; update both installations through pairing",
                )),
            }
        })
    }
    fn replies(
        &self,
        call: RemoteCallContext,
        request: RemoteReplies,
    ) -> RemoteFuture<'_, RemoteRepliesResult> {
        Box::pin(async move {
            let invocation = self.invocation(&call, RemoteRequest::Replies(request))?;
            let connection = self.connection().await?;
            match connection.once(Arc::new(call), invocation).await? {
                Reply::Replies(value) if value.schema == RemoteRepliesResult::SCHEMA => Ok(*value),
                _ => Err(unavailable(
                    "remote return-mail response has an incompatible schema; update both installations through pairing",
                )),
            }
        })
    }

    fn launch(
        &self,
        call: RemoteCallContext,
        request: RemoteLaunch,
    ) -> RemoteFuture<'_, RemoteLaunchResult> {
        Box::pin(async move {
            let key = request.idempotency_key.to_string();
            let invocation = self.invocation(&call, RemoteRequest::Launch(request))?;
            let connection = self.connection().await?;
            match connection.once(Arc::new(call), invocation).await {
                Ok(Reply::Launch(value)) if value.schema == RemoteLaunchResult::SCHEMA => {
                    Ok(*value)
                }
                Ok(_) => Err(unknown_mutation("remote.launch", key)),
                Err(error) => Err(error),
            }
        })
    }
    fn stop(
        &self,
        call: RemoteCallContext,
        request: RemoteStop,
    ) -> RemoteFuture<'_, RemoteStopResult> {
        Box::pin(async move {
            let key = request.idempotency_key.to_string();
            let invocation = self.invocation(&call, RemoteRequest::Stop(request))?;
            let connection = self.connection().await?;
            match connection.once(Arc::new(call), invocation).await {
                Ok(Reply::Stop(value)) if value.schema == RemoteStopResult::SCHEMA => Ok(*value),
                Ok(_) => Err(unknown_mutation("remote.stop", key)),
                Err(error) => Err(error),
            }
        })
    }
    fn delegate(
        &self,
        call: RemoteCallContext,
        request: RemoteDelegate,
    ) -> RemoteFuture<'_, RemoteDelegateResult> {
        Box::pin(async move {
            let key = request.idempotency_key.to_string();
            let invocation = self.invocation(&call, RemoteRequest::Delegate(request))?;
            let connection = self.connection().await?;
            match connection.once(Arc::new(call), invocation).await {
                Ok(Reply::Delegate(value)) if value.schema == RemoteDelegateResult::SCHEMA => {
                    Ok(*value)
                }
                Ok(_) => Err(unknown_mutation("remote.delegate", key)),
                Err(error) => Err(error),
            }
        })
    }
    fn capabilities(&self) -> RemoteFuture<'_, RemoteCapabilities> {
        Box::pin(async move { Ok(self.connection().await?.peer()) })
    }
    fn approvals(
        &self,
        call: RemoteCallContext,
        request: RemoteApprovalList,
    ) -> RemoteFuture<'_, RemoteApprovalListResult> {
        Box::pin(self.list_approvals(call, request))
    }
    fn decide_approval(
        &self,
        call: RemoteCallContext,
        request: RemoteApprovalDecide,
    ) -> RemoteFuture<'_, RemoteApprovalDecideResult> {
        Box::pin(self.answer_approval(call, request))
    }
    fn helper_outcome(
        &self,
        call: RemoteCallContext,
        request: RemoteHelperOutcome,
    ) -> RemoteFuture<'_, RemoteHelperOutcomeResult> {
        Box::pin(self.ask_helper_outcome(call, request))
    }
    fn close(&self) -> RemoteFuture<'_, ()> {
        Box::pin(async move {
            self.stopped.store(true, Ordering::Release);
            let mut current = self.connection.lock().await;
            if let Some(connection) = current.as_ref() {
                connection.close().await?;
            }
            *current = None;
            Ok(())
        })
    }
    fn list(
        &self,
        call: RemoteCallContext,
        request: RemoteList,
    ) -> RemoteFuture<'_, RemoteListResult> {
        Box::pin(async move {
            let invocation = self.invocation(&call, RemoteRequest::List(request))?;
            let connection = self.connection().await?;
            let result = connection.once(Arc::new(call), invocation).await?;
            match result {
                Reply::List(value) if value.schema == RemoteListResult::SCHEMA => Ok(*value),
                _ => Err(unavailable("remote list response type/schema mismatch")),
            }
        })
    }
    fn atlas(
        &self,
        call: RemoteCallContext,
        request: RemoteAtlas,
    ) -> RemoteFuture<'_, RemoteAtlasResult> {
        Box::pin(async move {
            let kind = request.query.kind();
            let invocation = self.invocation(&call, RemoteRequest::Atlas(Box::new(request)))?;
            match self.ask_atlas(Arc::new(call), invocation, kind).await? {
                Reply::Atlas(value) if value.schema == RemoteAtlasResult::SCHEMA => Ok(*value),
                _ => Err(unavailable("remote Atlas response type/schema mismatch")),
            }
        })
    }
    fn watch(
        &self,
        call: RemoteCallContext,
        request: RemoteWatch,
    ) -> RemoteFuture<'_, Box<dyn RemoteWatchStream>> {
        Box::pin(async move {
            self.invocation(&call, RemoteRequest::Watch(request.clone()))?;
            let mut stream = watch::Watch::new(self.clone(), Arc::new(call), request);
            stream.start().await?;
            Ok(Box::new(stream) as Box<dyn RemoteWatchStream>)
        })
    }
    fn send(
        &self,
        call: RemoteCallContext,
        request: RemoteSend,
    ) -> RemoteFuture<'_, RemoteSendResult> {
        Box::pin(async move {
            let key = request.idempotency_key.to_string();
            let invocation = self.invocation(&call, RemoteRequest::Send(request))?;
            let connection = self.connection().await?;
            // Once enqueue succeeds, a missing response is UNKNOWN, never failed or accepted.
            let result = connection.once(Arc::new(call), invocation).await;
            match result {
                Ok(Reply::Send(value)) if value.schema == RemoteSendResult::SCHEMA => Ok(*value),
                Ok(_) => Err(unknown_send(key)),
                Err(error) => Err(error),
            }
        })
    }
}
fn unknown_send(key: String) -> SeError {
    unknown_mutation("remote.send", key)
}
fn unknown_mutation(operation: &'static str, key: String) -> SeError {
    SeError::from(
        se_types::ErrorBody::new(Detail::CommitOutcomeUnknown(
            details::CommitOutcomeUnknown {
                operation: operation.into(),
                key: Some(key),
                natural_events: Vec::new(),
            },
        ))
        .with_retry(se_types::Retry::AfterReread),
    )
}
