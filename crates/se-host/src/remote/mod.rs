//! Shared optional remote-client seams. Declaring these values starts no task,
//! listener, timer or allocation. Design 45 §§3–6 and 47 §§5/9 govern consumers.
#[cfg(feature = "remote")]
use se_types::Result;
#[cfg(feature = "remote")]
use std::sync::Arc;
#[cfg(feature = "remote")]
pub mod client;
#[cfg(feature = "remote")]
pub(crate) mod control;
#[cfg(feature = "remote")]
pub use control::{BootstrapSession, startup_notice};
/// Output of an Owner remote control call. Bootstrap stays typed so its
/// `LinkSecret` never passes through an unzeroized `serde_json::Value`.
#[cfg(feature = "remote")]
pub enum OwnerOutput {
    Plain(Box<crate::OperationOutput>),
    Bootstrap(Box<BootstrapSession>),
}
#[cfg(feature = "remote")]
impl OwnerOutput {
    pub fn into_plain(self) -> Result<crate::OperationOutput> {
        match self {
            Self::Plain(output) => Ok(*output),
            Self::Bootstrap(_) => Err(se_types::SeError::invalid(
                "remote authority control",
                "a non-bootstrap control response",
            )),
        }
    }
}
#[cfg(feature = "remote")]
pub(crate) use se_remote_host::cursor;
#[cfg(feature = "remote")]
pub use se_remote_host::listener;
#[cfg(feature = "remote")]
pub use se_remote_host::publish;
#[cfg(feature = "remote")]
pub use se_remote_host::ssh;
#[cfg(feature = "remote")]
pub mod service;
#[cfg(feature = "remote")]
pub use client::ClientConnector;
mod owner_input;
#[cfg(feature = "remote")]
pub(crate) use owner_input::OwnerCall;
pub use owner_input::OwnerInput;
#[cfg(feature = "remote")]
pub use owner_input::{LaunchPermissionChange, SourcePermissionChange};
#[cfg(feature = "remote")]
pub use se_remote_host::session;
#[cfg(not(feature = "remote"))]
pub mod session {}
pub use se_remote::RemoteCallContext;
#[cfg(feature = "remote")]
pub use se_remote::wire;
pub use se_remote::{
    ClientConnectionId, CredentialSource, RemoteClient, RemoteConnector, RemoteFuture, RemoteRoute,
    RemoteWatchStream,
};
pub use se_types::remote::*;

#[cfg(feature = "remote")]
pub use se_remote_host::auth;
#[cfg(feature = "remote")]
pub use se_remote_host::keys;

#[cfg(feature = "remote")]
pub use se_remote_host::read;

#[cfg(feature = "remote")]
pub use se_remote_host::bindings;
#[cfg(feature = "listener")]
pub mod broker;

#[cfg(feature = "remote")]
pub(crate) use se_remote_host::view_request;

#[cfg(feature = "remote")]
pub struct RemoteBlockingRunner(pub crate::runtime::BlockingPool);

#[cfg(feature = "remote")]
fn deadline_for(timeout: std::time::Duration) -> Result<crate::client::lease::Deadline> {
    crate::client::lease::Deadline::from_options(&crate::client::ClientOptions {
        expected_generation: None,
        timeout,
        cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    })
}

#[cfg(feature = "remote")]
impl se_remote_host::BlockingRunner for RemoteBlockingRunner {
    fn run_foreground(
        &self,
        timeout: std::time::Duration,
        work: Box<dyn FnOnce() -> Result<Box<dyn std::any::Any + Send>> + Send>,
    ) -> RemoteFuture<'_, Box<dyn std::any::Any + Send>> {
        Box::pin(async move {
            let deadline = deadline_for(timeout)?;
            self.0
                .run(crate::runtime::BlockingClass::Foreground, &deadline, work)
                .await
        })
    }
    fn run_owned(
        &self,
        timeout: std::time::Duration,
        work: Box<dyn FnOnce() -> Result<Box<dyn std::any::Any + Send>> + Send>,
    ) -> RemoteFuture<'_, Box<dyn std::any::Any + Send>> {
        Box::pin(async move {
            let deadline = deadline_for(timeout)?;
            self.0.run_owned(&deadline, work).await
        })
    }
}

#[cfg(feature = "remote")]
pub(crate) fn remote_deadline() -> Result<crate::client::lease::Deadline> {
    deadline_for(std::time::Duration::from_secs(30))
}

#[cfg(feature = "remote")]
impl se_remote_host::WriterFaultObserver for crate::runtime::tasks::OwnershipFault {
    fn observe_writer(&self, error: &se_store::StoreError) {
        crate::runtime::tasks::OwnershipFault::observe_writer(self, error);
    }
}

/// Read the immutable creator of an ephemeral source under its local admission.
#[cfg(feature = "listener")]
pub(crate) async fn source_parent(
    context: &crate::runtime::ExecutionContext,
    admission: &se_store::Admission,
    deadline: &crate::client::lease::Deadline,
) -> se_types::Result<Option<se_types::AgentId>> {
    use se_store::{Actor, EventBody, Snapshot};
    let actor = admission.actor.clone();
    crate::runtime::store::Store::for_execution(context)
        .read(admission.clone(), deadline, move |cx| {
            let record = se_core::scope::require_present(
                cx.read
                    .principal(actor)
                    .map_err(|e| se_core::store_error::store_error(&e))?,
                "remote source principal",
                "Restore the current source agent's registration.",
            )?;
            let EventBody::PrincipalRegistered {
                ephemeral,
                created_by,
                ..
            } = &record.original.as_deref().unwrap_or(&record.current).body
            else {
                return Err(se_types::SeError::invalid(
                    "remote source principal",
                    "its original registration",
                ));
            };
            let Some(_) = ephemeral else {
                return Ok(None);
            };
            Ok(match created_by {
                Some(Actor::Agent(parent)) => Some(parent.clone()),
                Some(Actor::Human(_) | Actor::Remote(_) | Actor::Chief(_) | Actor::Guest)
                | None => None,
            })
        })
        .await
}
