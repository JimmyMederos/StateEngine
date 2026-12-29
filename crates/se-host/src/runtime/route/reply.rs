//! Reply framing and commit-outcome preservation for admitted IPC exchanges.
use super::{AdmittedExchange, HostedConnection, timings};
use crate::client::lease::Deadline;
use crate::{
    IpcResponse, IpcResult, OperationOutput,
    runtime::{CommittedWrite, ExecutedCall},
};
use se_types::{ErrorEnvelope, RenderCx, Result, SeError};

#[derive(Clone, Copy)]
pub(super) enum ReplyCommitKind {
    PureRead,
    ReadWithReconcile,
    Mutating,
}

struct ReplyFailureContext {
    committed: Option<CommittedWrite>,
    capture_events: Vec<se_types::EventId>,
    capture_keys: Vec<String>,
    prior_committed: Option<se_types::ErrorCommitted>,
}

impl ReplyFailureContext {
    fn from_outcome(output: &Result<ExecutedCall>, reply_kind: ReplyCommitKind) -> Self {
        let prior_committed = match output {
            Err(error) => match error.committed() {
                se_types::ErrorCommitted::No => None,
                other => Some(other),
            },
            Ok(completed)
                if completed.committed.is_some() || !completed.capture_commits.is_empty() =>
            {
                Some(se_types::ErrorCommitted::Yes)
            }
            Ok(completed) => match completed.reply_committed {
                Some(se_types::ErrorCommitted::No) => None,
                Some(other) => Some(other),
                None => match reply_kind {
                    ReplyCommitKind::PureRead => None,
                    ReplyCommitKind::ReadWithReconcile => Some(se_types::ErrorCommitted::Unknown),
                    ReplyCommitKind::Mutating => Some(se_types::ErrorCommitted::Yes),
                },
            },
        };
        let committed = output
            .as_ref()
            .ok()
            .and_then(|completed| completed.committed.clone());
        let capture_keys = output
            .as_ref()
            .ok()
            .map(|completed| completed.capture_keys.clone())
            .unwrap_or_default();
        let capture_events = output
            .as_ref()
            .ok()
            .into_iter()
            .flat_map(|completed| &completed.capture_commits)
            .map(|commit| commit.event_id.clone())
            .collect();
        Self {
            committed,
            capture_events,
            capture_keys,
            prior_committed,
        }
    }

    fn map_error(&self, error: SeError) -> SeError {
        let error = self
            .committed
            .as_ref()
            .map_or(error.body.clone().into(), |known| {
                known.response_error(error)
            });
        if !self.capture_events.is_empty() {
            SeError::new(se_types::Detail::CaptureIncomplete(
                se_types::details::CaptureIncomplete {
                    committed_events: self.capture_events.clone(),
                    natural_keys: self.capture_keys.clone(),
                    reason: error.to_string(),
                },
            ))
            .with_cause(error)
        } else if self.committed.is_some() {
            error
        } else {
            preserve_reply_committed(error, self.prior_committed)
        }
    }
}

impl AdmittedExchange {
    #[cfg(feature = "remote")]
    pub(crate) async fn reply_owner(
        self,
        result: Result<crate::remote::OwnerOutput>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        self.reply_ipc_result(result, deadline).await
    }
    pub(crate) async fn reply_external(
        self,
        result: Result<OperationOutput>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        self.reply_ipc_result(result, deadline).await
    }
    async fn reply_ipc_result(
        mut self,
        result: Result<impl Into<IpcResult>>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        let prior_committed = match &result {
            Ok(_) => Some(se_types::ErrorCommitted::Unknown),
            Err(error) => match error.committed() {
                se_types::ErrorCommitted::No => None,
                other => Some(other),
            },
        };
        let result = match result {
            Ok(value) => value.into(),
            Err(error) => IpcResult::Error(envelope(&error)?),
        };
        let response = IpcResponse {
            version: se_types::API_VERSION,
            request_id: self.request_id,
            generation: self.connection.connection.negotiated().generation,
            result,
        };
        self.connection
            .connection
            .reply_or_error(response, deadline, true, |error| {
                let error = preserve_reply_committed(error, prior_committed);
                envelope(&error)
            })
            .await?;
        Ok(self.connection)
    }

    /// The original id/API/G are taken from the admitted exchange. A complete
    /// response is budgeted and written once; an incomplete write consumes it.
    pub async fn reply(
        self,
        output: Result<ExecutedCall>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        self.reply_with_error(output, deadline, None).await
    }
    pub(crate) async fn reply_draining(
        self,
        output: Result<ExecutedCall>,
        deadline: &Deadline,
    ) -> Result<HostedConnection> {
        match deadline.remaining() {
            Ok(_) => self.reply(output, deadline).await,
            Err(expired) => {
                // Report known finish facts using the existing finite transport
                // cleanup allowance; neither execution nor storage is renewed.
                self.reply_with_error(
                    output,
                    &super::super::shutdown::cleanup_deadline()?,
                    Some(expired),
                )
                .await
            }
        }
    }
    async fn reply_with_error(
        self,
        output: Result<ExecutedCall>,
        deadline: &Deadline,
        unavailable: Option<SeError>,
    ) -> Result<HostedConnection> {
        // An execution error already carries its authoritative outcome. Only a
        // completed output needs conversion when the shutdown budget expired.
        let unavailable = output.as_ref().ok().and(unavailable);
        let mut connection = self.connection;
        let failure_cx = ReplyFailureContext::from_outcome(&output, self.reply_kind);
        let supports_atlas_ask = connection
            .connection
            .client_supports(crate::CAPABILITY_ATLAS_ASK);
        let result = match output {
            Ok(mut completed) => {
                if !supports_atlas_ask {
                    crate::ipc::downgrade_legacy_atlas_output(&mut completed.output);
                }
                completed.host_phases.admission = Some(self.admission);
                completed.host_phases.admitted_to_encode_us =
                    Some(timings::micros(self.admitted_at.elapsed()));
                encode_executed(completed).map(|o| IpcResult::Output(Box::new(o)))
            }
            Err(error) => {
                let error = crate::ipc::downgrade_legacy_atlas_error(error, supports_atlas_ask);
                envelope(&error).map(IpcResult::Error)
            }
        };
        let result = match (result, unavailable) {
            (_, Some(expired)) => IpcResult::Error(envelope(&failure_cx.map_error(expired))?),
            (Ok(result), None) => result,
            (Err(error), None) => IpcResult::Error(envelope(&failure_cx.map_error(error))?),
        };
        let response = IpcResponse {
            version: se_types::API_VERSION,
            request_id: self.request_id,
            generation: connection.connection.negotiated().generation,
            result,
        };
        connection
            .connection
            .reply_or_error(response, deadline, true, |error| {
                envelope(&failure_cx.map_error(error))
            })
            .await?;
        Ok(connection)
    }
}

fn preserve_reply_committed(error: SeError, prior: Option<se_types::ErrorCommitted>) -> SeError {
    match prior {
        Some(se_types::ErrorCommitted::Yes) => error.with_committed(se_types::ErrorCommitted::Yes),
        Some(se_types::ErrorCommitted::Unknown) => crate::guard_prior_write(true, error),
        Some(se_types::ErrorCommitted::No) | None => error,
    }
}

/// The one completed-output encoding shared by IPC and loopback MCP replies.
pub(crate) fn encode_executed(completed: ExecutedCall) -> Result<OperationOutput> {
    let output = match completed.write_timings {
        Some(measured) => {
            let timings = se_core::ops::ReceiptWriteTimings::from_store(&measured);
            timings.validate()?;
            completed.output.with_write_timings(timings)
        }
        None => completed.output,
    }
    .with_capture_commits(completed.capture_commits)?
    .with_host_phases(completed.host_phases);
    encode_output(output)
}

// The canonical value fixes nested field order on the wire. Deserialize the
// public window directly from that value without cloning its object tree.
pub(in crate::runtime) fn encode_output(
    output: se_core::ops::AnyOutput,
) -> Result<OperationOutput> {
    use serde::Deserialize;
    let schema = output.family().schema();
    let value = serde_json::to_value(output)
        .map_err(|e| se_core::scope::unreadable("core output encoding", &e.to_string()))?;
    let window = value
        .get("window")
        .map(se_types::Window::deserialize)
        .transpose()
        .map_err(|_| SeError::invalid("core output window", "the canonical complete Window"))?;
    Ok(OperationOutput {
        schema,
        value,
        window,
    })
}

pub(in crate::runtime) fn envelope(error: &SeError) -> Result<ErrorEnvelope> {
    // The store cause is local. Preserve its reread instruction across IPC
    // without making clients interpret a rendered diagnostic.
    let mut body = error.body.clone();
    if matches!(body.detail(), se_types::Detail::SourceUnreadable(_))
        && error
            .cause
            .as_deref()
            .and_then(|e| e.downcast_ref::<se_store::StoreError>())
            .is_some_and(|e| e.code == se_store::StoreErrorCode::SourceChanged)
    {
        body = body.with_retry(se_types::Retry::AfterReread);
    }
    ErrorEnvelope::new(body, &RenderCx::default())
}
