//! Native source admission has finished before the broker awaits any network.
use super::*;
use crate::remote::broker::RemoteBroker;
use se_types::{Result, SeError};
use std::sync::Arc;
pub(crate) mod approvals;
#[cfg(feature = "remote")]
mod setup;
impl HostedRuntime {
    /// Integration installs only native-guarded bindings and protected signers.
    /// Ordinary/disabled hosts leave this slot empty and start no remote work.
    pub fn install_remote_broker(&self, broker: Arc<RemoteBroker>) -> Result<()> {
        self.execution.mail_waits.install_remote(broker)
    }
}
pub(super) async fn execute(
    context: &ExecutionContext,
    call: HostedCall,
    deadline: &crate::client::lease::Deadline,
) -> Result<ExecutedCall> {
    let HostedInput::Operation(operation) = call.input else {
        return Err(SeError::invalid(
            "remote input",
            "a closed remote operation",
        ));
    };
    let mut operation = *operation;
    #[cfg(feature = "remote")]
    let _work = context.mail_waits.client_work()?;
    let broker = broker(context, deadline).await?;
    let source = admit_source(
        context,
        broker,
        &call.admission,
        call.remote_credential,
        deadline,
    )
    .await?;
    if let se_core::ops::AnyOp::RemoteLaunch(input) = &mut operation {
        admit_launch(
            context,
            &call.kernel,
            &call.admission,
            &mut input.request,
            deadline,
        )
        .await?;
    }
    if let se_core::ops::AnyOp::RemoteDelegate(input) = &mut operation {
        admit_delegate(
            context,
            &call.kernel,
            &call.admission,
            &mut input.request,
            deadline,
        )
        .await?;
    }
    #[cfg(feature = "remote")]
    if let Some(source) = &source {
        // Reconnects that first list or watch must also resume saved return mail.
        let _retained_status = broker.start_mail(context, source.clone()).await?;
    }
    #[cfg(feature = "remote")]
    if let (Some(source), se_core::ops::AnyOp::RemoteSend(input)) = (&source, &mut operation) {
        broker
            .prepare_contact(context, source, input, &call.terminal, deadline)
            .await?;
    }
    let key = operation.idempotency_key().map(ToString::to_string);
    let operation_name = operation.meta().name;
    #[cfg(feature = "remote")]
    let kept = source
        .clone()
        .and_then(|source| Kept::of(&operation, source));
    let timeout = deadline.remaining()?;
    let output = tokio::time::timeout(
        timeout,
        broker.execute(operation, &call.admission, &call.terminal, source, deadline),
    )
    .await
    .map_err(|_| timed_out(operation_name, key, timeout))??;
    #[cfg(feature = "remote")]
    if let Some(kept) = kept {
        kept.save(context, broker, &output).await?;
    }
    Ok(ExecutedCall {
        host_phases: Default::default(),
        output,
        write_timings: None,
        committed: None,
        capture_commits: vec![],
        capture_keys: vec![],
    })
}

/// What this machine keeps about an agent's accepted request, so that a reply or
/// a helper's ending still reaches that agent.
#[cfg(feature = "remote")]
struct Kept {
    source: crate::remote::broker::VerifiedSourceSession,
    key: se_types::IdempotencyKey,
    request: KeptRequest,
}
#[cfg(feature = "remote")]
enum KeptRequest {
    Send(Box<se_core::ops::remote::RemoteSendCall>),
    Helper { host: String },
}
#[cfg(feature = "remote")]
impl Kept {
    fn of(
        operation: &se_core::ops::AnyOp,
        source: crate::remote::broker::VerifiedSourceSession,
    ) -> Option<Self> {
        let (key, request) = match operation {
            se_core::ops::AnyOp::RemoteSend(input) => (
                input.request.idempotency_key.clone(),
                KeptRequest::Send(Box::new(input.clone())),
            ),
            se_core::ops::AnyOp::RemoteDelegate(input) => (
                input.request.idempotency_key.clone(),
                KeptRequest::Helper {
                    host: input.host.clone(),
                },
            ),
            _ => return None,
        };
        Some(Self {
            source,
            key,
            request,
        })
    }

    /// The destination has already accepted the request, so a failure to save
    /// it here is an unknown outcome that the original key resolves.
    async fn save(
        self,
        context: &ExecutionContext,
        broker: &Arc<RemoteBroker>,
        output: &se_core::ops::AnyOutput,
    ) -> Result<()> {
        use se_core::ops::AnyOutput;
        let (operation, saved) = match (&self.request, output) {
            (KeptRequest::Send(input), AnyOutput::RemoteSend(result)) => (
                "remote.send",
                broker
                    .remember_send(context, &self.source, input, &result.value)
                    .await,
            ),
            (KeptRequest::Helper { host }, AnyOutput::RemoteDelegate(result)) => (
                "remote.delegate",
                broker
                    .remember_helper(context, &self.source, host, &result.value)
                    .await,
            ),
            _ => return Ok(()),
        };
        saved.map_err(|cause| {
            SeError::new(se_types::Detail::CommitOutcomeUnknown(
                se_types::details::CommitOutcomeUnknown {
                    operation: operation.into(),
                    key: Some(self.key.to_string()),
                    natural_events: Vec::new(),
                },
            ))
            .with_cause(cause)
        })
    }
}

/// The source broker, loaded from the saved protected bindings on first use.
async fn broker<'a>(
    context: &'a ExecutionContext,
    #[cfg_attr(not(feature = "remote"), expect(unused_variables))]
    deadline: &crate::client::lease::Deadline,
) -> Result<&'a Arc<RemoteBroker>> {
    #[cfg(feature = "remote")]
    setup::ensure(context, deadline).await?;
    context.mail_waits.remote().ok_or_else(|| {
        SeError::invalid(
            "remote binding",
            "an Owner-configured source broker; remote mode is disabled, with no Owner fallback",
        )
    })
}

#[cfg(feature = "remote")]
pub(super) async fn resume_mail(
    context: &ExecutionContext,
    call: &HostedCall,
    deadline: &crate::client::lease::Deadline,
) -> Result<()> {
    if !context.mail_waits.has_return_mail()
        || !matches!(call.admission.actor, se_store::Actor::Agent(_))
    {
        return Ok(());
    }
    setup::ensure(context, deadline).await?;
    let broker = context
        .mail_waits
        .remote()
        .ok_or_else(|| SeError::invalid("return mail", "the original saved source binding"))?;
    let source = admit_source(
        context,
        broker,
        &call.admission,
        call.remote_credential,
        deadline,
    )
    .await?
    .ok_or_else(|| {
        SeError::invalid(
            "return mail",
            "a current native-admitted source agent session",
        )
    })?;
    broker
        .start_mail(context, source)
        .await?
        .map_or(Ok(()), |body| Err(body.into()))
}

pub(super) fn validate_source(
    phase: &se_store::ReadPhase,
    expected: &se_store::Admission,
    credential: se_store::RecordId,
    hash: [u8; 32],
) -> Result<()> {
    use se_core::store_error::store_error;
    let record = se_core::scope::require_present(
        phase.credential(hash).map_err(|e| store_error(&e))?,
        "remote source credential",
        "Reconnect through a current launched session; no human fallback.",
    )?;
    let now = super::start::now_unix_micros()?;
    let current = record.credential == credential
        && record.state == se_store::CredentialState::Active
        && record.expires_at_us > now
        && expected.session.as_ref() == Some(&record.session)
        && expected.scope == se_store::Scope::Project(record.project)
        && expected.actor == se_store::Actor::Agent(record.agent)
        && !phase
            .credential_superseded(hash)
            .map_err(|e| store_error(&e))?
        && !phase
            .credential_stop_unproved(hash)
            .map_err(|e| store_error(&e))?;
    if !current {
        return Err(SeError::invalid(
            "remote source credential",
            "the same active non-superseded source session/generation after fence registration",
        ));
    }
    Ok(())
}

/// A keyed remote write that runs out of time has an unknown outcome; a read
/// has simply exceeded its deadline. Either is retried after a reread.
fn timed_out(operation: &str, key: Option<String>, timeout: std::time::Duration) -> SeError {
    let mut error = if key.is_some() {
        SeError::new(se_types::Detail::CommitOutcomeUnknown(
            se_types::details::CommitOutcomeUnknown {
                operation: operation.into(),
                key,
                natural_events: vec![],
            },
        ))
    } else {
        SeError::new(se_types::Detail::DeadlineExceeded(
            se_types::details::DeadlineExceeded {
                op: "remote read".into(),
                deadline_ms: timeout.as_millis().min(u128::from(u64::MAX)) as u64,
            },
        ))
    };
    error.body = error.body.with_retry(se_types::Retry::AfterReread);
    error
}

/// This machine's own delegation policy, read under the caller's admission
/// before the request leaves it. The admitted request replaces the caller's.
async fn admit_delegate(
    context: &ExecutionContext,
    kernel: &se_core::dispatch::Kernel,
    admission: &se_store::Admission,
    request: &mut se_types::remote::RemoteDelegate,
    deadline: &crate::client::lease::Deadline,
) -> Result<()> {
    let configuration = kernel.configuration().cloned();
    let mut admitted = request.clone();
    *request = super::store::Store::for_execution(context)
        .read(admission.clone(), deadline, move |cx| {
            se_core::remote::admit_source_delegate(configuration.as_ref(), &mut admitted, cx)?;
            Ok(admitted)
        })
        .await?;
    Ok(())
}

/// The launch twin of `admit_delegate`: the source stamps its agent caller's
/// ceiling, replacing any value the caller supplied.
async fn admit_launch(
    context: &ExecutionContext,
    kernel: &se_core::dispatch::Kernel,
    admission: &se_store::Admission,
    request: &mut se_types::remote::RemoteLaunch,
    deadline: &crate::client::lease::Deadline,
) -> Result<()> {
    let configuration = kernel.configuration().cloned();
    let mut admitted = request.clone();
    *request = super::store::Store::for_execution(context)
        .read(admission.clone(), deadline, move |cx| {
            se_core::remote::admit_source_launch(configuration.as_ref(), &mut admitted, cx)?;
            Ok(admitted)
        })
        .await?;
    Ok(())
}

async fn admit_source(
    context: &ExecutionContext,
    broker: &Arc<RemoteBroker>,
    admission: &se_store::Admission,
    credential: Option<(se_store::RecordId, [u8; 32])>,
    deadline: &crate::client::lease::Deadline,
) -> Result<Option<crate::remote::broker::VerifiedSourceSession>> {
    if admission.generation != context.generation.get() {
        return Err(SeError::invalid(
            "remote source generation",
            "the exact current source host generation",
        ));
    }
    if matches!(admission.actor, se_store::Actor::Agent(_)) {
        let (credential, hash) = credential.ok_or_else(|| {
            SeError::invalid(
                "remote source credential",
                "the exact native-admitted session; no human fallback",
            )
        })?;
        let parent = crate::remote::source_parent(context, admission, deadline).await?;
        let source = broker.verified_source(admission, credential, parent)?;
        let expected = admission.clone();
        let reads = context.reads.clone();
        let generation = context.generation;
        context
            .blocking
            .run_owned(deadline, move || {
                let phase = super::executor::checked_pooled_phase(&reads, generation)?;
                let result = validate_source(&phase, &expected, credential, hash);
                super::executor::close_read(result, phase.close())
            })
            .await?;
        Ok(Some(source))
    } else {
        Ok(None)
    }
}
