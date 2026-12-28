//! After the loop ends: fence admission, bound the shutdown, request the
//! authorized stop, then join every accepted task within that same budget.
use super::*;

impl HostServeExit {
    pub(super) async fn fence_and_join(
        &mut self,
        mut tasks: JoinSet<Result<ConnectionEnd>>,
        shutdown: &watch::Sender<Option<Deadline>>,
        requested_by: Option<std::time::Instant>,
    ) {
        self.runtime.fenced.store(true, Ordering::Release);
        if let Err(error) = self.runtime.execution.mail_waits.close() {
            self.failure.get_or_insert(error);
        }
        self.runtime.lifecycle.advance(Lifecycle::Fenced);
        // Waiting for the next request is cancellable; an admitted request owns
        // its execution and reply until completion. Charge that join against the
        // same shutdown budget used by storage drain, rather than renewing it.
        self.runtime.shutdown_deadline =
            match shutdown_bound(self.stop.as_deref(), requested_by, &self.runtime) {
                Ok(deadline) => Some(deadline),
                Err(error) => {
                    self.failure.get_or_insert(error);
                    None
                }
            };
        shutdown.send_replace(self.runtime.shutdown_deadline.clone());
        // A launch call can itself be waiting for readiness. Request its
        // authorized FULL stop before joining that call, while the writer is
        // still available; otherwise it spends shutdown's storage budget.
        if let (Some(custody), Some(deadline)) = (
            self.runtime.execution.custody.get().cloned(),
            self.runtime.shutdown_deadline.as_ref(),
        ) && let Err(error) = custody.begin_shutdown(deadline).await
        {
            self.failure.get_or_insert(error);
        }
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok(Ok(ConnectionEnd::Stop(stop))) => {
                    refuse_raced_stop(&mut self.runtime, stop).await;
                }
                Ok(Err(error)) => self.runtime.failed_connection(error),
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                Ok(Ok(ConnectionEnd::Atlas(Err(error)))) => {
                    self.failure.get_or_insert(error);
                }
                Ok(Ok(ConnectionEnd::Home(Err(error)))) => {
                    self.runtime.watcher_failures.push(error);
                }
                Ok(Ok(ConnectionEnd::CatchUp(Err(error)))) => self.runtime.failed_connection(error),
                Err(error) => {
                    self.failure.get_or_insert_with(|| {
                        se_core::scope::unreadable("joined host task", &error.to_string())
                    });
                }
                _ => (),
            }
        }
        self.failed_connections = self.runtime.connection_failures;
        self.last_connection_error = self.runtime.last_connection_error.clone();
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let (Some(service), Some(bound)) = (
            self.runtime.atlas_owner.clone(),
            self.runtime.shutdown_deadline.as_ref(),
        ) && let Err(error) =
            crate::runtime::atlas_owner::close(service, &self.runtime.execution, bound).await
        {
            self.failure.get_or_insert(error);
        }
    }
}
/// A second authenticated stop raced the fence. Its original control request
/// is refused, never relabelled as success.
async fn refuse_raced_stop(runtime: &mut HostedRuntime, stop: Box<AuthorizedStop>) {
    let error = SeError::invalid(
        "runtime stop",
        "the already admitted shutdown result; preserve this original key and rediscover",
    );
    let refused = match runtime
        .shutdown_deadline
        .as_ref()
        .cloned()
        .map_or_else(|| options(CALL_TIMEOUT), Ok)
    {
        Ok(deadline) => refuse_stop(stop, error, &deadline).await,
        Err(error) => Err(error),
    };
    if let Err(error) = refused {
        runtime.failed_connection(error);
    }
}
/// Answer one authorized stop with the reason it did not happen.
pub(super) async fn refuse_stop(
    stop: Box<AuthorizedStop>,
    error: SeError,
    deadline: &Deadline,
) -> Result<()> {
    let request = stop.request()?;
    let reply = crate::client::endpoint::RuntimeStopReply {
        epoch: request.expected_epoch.clone(),
        generation: request.generation,
        key: request.key.clone(),
        outcome: crate::client::endpoint::RuntimeStopOutcome::Refused {
            error: se_types::ErrorEnvelope::new(error.body, &se_types::RenderCx::default())?,
        },
    };
    stop.reply(&reply, deadline).await
}

#[cfg(test)]
#[test]
fn watcher_custody_survives_an_earlier_shutdown_failure()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::runtime::test_support::{Fixture, bound, seed, start};
    use std::error::Error;
    let fixture = Fixture::new()?;
    seed(&fixture)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let mut host = HostedRuntime::prepare(
            initialize_host_process()?,
            start(&fixture)?,
            rt.handle().clone(),
            &bound()?,
        )
        .await?;
        let listener = host.listen(rt.handle().clone(), &bound()?).await?;
        let first = SeError::invalid("first diagnostic", "a clean shutdown");
        let expected = first.to_string();
        let mut exit = ended(host, listener, Some(first));
        let mut tasks = JoinSet::new();
        tasks.spawn(async {
            let failure = se_core::scope::unreadable("home watcher retirement", "pending")
                .with_cause(std::io::Error::other("retained watcher"));
            Ok(ConnectionEnd::Home(Err(failure)))
        });
        let (shutdown, _receiver) = watch::channel(None);
        exit.fence_and_join(tasks, &shutdown, None).await;
        let report = exit.finish(&bound()?).await;
        assert_eq!(report.pending.first(), Some(&expected));
        assert!(report.errors.iter().any(|error| {
            error
                .source()
                .is_some_and(|cause| cause.to_string() == "retained watcher")
        }));
        Ok(())
    })
}
