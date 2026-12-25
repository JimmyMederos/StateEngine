//! An authorized stop that asked to spare a host with live work.
use super::{fence::refuse_stop, supervisor::End, *};
use crate::runtime::{BlockingClass, live_work};

impl Supervisor {
    /// End serving for this stop, unless it was to happen only while the host
    /// is idle and something is live: that one is refused and serving goes on.
    pub(super) fn stop(
        &mut self,
        host: &mut HostedRuntime,
        stop: Box<AuthorizedStop>,
    ) -> Option<End> {
        let live = match stop.request() {
            Ok(request) if !request.if_idle => return Some((None, Some(stop))),
            Ok(_) => live_work::close_if_idle(&host.execution),
            Err(error) => Err(error),
        };
        if live.as_ref().is_ok_and(Vec::is_empty) {
            return Some((None, Some(stop)));
        }
        let context = host.execution.clone();
        self.spawn(async move {
            let deadline = options(CALL_TIMEOUT)?;
            let refusal = match live {
                Ok(live) => {
                    let blocking = context.blocking.clone();
                    blocking
                        .run(BlockingClass::Foreground, &deadline, move || {
                            Ok(live_work::refusal(&context, &live))
                        })
                        .await
                        .unwrap_or_else(|error| error)
                }
                Err(error) => error,
            };
            refuse_stop(stop, refusal, &deadline).await?;
            Ok(ConnectionEnd::Closed)
        });
        None
    }
}
