//! Reads that can keep a job for most of a second: call traces, worked out
//! from source when asked. Each waits its turn without holding a job, and
//! ends soon after its caller leaves, so however many are asked for, other
//! questions and the host's own status always find a free job.
use super::{BlockingPool, HostedInput};
use crate::client::lease::Deadline;
use se_atlas_host::stop::stoppable;
use se_types::{Detail, ErrorBody, Result, Retry, SeError, details::SourceUnreadable};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::OwnedSemaphorePermit;

/// Longest a trace waits for its turn; an agent that asks again after this
/// is better served than one kept waiting.
const PATIENCE: Duration = Duration::from_secs(2);

/// The right to run one long read, held by the job that runs it.
pub(super) struct Turn {
    _permit: OwnedSemaphorePermit,
    stop: Arc<AtomicBool>,
}

/// Held by whoever waits for the answer: dropping it ends the read.
pub(super) struct Waiting(Arc<AtomicBool>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Whether answering `input` is such a read.
pub(super) fn is_long(input: &HostedInput) -> bool {
    matches!(input, HostedInput::Operation(operation) if operation.is_long_read())
}

/// Wait for a turn when the call is a `long` read.
pub(super) async fn turn(
    pool: &BlockingPool,
    long: bool,
    deadline: &Deadline,
) -> Result<Option<(Waiting, Turn)>> {
    if !long {
        return Ok(None);
    }
    let Some(permit) = pool.long_read(deadline, PATIENCE).await? else {
        return Err(busy());
    };
    let stop = Arc::new(AtomicBool::new(false));
    let turn = Turn {
        _permit: permit,
        stop: Arc::clone(&stop),
    };
    Ok(Some((Waiting(stop), turn)))
}

/// Run `read` as long as someone waits for it, until its deadline at most.
pub(super) fn run<T>((turn, until): (Option<Turn>, Instant), read: impl FnOnce() -> T) -> T {
    let stop = turn.as_ref().map(|turn| Arc::clone(&turn.stop));
    stoppable(stop.unwrap_or_default(), until, read)
}

fn busy() -> SeError {
    let error = ErrorBody::new(Detail::SourceUnreadable(SourceUnreadable {
        subject: "Atlas call trace".into(),
        reason: "Atlas is busy with other call traces; nothing was looked up".into(),
        next_step: "Ask again in a moment; other Atlas queries still answer.".into(),
    }));
    SeError::from(error.with_retry(Retry::After(PATIENCE)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientOptions;
    use se_core::ops;
    use serde_json::json;
    use std::{num::NonZeroU32, time::Instant};
    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn only_a_question_about_calls_waits_for_a_turn() -> Check {
        for (name, arguments, long) in [
            ("atlas.trace", json!({"to": "alpha"}), true),
            ("atlas.ask", json!({"query": "who calls alpha"}), true),
            ("atlas.ask", json!({"query": "alpha"}), false),
            ("atlas.find", json!({"query": "alpha"}), false),
        ] {
            let operation = ops::decode_operation(name, arguments.clone(), None)?;
            assert_eq!(operation.is_long_read(), long, "{name} {arguments}");
            assert_eq!(is_long(&HostedInput::Operation(operation)), long);
        }
        Ok(())
    }

    /// A trace nobody waits for any more ends by itself, and while it lasts a
    /// further one is told to come back.
    #[test]
    fn a_trace_ends_when_its_caller_leaves_and_a_further_one_is_told_to_retry() -> Check {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        rt.block_on(async {
            let jobs = NonZeroU32::new(2).ok_or("two jobs")?;
            let pool = BlockingPool::with_jobs(rt.handle().clone(), jobs)?;
            let deadline = Deadline::from_options(&ClientOptions {
                expected_generation: None,
                timeout: Duration::from_secs(30),
                cancelled: Arc::new(AtomicBool::new(false)),
            })?;
            assert!(turn(&pool, false, &deadline).await?.is_none());
            let (waiting, taken) = turn(&pool, true, &deadline).await?.ok_or("no turn")?;
            let left = Arc::clone(&taken.stop);
            let until = deadline.at();
            let job = pool.run_owned(&deadline, move || {
                let since = Instant::now();
                run((Some(taken), until), || {
                    while !left.load(Ordering::Acquire) && since.elapsed().as_secs() < 20 {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                });
                Ok(since.elapsed())
            });
            let mut job = std::pin::pin!(job);
            tokio::select! {
                _ = &mut job => return Err("the trace ended by itself".into()),
                refused = turn(&pool, true, &deadline) => {
                    let refused = refused.err().ok_or("a second turn of one")?;
                    assert_eq!(refused.body.retry(), &Retry::After(PATIENCE));
                    assert!(refused.to_string().contains("busy with other call traces"));
                }
            }
            drop(waiting);
            assert!(job.await? < Duration::from_secs(15));
            assert!(turn(&pool, true, &deadline).await?.is_some());
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }
}
