//! A login's shared app-server outlives its agents. Codex applies new MCP
//! credentials only to idle threads, so a thread that stays active or fails
//! must continue as a fork to carry both its history and the new credentials.
use super::*;
use tokio::time::{Instant, sleep_until};

/// Cap the time spent settling before a resume falls back to a fork.
const SETTLE_BOUND: Duration = Duration::from_secs(5);

/// Interrupt running turns, reserving half the deadline to clean terminals
/// owned by the shared server. Native process exit cannot witness that cleanup.
pub(super) async fn end_work(
    binding: &Binding,
    thread: &str,
    until: Instant,
    generation: se_types::Generation,
) -> Result<()> {
    let interrupts = until - until.saturating_duration_since(Instant::now()) / 2;
    let interrupted = crate::codex_endpoint::turns::interrupt_turns(thread, |method, params| {
        ask(binding, method, params, interrupts, generation)
    })
    .await;
    let interrupted_late = Instant::now() >= interrupts;
    ask(
        binding,
        "thread/backgroundTerminals/clean",
        json!({"threadId": thread}),
        until,
        generation,
    )
    .await
    .and(interrupted)?;
    if interrupted_late {
        return Err(SeError::invalid("Codex settle deadline", "time remaining"));
    }
    Ok(())
}

pub(super) enum Resumable {
    Thread,
    Fork,
}

/// Reserve at least two thirds of readiness for attach and activation.
pub(super) async fn settle(
    binding: &Binding,
    thread: &str,
    generation: se_types::Generation,
    remaining: Duration,
) -> Resumable {
    let until = Instant::now() + SETTLE_BOUND.min(remaining / 3);
    let read = json!({"threadId": thread});
    let mut first = true;
    loop {
        let reply = ask(binding, "thread/read", read.clone(), until, generation).await;
        let status = reply
            .as_ref()
            .ok()
            .and_then(|r| r.pointer("/thread/status/type"));
        match status.and_then(Value::as_str) {
            None if first && reply.is_err() => return Resumable::Thread, // Resume reports the refusal.
            Some("active") if first => {
                // Terminal cleanup failure does not prevent the thread settling.
                drop(end_work(binding, thread, until, generation).await);
                first = false;
            }
            Some("active") => {
                sleep_until(until.min(Instant::now() + Duration::from_millis(50))).await
            }
            Some("idle" | "notLoaded") => return Resumable::Thread,
            // Once known active, an unreadable status cannot witness idleness.
            _ => return Resumable::Fork,
        }
    }
}

pub(super) fn fork_refused(reason: &str) -> SeError {
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "saved Codex thread".into(),
            reason: format!(
                "the thread is still loaded in the login's shared Codex app-server after a failed or unfinished turn, so it cannot take this launch's credentials, and continuing it as a fork failed: {reason}"
            ),
            next_step: "Launch without --resume to start a fresh conversation. To resume this one, first make sure the login's shared Codex app-server has stopped: run se down in the StateEngine home that started it and wait for it to finish; if StateEngine did not start it, ask whoever runs it to confirm it has stopped. Then resume.".into(),
        },
    ))
}

async fn ask(
    binding: &Binding,
    method: &str,
    params: Value,
    until: Instant,
    generation: se_types::Generation,
) -> Result<Value> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(SeError::invalid("Codex settle deadline", "time remaining"));
    }
    binding
        .request(method, params, &context(generation, left))
        .await
}
