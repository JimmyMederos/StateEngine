//! Bring a saved thread to a state that takes this launch's configuration.
//!
//! A login's app-server is shared and outlives each agent, so a stopped
//! agent's thread can stay loaded with a turn that never ended, or failed
//! (`systemError`). Codex applies a resume's configuration, including this
//! launch's MCP credentials, only to an idle thread, so its first
//! authenticated requests would never arrive. Running work is ended first; a
//! thread that still cannot take the configuration continues as a fork, which
//! carries its history under a new thread ID.
use super::*;

/// The longest a resume may spend settling a thread before it forks instead.
const SETTLE_BOUND: Duration = Duration::from_secs(5);

/// Ask Codex to interrupt every in-progress turn of `thread`, then clean its
/// background terminals, all before `until`. Interrupts are only asks: a turn
/// may end on its own first, and the thread reading idle, or native exit after
/// a stop, witnesses the outcome. They get half the time, so the clean always
/// keeps the rest. Its result is returned because nothing else witnesses it:
/// terminals belong to the shared server, which outlives this agent.
pub(super) async fn end_work(
    binding: &Binding,
    thread: &str,
    until: tokio::time::Instant,
    generation: se_types::Generation,
) -> Result<()> {
    let now = tokio::time::Instant::now();
    let interrupts = now + until.saturating_duration_since(now) / 2;
    // Newest first: only the latest turns can still be running. Codex 0.174.0's
    // `ThreadTurnsListParams` takes an optional `sortDirection` ("asc"/"desc",
    // default descending); a server that refuses it is asked without it.
    let sorted = json!({"threadId": thread, "limit": 4, "sortDirection": "desc"});
    let mut page = ask(binding, "thread/turns/list", sorted, interrupts, generation).await;
    if page.is_err() {
        let turns = json!({"threadId": thread, "limit": 4});
        page = ask(binding, "thread/turns/list", turns, interrupts, generation).await;
    }
    if let Ok(page) = page {
        for turn in in_progress(&page) {
            let params = json!({"threadId": thread, "turnId": turn});
            let _ = ask(binding, "turn/interrupt", params, interrupts, generation).await;
        }
    }
    let params = json!({"threadId": thread});
    ask(
        binding,
        "thread/backgroundTerminals/clean",
        params,
        until,
        generation,
    )
    .await
    .map(|_| ())
}

/// How a saved thread can take this launch's configuration.
pub(super) enum Resumable {
    /// Idle or not loaded: `thread/resume` applies the configuration.
    Thread,
    /// Loaded and failed (`systemError`), or still running once its work was
    /// asked to end. A resume would keep its old configuration and MCP
    /// credentials, so the conversation continues as a fork instead.
    Fork,
}

/// Before resuming `thread`, end any work still running in it and wait for it
/// to settle, then say whether it can be resumed or must be forked. Settling
/// spends at most a third of the launch's `remaining` readiness time, and
/// never more than [`SETTLE_BOUND`], so a fork, both credential proofs and
/// publication keep the rest.
pub(super) async fn settle(
    binding: &Binding,
    thread: &str,
    generation: se_types::Generation,
    remaining: Duration,
) -> Resumable {
    let until = tokio::time::Instant::now() + SETTLE_BOUND.min(remaining / 3);
    let read = json!({"threadId": thread});
    // A thread Codex cannot read here is left to the resume, which reports
    // its own refusal; only a readable, loaded thread needs settling.
    match ask(binding, "thread/read", read.clone(), until, generation).await {
        Ok(status) => match state(&status).as_deref() {
            Some("systemError") => return Resumable::Fork,
            Some("active") => {}
            _ => return Resumable::Thread,
        },
        Err(_) => return Resumable::Thread,
    }
    // Terminals left running do not stop a resume from applying this
    // launch's configuration; only the thread's state is waited for.
    let _ = end_work(binding, thread, until, generation).await;
    loop {
        // A status that cannot be read in time is not idleness: only a fork,
        // which carries this launch's configuration, can still proceed.
        match ask(binding, "thread/read", read.clone(), until, generation).await {
            Ok(status) => match state(&status).as_deref() {
                Some("active") => {}
                Some("systemError") => return Resumable::Fork,
                _ => return Resumable::Thread,
            },
            Err(_) => return Resumable::Fork,
        }
        if tokio::time::Instant::now() >= until {
            return Resumable::Fork;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The refusal when a saved thread can be neither resumed nor forked.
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

/// One request bounded by the phase's shared deadline.
async fn ask(
    binding: &Binding,
    method: &str,
    params: Value,
    until: tokio::time::Instant,
    generation: se_types::Generation,
) -> Result<Value> {
    let left = until.saturating_duration_since(tokio::time::Instant::now());
    if left.is_zero() {
        return Err(SeError::invalid("Codex settle deadline", "time remaining"));
    }
    binding
        .request(method, params, &context(generation, left))
        .await
}

fn state(read: &Value) -> Option<String> {
    read.pointer("/thread/status/type")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn in_progress(page: &Value) -> Vec<String> {
    page["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|turn| turn["status"] == "inProgress")
        .filter_map(|turn| turn["id"].as_str().map(str::to_owned))
        .collect()
}
