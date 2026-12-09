//! Bounded Codex `thread/turns/list` pagination and best-effort interruption.
use se_types::{Result, SeError};
use serde_json::{Value, json};
use std::future::Future;

const TURN_PAGE_LIMIT: usize = 64;
const MAX_TURN_PAGES: usize = 64;

/// Walk up to 64 pages of a thread's turns and interrupt every `inProgress`
/// turn. If an interrupt returns an error because the turn finished on its own,
/// confirm via `thread/read` that the thread is actually idle before reporting
/// success.
pub(crate) async fn interrupt_turns<F: Future<Output = Result<Value>> + Send>(
    thread: &str,
    mut request: impl FnMut(&'static str, Value) -> F + Send,
) -> Result<()> {
    // Omitting Codex's optional sortDirection uses its descending default.
    let mut params = json!({"threadId": thread, "limit": TURN_PAGE_LIMIT});
    let mut interrupt_err = None;
    for _ in 0..MAX_TURN_PAGES {
        let page = request("thread/turns/list", params.clone()).await?;
        let turns = page["data"]
            .as_array()
            .ok_or_else(|| SeError::invalid("Codex turn page data", "an array"))?;
        for turn in turns.iter().filter(|turn| turn["status"] == "inProgress") {
            let id = turn["id"]
                .as_str()
                .ok_or_else(|| SeError::invalid("Codex in-progress turn ID", "a string"))?;
            if let Err(err) =
                request("turn/interrupt", json!({"threadId": thread, "turnId": id})).await
            {
                interrupt_err.get_or_insert(err);
            }
        }
        match page.get("nextCursor") {
            None | Some(Value::Null) => {
                let Some(err) = interrupt_err else {
                    return Ok(());
                };
                // A turn can finish on its own before Codex receives the ask;
                // confirm the thread is actually idle before treating it as done.
                let reply = request("thread/read", json!({"threadId": thread})).await?;
                let idle = matches!(
                    reply.pointer("/thread/status/type").and_then(Value::as_str),
                    Some("idle" | "notLoaded")
                );
                return if idle { Ok(()) } else { Err(err) };
            }
            Some(Value::String(cursor))
                if !cursor.is_empty() && params["cursor"].as_str() != Some(cursor.as_str()) =>
            {
                params["cursor"] = json!(cursor);
            }
            Some(_) => return Err(SeError::invalid("Codex turn cursor", "a new continuation")),
        }
    }
    Err(SeError::invalid("Codex turn listing", "at most 64 pages"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn follows_turn_cursor_to_interrupt_an_older_active_turn() -> Result<()> {
        for (status, expect_ok) in [("idle", true), ("active", false)] {
            let mut interrupted = Vec::new();
            let result = interrupt_turns("thread", |method, params| {
                let reply = match (method, params["cursor"].as_str()) {
                    ("thread/turns/list", None) => json!({"data": [], "nextCursor": "page-2"}),
                    ("thread/turns/list", Some("page-2")) => {
                        json!({"data": [{"id": "older", "status": "inProgress"}]})
                    }
                    ("thread/read", _) => json!({"thread": {"status": {"type": status}}}),
                    _ => {
                        interrupted.push(params["turnId"].clone());
                        return std::future::ready(Err(SeError::invalid("turn", "still running")));
                    }
                };
                std::future::ready(Ok(reply))
            })
            .await;
            assert_eq!(result.is_ok(), expect_ok);
            assert_eq!(interrupted, [json!("older")]);
        }
        Ok(())
    }
}
