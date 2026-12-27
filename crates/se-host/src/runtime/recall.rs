//! What an agent hears from its session-start hook when its provider has
//! shortened or reopened its conversation: the resume it did not ask for.
use super::*;
use crate::client::lease::Deadline;
use se_core::{
    admission::HumanTerminal,
    ops::{AnyOp, AnyOutput, Resume, continuity},
};
use se_types::SeError;
use std::{future::Future, pin::Pin, time::Duration};

/// The provider waits for this hook before the agent goes on.
const BUDGET: Duration = Duration::from_secs(3);

/// Whether a session-start hook reports a conversation that was shortened or
/// reopened. A new one has lost nothing.
pub(crate) fn lost_context(payload: &serde_json::Value) -> bool {
    let source = payload.get("source").and_then(serde_json::Value::as_str);
    matches!(source, Some("compact" | "resume"))
}

/// The text for the agent `admission` names, empty when there is nothing to
/// say. A failed read is said, never raised: the agent has to go on.
///
/// Boxed here, so that a hook with nothing to recall does not carry a whole
/// operation's state on its stack.
pub(super) fn text<'a>(
    context: &'a ExecutionContext,
    admission: se_store::Admission,
    more: &'a str,
    deadline: &'a Deadline,
) -> Pin<Box<dyn Future<Output = String> + Send + 'a>> {
    let read = async move {
        let input: Resume = serde_json::from_value(serde_json::json!({}))
            .map_err(|_| SeError::invalid("resume", "its default arguments"))?;
        let call = HostedCall {
            remote_credential: None,
            input: HostedInput::Operation(Box::new(AnyOp::Resume(input))),
            kernel: se_core::dispatch::Kernel::new(start::allocate_facts()?)?,
            admission,
            terminal: HumanTerminal::Refused {
                reason: "a session-start hook is not a human terminal".into(),
            },
            selections: None,
        };
        let bound = deadline.stage(BUDGET)?;
        let done = executor::run_saved(context.clone(), call, bound).await?;
        match done.output {
            AnyOutput::Resume(value) => Ok(continuity::brief(&value.value, more)),
            _ => Err(SeError::invalid("resume", "its own output family")),
        }
    };
    Box::pin(async move {
        match read.await {
            Ok(text) => text.unwrap_or_default(),
            Err(error) => format!(
                "StateEngine could not read what may have left your context: {}\n{more}",
                se_types::terminal::preview_line(&error.body.message(), 300, "…")
            ),
        }
    })
}
