//! Native tool facts without authority, inferred edits, or tool output prose.
pub(crate) mod approval_request;
pub(crate) mod coverage;
pub(crate) mod redact;
pub(crate) mod summary;
pub(crate) mod workspace_targets;
use se_core::ops::transcript::{Position, Record, tool::*};
use se_store::{Provider, RecordId};
use se_types::{Result, SeError, SessionId};
use sha2::{Digest, Sha256};

pub mod acp;
pub mod claude;
pub mod codex;
#[cfg(test)]
mod command_tests;
mod targets;
#[cfg(test)]
mod tests;

#[derive(Clone)]
pub struct Fact {
    pub key: String,
    pub native: NativeIdentity,
    pub phase: Phase,
    pub tool: ToolName,
    pub target: Target,
    pub outcome: Outcome,
    /// The provider's own record time of a completion, when it carries one.
    pub completed_unix_ms: Option<i64>,
}
impl Fact {
    pub fn vendor(&self, session: &SessionId) -> String {
        format!(
            "{}tool/{session}/{}",
            se_store::TRANSCRIPT_EVENT_PREFIX,
            se_types::hex_lower(&Sha256::digest(self.key.as_bytes()))
        )
    }
    pub fn record(
        &self,
        (session, agent): (&SessionId, &se_types::AgentId),
        provider: Provider,
        source: RecordId,
        position: Position,
    ) -> Result<Record> {
        let mut observation = Observation {
            schema: SCHEMA.into(),
            session: session.clone(),
            agent: agent.clone(),
            provider,
            source,
            position: position.clone(),
            native: self.native.clone(),
            phase: self.phase,
            tool: self.tool.clone(),
            target: self.target.clone(),
            outcome: self.outcome.clone(),
            completed_unix_ms: self.completed_unix_ms,
        };
        // Preserve the whole native range, never a shortened target set.
        if serde_json::to_vec(&observation).map_err(json_error)?.len() > MAX_BYTES {
            observation.target = Target::Unknown(UnknownReason::OverBudget);
        }
        let mut record = Record::new("captured-tool", None);
        record.position = position;
        record.captured_tool = Some(observation);
        Ok(record)
    }
    pub fn matches(&self, observation: &Observation) -> Result<bool> {
        let mut expected = observation.clone();
        expected.native = self.native.clone();
        expected.phase = self.phase;
        expected.tool = self.tool.clone();
        expected.target = self.target.clone();
        expected.outcome = self.outcome.clone();
        if serde_json::to_vec(&expected).map_err(json_error)?.len() > MAX_BYTES {
            expected.target = Target::Unknown(UnknownReason::OverBudget);
        }
        if observation.provider == Provider::Codex {
            codex::reconcile_command(&mut expected.target, &observation.target);
        }
        // Unknown target metadata does not contradict the same native item.
        // Keep the committed observation unchanged; identity, phase, tool and
        // outcome still have to agree, and known target conflicts still refuse.
        if matches!(expected.target, Target::Unknown(_))
            || matches!(observation.target, Target::Unknown(_))
        {
            expected.target = observation.target.clone();
        }
        Ok(serde_json::to_value(expected).map_err(json_error)?
            == serde_json::to_value(observation).map_err(json_error)?)
    }
}
pub fn committed(
    fact: &Fact,
    event: se_store::StoredEvent,
    agent: &se_types::AgentId,
) -> Result<bool> {
    let se_store::EventBody::SessionTurn {
        session: found,
        agent: owner,
        provider: Provider::Codex,
        role: se_store::Role::System,
        vendor_ref,
        text: se_store::StoredText::Present(text),
        evidence,
        ..
    } = event.body
    else {
        return Err(SeError::invalid(
            "Codex tool acknowledgement",
            "the original canonical tool record",
        ));
    };
    let record = Record::decode(&text)?;
    record.validate_evidence(&evidence)?;
    let tool = record.captured_tool.ok_or_else(|| {
        SeError::invalid(
            "Codex tool acknowledgement",
            "the retained native observation",
        )
    })?;
    tool.validate_binding(&found, agent, Provider::Codex, tool.source, &evidence)?;
    if &owner != agent || vendor_ref != fact.vendor(&found) || !fact.matches(&tool)? {
        return Err(SeError::invalid(
            "Codex tool acknowledgement",
            "unchanged canonical native facts; preserve the notification",
        ));
    }
    Ok(true)
}
fn json_error(_: serde_json::Error) -> SeError {
    SeError::invalid("captured tool", "bounded serializable native facts")
}
/// The top-level record time both transcript formats stamp on every line.
fn recorded_at(line: &serde_json::Value) -> Option<i64> {
    se_types::code::utc_millis(line.get("timestamp")?.as_str()?)
}
fn label(value: Option<&serde_json::Value>, maximum: usize) -> Option<String> {
    value
        .and_then(serde_json::Value::as_str)
        .filter(|text| {
            !text.is_empty() && text.len() <= maximum && !text.chars().any(char::is_control)
        })
        .map(str::to_owned)
}
fn tool(value: Option<&serde_json::Value>) -> ToolName {
    label(value, 128).map_or(
        ToolName::Unknown(UnknownReason::UnsupportedShape),
        ToolName::Known,
    )
}
