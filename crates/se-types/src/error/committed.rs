//! Exhaustive commit-outcome honesty classification and `se.error/v1` wire envelope.
use super::{Class, ErrorBody, Remedy, RenderCx, SeError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Whether an error guarantees no store write committed, a store write already
/// committed, or an ambiguous/uncertain commit state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCommitted {
    No,
    Yes,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "ErrorEnvelopeWire", into = "ErrorEnvelopeWire")]
pub struct ErrorEnvelope {
    body: ErrorBody,
    pub committed: ErrorCommitted,
    message: String,
    remedy: Remedy,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
struct ErrorEnvelopeWire {
    schema: String,
    #[serde(flatten)]
    body: ErrorBody,
    class: Class,
    exit: u8,
    #[serde(default)]
    committed: ErrorCommitted,
    message: String,
    remedy: Remedy,
}
impl ErrorEnvelope {
    pub fn new(body: ErrorBody, cx: &RenderCx<'_>) -> crate::Result<Self> {
        let committed = body.committed();
        let message = body.detail.message_in(cx);
        let remedy = body.remedy(cx)?;
        Ok(Self {
            body,
            committed,
            message,
            remedy,
        })
    }
    pub fn body(&self) -> &ErrorBody {
        &self.body
    }
    pub fn committed(&self) -> ErrorCommitted {
        self.committed
    }
    pub fn message(&self) -> &str {
        &self.message
    }
    pub fn remedy(&self) -> &Remedy {
        &self.remedy
    }
    /// Rebind only the terminal text; the body and its typed data stay as-is.
    pub fn with_terminal_text(mut self, message: String, remedy_text: String) -> Self {
        self.message = message;
        self.remedy.text = remedy_text;
        self
    }
}
impl From<ErrorEnvelope> for ErrorEnvelopeWire {
    fn from(value: ErrorEnvelope) -> Self {
        Self {
            schema: "se.error/v1".into(),
            class: value.body.class(),
            exit: value.body.class().exit_code(),
            committed: value.committed,
            body: value.body,
            message: value.message,
            remedy: value.remedy,
        }
    }
}
impl TryFrom<ErrorEnvelopeWire> for ErrorEnvelope {
    type Error = SeError;
    fn try_from(value: ErrorEnvelopeWire) -> crate::Result<Self> {
        if value.schema != "se.error/v1"
            || value.class != value.body.class()
            || value.exit != value.body.class().exit_code()
            || value.message.is_empty()
            || value.remedy.text.is_empty()
        {
            return Err(SeError::invalid(
                "error envelope",
                "consistent se.error/v1 code, class, exit and message",
            ));
        }
        Ok(Self {
            body: value.body.with_committed(value.committed),
            committed: value.committed,
            message: value.message,
            remedy: value.remedy,
        })
    }
}
