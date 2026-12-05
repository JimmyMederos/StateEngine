//! The native human viewer uses the same bounded records as a remote client.
use super::inputs::Validate;
use schemars::JsonSchema;
use se_types::{Result, SeError, remote::RemoteWatch};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientWatchCall {
    pub request: RemoteWatch,
    /// Local CLI names resolved in the selected project before IPC.
    #[serde(skip)]
    #[schemars(skip)]
    pub target_selectors: Vec<String>,
    /// Non-authoritative source-side reader partition; absent keeps legacy reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reader_id: Option<[u8; 16]>,
    #[serde(default)]
    pub wait_ms: u32,
    #[serde(skip)]
    #[schemars(skip)]
    pub follow: bool,
}
impl Validate for ClientWatchCall {
    fn validate(&self) -> Result<()> {
        self.request.validate_local()?;
        if self.target_selectors.len() + self.request.targets.len()
            > se_types::remote::REMOTE_MAX_TARGETS
        {
            return Err(SeError::invalid("watch target", "at most 64 selectors"));
        }
        if self.wait_ms > 30_000 {
            return Err(SeError::invalid("watch wait_ms", "0..30000 milliseconds"));
        }
        Ok(())
    }
}
