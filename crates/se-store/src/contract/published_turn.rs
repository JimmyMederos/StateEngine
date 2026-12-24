//! Structural facts of a turn an external harness or owner client publishes.
//! Prose travels separately as the event's one erasable body.
use se_types::{AgentId, SessionId};

/// Token counts as the caller reported them. A count nobody reported stays
/// absent, never zero. `cost_usd` is present only when the caller reported a
/// cost; it is never derived.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TurnUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub cost_usd: Option<f64>,
}

impl TurnUsage {
    /// Whether the caller reported anything at all. A usage with no facts is
    /// stored, and read back, as no usage.
    pub fn is_reported(&self) -> bool {
        [
            self.input_tokens,
            self.output_tokens,
            self.cache_read_tokens,
            self.cache_write_tokens,
        ]
        .iter()
        .any(Option::is_some)
            || self.cost_usd.is_some()
    }
}

/// Change counts; the changed paths are prose in the erasable body.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DiffCounts {
    pub files_changed: u64,
    pub insertions: u64,
    pub deletions: u64,
}

/// Where a nested turn sits: the parent session it ran under, the harness's own
/// nested agent label, and its depth (1 is a direct child).
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TurnNesting {
    pub parent_session: SessionId,
    pub nested_agent: String,
    pub depth: u32,
}

/// The newest usage a session's main conversation published.
#[derive(Clone, Debug, PartialEq)]
pub struct PublishedUsage {
    pub usage: TurnUsage,
    pub occurred_at_us: i64,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PublishedTurn {
    pub agent: AgentId,
    pub session: SessionId,
    pub conversation: String,
    pub harness: String,
    pub model_provider: String,
    pub model: String,
    pub vendor_turn: String,
    pub occurred_at_us: i64,
    pub role: crate::contract::Role,
    pub body_omitted_bytes: u64,
    /// SHA-256 of the complete content. Erasure removes it with the body.
    pub content_sha256: Option<[u8; 32]>,
    /// True when the stored body is the complete content and hashes to the digest.
    pub content_verified: bool,
    pub usage: Option<TurnUsage>,
    pub diff: Option<DiffCounts>,
    pub nesting: Option<TurnNesting>,
}
