//! Ownership of the records at the start of a forked rollout.
//!
//! Some Codex forks write the parent's header and records after their own
//! header, before the fork's first record. Those copies carry the parent's
//! thread IDs and were captured on the parent already, so they are skipped
//! once instead of refusing the fork or capturing its history twice. Copies
//! are admitted only below a parent Codex attested when the fork was made.
use super::{id, invalid};
use se_types::{ProviderSessionId, Result};
use serde_json::Value;

/// Where a rollout scan stands relative to history a fork copied.
pub enum Lineage {
    /// The next line is the rollout header; a fork may copy history only
    /// from this attested parent.
    Header(Option<String>),
    /// The next line shows whether the attested parent's history follows.
    Probe(String),
    /// Inside copied history whose threads are these ancestors.
    Copied(Vec<String>),
    /// Past any copied history: every line is decoded as the bound thread's.
    Own,
}
impl Lineage {
    /// A scan from the rollout's first byte, for a thread Codex attested as
    /// forked from `parent`, or for an ordinary thread that admits no copies.
    /// A scan resuming after a committed record is already past the copies.
    pub fn at(offset: u64, parent: Option<&ProviderSessionId>) -> Self {
        if offset == 0 {
            Self::Header(parent.map(|parent| parent.as_str().to_owned()))
        } else {
            Self::Own
        }
    }
    /// Whether `bytes` is a copied ancestor record to skip. Inside the copied
    /// block, records owned by an ancestor, compactions, and ones capture
    /// never records are skipped; any other record whose owner cannot be told
    /// is refused so the cursor stays before it.
    pub fn skip(&mut self, bytes: &[u8], conversation: &ProviderSessionId) -> Result<bool> {
        if matches!(self, Self::Own) {
            return Ok(false);
        }
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| invalid("a complete JSON rollout record"))?;
        let kind = value.get("type").and_then(Value::as_str);
        let payload = value.get("payload").unwrap_or(&Value::Null);
        let forked_from = payload.get("forked_from_id").and_then(Value::as_str);
        let meta = kind == Some("session_meta");
        match std::mem::replace(self, Self::Own) {
            Self::Header(parent) => {
                if meta && id(payload, "id")? == conversation.as_str() {
                    match (parent, forked_from) {
                        (Some(parent), Some(header)) if parent == header => {
                            *self = Self::Probe(parent);
                        }
                        (Some(_), _) => {
                            return Err(invalid(
                                "a fork rollout header naming the parent Codex attested",
                            ));
                        }
                        (None, _) => {}
                    }
                }
                Ok(false)
            }
            Self::Probe(parent) => {
                if meta && id(payload, "id")? == parent {
                    *self = Self::Copied(
                        [Some(parent), forked_from.map(str::to_owned)]
                            .into_iter()
                            .flatten()
                            .collect(),
                    );
                    return Ok(true);
                }
                Ok(false)
            }
            Self::Copied(mut ancestors) => {
                let owner = if meta {
                    Some(id(payload, "id")?)
                } else {
                    payload.get("thread_id").and_then(Value::as_str)
                };
                match owner {
                    Some(thread) if thread == conversation.as_str() && !meta => return Ok(false),
                    Some(thread) if ancestors.iter().any(|known| known == thread) => {
                        if meta {
                            ancestors.extend(forked_from.map(str::to_owned));
                        }
                    }
                    Some(_) => return Err(invalid("a copied record from the fork's own lineage")),
                    // Codex copies the parent's compactions, which carry no
                    // thread, and ends the copies with a fork-owned record it
                    // writes when forking, before any fork turn can compact.
                    None if kind == Some("compacted") || inert(kind, payload) => {}
                    None => {
                        return Err(invalid(
                            "a record whose owner, the fork or its parent, can be told; preserve the cursor before it",
                        ));
                    }
                }
                *self = Self::Copied(ancestors);
                Ok(true)
            }
            Self::Own => Ok(false),
        }
    }
}

/// A record capture never turns into history, so skipping it loses nothing
/// whichever thread wrote it.
fn inert(kind: Option<&str>, payload: &Value) -> bool {
    match kind {
        Some("response_item" | "turn_context" | "world_state" | "token_usage_record") => true,
        Some("event_msg") => payload
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|event| event != "item_completed"),
        _ => false,
    }
}
