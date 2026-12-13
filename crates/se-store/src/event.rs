use crate::*;
/// Metadata from the same owned staging pass; never caller-path metadata.
pub trait StagedTextValue {
    fn byte_length(&self) -> u64;
    fn sha256(&self) -> [u8; 32];
}
pub use crate::staging::StagedText;
pub enum InputText {
    Inline(String),
    Staged(StagedText),
}
impl InputText {
    /// Apply-side view of queued text: staging::prepare materializes every
    /// staged handle before apply, so only inline bytes are representable at
    /// this seam. A staged handle here means that step was skipped; refuse
    /// it by name instead of reporting a later wave.
    pub(crate) fn as_materialized(&self) -> crate::StoreResult<&str> {
        match self {
            InputText::Inline(text) => Ok(text),
            InputText::Staged(_) => Err(crate::error::invalid(
                "staged text was not materialized before apply",
            )),
        }
    }
}
pub struct NewEvent {
    pub header: EventHeader,
    pub body: EventBody<InputText>,
}
/// Current trusted policy carried by the planner into an agent writer batch.
#[derive(Clone, Copy)]
pub struct DelegatedWrite {
    pub max_active_children: u32,
    pub ttl_seconds: u32,
    /// `[delegation].max_depth`: temporary levels a tree may hold below its root.
    pub max_depth: u32,
    pub launch_profile: Option<Revision>,
    /// The calling agent's profile revision verified during planning; checked
    /// in the write transaction so a concurrent downgrade cannot be raced.
    pub parent_profile: Option<Revision>,
    /// `[delegation].allow_captain_owner_profiles`: the store still proves
    /// captaincy and Owner authorship in the write transaction.
    pub allow_captain_owner_profiles: bool,
}

pub struct AtomicBatch {
    pub expected_incarnation: u64,
    pub admission: crate::Admission,
    pub request: Option<crate::RequestIdentity>,
    pub events: Vec<NewEvent>,
    pub import_checkpoint: Option<ImportCheckpoint>,
    pub delegated: Option<DelegatedWrite>,
}
#[cfg(all(test, any(target_os = "linux", windows)))]
#[path = "event_tests.rs"]
mod tests;
