//! One read-only continuity assembler for CLI/MCP resume and linked session
//! context. Authority, clock and the finite store snapshot come from adapters.
mod brief;
mod commands;
mod compact;
mod conversation;
mod cursor;
pub mod handoff;
pub use brief::brief;
#[cfg(test)]
pub(crate) use brief::tests::empty_resume;
pub use conversation::{
    EARLIER, EARLIER_END, Exchange, INSTRUCTIONS, SEAT_HEADER, UNTASKED, last_exchange, quoted_in,
    recorded_for,
};
pub use cursor::resume_since;
pub(crate) use cursor::validate_resume_since;
pub use handoff::{HandoffExport, HandoffOutput};
mod identity;
pub(crate) mod packet;
mod read;
pub(crate) mod summary;
pub mod types;
use crate::commit::Cx;
use se_store::Snapshot;
use se_types::{Result, UnixMicros};
pub use types::*;

pub fn resume<R: Snapshot>(
    input: Resume,
    at: UnixMicros,
    cx: &mut Cx<'_, R>,
) -> Result<ResumeOutput> {
    resume_at_home(input, at, None, cx)
}
pub(crate) fn resume_at_home<R: Snapshot>(
    input: Resume,
    at: UnixMicros,
    home: Option<&std::path::Path>,
    cx: &mut Cx<'_, R>,
) -> Result<ResumeOutput> {
    input.validate()?;
    let mut identity = identity::resolve(input.preview_agent.as_ref(), cx)?;
    identity.command_home = home.map(std::path::Path::to_owned);
    packet::resume(input, at, identity, cx)
}
pub fn context<R: Snapshot>(
    input: SessionContextRequest,
    at: UnixMicros,
    cx: &mut Cx<'_, R>,
) -> Result<SessionContextOutput> {
    context_at_home(input, at, None, cx)
}
pub(crate) fn context_at_home<R: Snapshot>(
    input: SessionContextRequest,
    at: UnixMicros,
    home: Option<&std::path::Path>,
    cx: &mut Cx<'_, R>,
) -> Result<SessionContextOutput> {
    input.validate()?;
    let mut identity = identity::resolve(None, cx)?;
    identity.command_home = home.map(std::path::Path::to_owned);
    let resume = Resume {
        source_failure: input.source_failure,
        limit: input.limit,
        since: input.since,
        byte_budget: input.byte_budget,
        preview_agent: None,
    };
    packet::context(resume, at, identity, cx)
}

pub(super) fn metadata_budget() -> se_types::Result<se_store::ReadBudget> {
    read::budget(20)
}
