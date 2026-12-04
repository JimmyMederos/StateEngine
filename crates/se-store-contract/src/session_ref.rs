//! The provider conversation reference a fresh launch records before its
//! provider names its own. Any other reference reopens a saved conversation,
//! so the store can tell a fresh launch from a resume by the preparation alone.
use crate::Provider;
use se_types::SessionId;

pub const CODEX_PENDING: &str = "se-codex-pending:";
pub const SECODE_PENDING: &str = "se-secode-pending:";
pub const ACP_PENDING: &str = "se-acp-pending:";

/// The reference a fresh launch of `session` on `provider` records.
pub fn fresh_reference(provider: Provider, session: &SessionId) -> String {
    match provider {
        Provider::Codex => format!("{CODEX_PENDING}{session}"),
        Provider::Acp => format!("{ACP_PENDING}{session}"),
        Provider::SeCode => format!("{SECODE_PENDING}{session}"),
        Provider::Claude => session.as_str()[SessionId::PREFIX.len()..].into(),
    }
}
