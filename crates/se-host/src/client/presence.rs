//! CLI console observation carried over an authenticated owner connection.
//! This is a mistake/drift guard, not authority against hostile same-user code.
//! The host independently rechecks the native peer's owner and managed ancestry.
#[cfg(feature = "listener")]
use se_types::{Detail, SeError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Console {
    stdin_console: bool,
    stdout_console: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPresence {
    os_owner: String,
    #[serde(flatten)]
    console: Console,
    session_present: bool,
    provider_marker_present: bool,
    outside_agent_tree: bool,
}
impl OwnerPresence {
    /// Supply only the current CLI's native `observe_owner_self` result, using
    /// its complete protected process inventory. No argv/environment assertion
    /// constructs a passing observation.
    pub fn from_observation(observed: &se_proc::OwnerObservation) -> Self {
        let os_owner = match observed.owner() {
            se_proc::NativeOwner::Unix {
                real_uid,
                effective_uid,
            } if real_uid == effective_uid => effective_uid.to_string(),
            se_proc::NativeOwner::Unix { .. } => String::new(),
            se_proc::NativeOwner::Windows { sid } => sid.clone(),
        };
        Self {
            os_owner,
            console: Console {
                stdin_console: observed.stdin_console(),
                stdout_console: observed.stdout_console(),
            },
            session_present: observed.session_present(),
            provider_marker_present: observed.provider_marker_present(),
            outside_agent_tree: observed.agent_trees().is_empty(),
        }
    }
}
#[cfg(feature = "listener")]
impl OwnerPresence {
    pub(crate) fn passes_owner_cli(&self, peer_owner: &str) -> bool {
        !self.os_owner.is_empty()
            && self.os_owner == peer_owner
            && !self.session_present
            && self.outside_agent_tree
    }
    pub(crate) fn require_owner_cli(
        presence: Option<&Self>,
        peer: &crate::PeerProof,
        op: &str,
    ) -> se_types::Result<()> {
        let peer_owner = crate::runtime::admission::peer_owner(peer);
        if presence.is_some_and(|observed| observed.passes_owner_cli(&peer_owner)) {
            return Ok(());
        }
        let detail = se_types::details::OwnerRequired { op: op.into() };
        Err(SeError::new(Detail::OwnerRequired(detail)))
    }
    pub(crate) fn passes(&self, peer_owner: &str) -> bool {
        self.passes_owner_cli(peer_owner)
            && self.console.stdin_console
            && self.console.stdout_console
            && !self.provider_marker_present
    }
    pub(crate) fn refusal_reason(&self, peer_owner: &str) -> String {
        let terminal = &self.console;
        let cause = if !terminal.stdout_console {
            "stdout is redirected, captured or otherwise not attached to a console/TTY"
        } else if !terminal.stdin_console {
            "stdin is redirected or otherwise not attached to a console/TTY"
        } else if self.os_owner.is_empty() || self.os_owner != peer_owner {
            "the observed CLI owner does not match the independent native peer owner"
        } else {
            "the CLI has a session/provider marker or is inside an agent tree"
        };
        format!(
            "{cause}; stdin_console={}, stdout_console={}, session_present={}, provider_marker_present={}, outside_agent_tree={}",
            terminal.stdin_console,
            terminal.stdout_console,
            self.session_present,
            self.provider_marker_present,
            self.outside_agent_tree,
        )
    }
}
