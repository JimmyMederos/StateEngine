//! The one messaging-channel fact this build still reads. Nothing writes it:
//! a build that ran a phone transport saved these routes, and this one only
//! reports them back so a saved route is never mistaken for a live one.
use se_types::{HumanId, MessageId};

/// A reply route an older build saved, reported as history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplyRoute {
    pub owner: HumanId,
    pub original: MessageId,
    pub active: bool,
}
