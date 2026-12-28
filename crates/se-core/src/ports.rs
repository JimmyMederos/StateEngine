//! Owned adapter work. No closure, transaction, handle or authority from JSON.
use crate::{
    commit::{MessageSendThen, WorkingStateSetThen},
    ops::{ProjectInit, ProjectStatus, RuntimeDown, RuntimeUp, Uninstall},
};
pub enum Then {
    Assignment(crate::ops::assignment::AssignmentThen),
    Captain(crate::ops::captain::CaptainThen),
    Chief(crate::chief::ChiefThen),
    AgentConfig(crate::ops::agent_config::AgentConfigThen),
    AgentCreate(crate::ops::agent::AgentCreateThen),
    AgentRename(crate::ops::agent::AgentRenameThen),
    AgentConfigure(crate::ops::agent::AgentConfigureThen),
    AgentMove(crate::ops::agent_transfer::AgentMoveThen),
    AgentImport(crate::ops::agent_transfer::AgentImportThen),
    ProjectMove(crate::ops::project::ProjectMoveThen),
    Capture(crate::ops::hook::CaptureThen),
    MessageSend(MessageSendThen),
    MessageMark(crate::ops::message_mark::MarkThen),
    WorkingStateSet(WorkingStateSetThen),
    PublishTurn(crate::ops::publish_turn::PublishTurnThen),
}
pub enum CustodyPlan {
    AgentWake(crate::ops::agent_wake::WakePlan),
    AtlasRead(Box<crate::ops::atlas::AtlasRead>),
    AtlasAugment(crate::ops::AtlasAugment),
    Launch(Box<crate::ops::agent_launch::LaunchPlan>),
    Stop(Box<crate::ops::stop_plan::StopPlan>),
    DelegateStart(Box<crate::ops::delegate::DelegateStartPlan>),
    DelegateCancel(crate::ops::delegate::DelegateCancelPlan),
    Remove(Box<crate::ops::project_remove::RemovePlan>),
    ClaudeHook(crate::ops::hook::HookClaude),
    Initialize(ProjectInit),
    #[cfg(feature = "import")]
    ImportNode(crate::ops::ImportNode),
    Forget(crate::ops::StoreForget),
    /// A read-only native observation, followed by core status construction.
    ObserveStatus(ProjectStatus),
    RuntimeUp(RuntimeUp),
    RuntimeDown(RuntimeDown),
    Uninstall(Uninstall),
}
