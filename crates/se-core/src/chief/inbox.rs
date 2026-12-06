//! The Chief of Staff's inbox: mail addressed to it in attached projects,
//! read through each project's own Chief of Staff admission, so a revoke
//! hides that project's mail at once and one unreadable project never hides
//! the others. Each page reports what it left out; nothing is cut silently.
use crate::{
    commit::Cx,
    ops::{
        MessagePage,
        inputs::{MessageBox, MessageList, MessageView, Validate},
    },
};
use schemars::JsonSchema;
use se_store::Snapshot;
use se_types::{Cursor, ProjectId, Read, Result, SeError};
use serde::{Deserialize, Serialize};

fn inbox_limit() -> u16 {
    20
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefInbox {
    /// One attached project name or ID; every attached project when omitted.
    #[serde(default, rename = "target_project")]
    pub project: Option<String>,
    /// Include read and dismissed mail, not only unread.
    #[serde(default)]
    pub all: bool,
    /// Most messages per project.
    #[serde(default = "inbox_limit")]
    pub limit: u16,
    /// Cursor from a previous page of the same one project.
    #[serde(default)]
    pub cursor: Option<Cursor>,
}
impl Validate for ChiefInbox {
    fn validate(&self) -> Result<()> {
        if let Some(project) = &self.project {
            crate::ops::inputs::bounded("target_project", project, 256, false)?;
        }
        if !(1..=100).contains(&self.limit) {
            return Err(SeError::invalid("limit", "1..100 messages per project"));
        }
        if self.cursor.is_some() && self.project.is_none() {
            return Err(SeError::invalid(
                "cursor",
                "one named project; a cursor continues that project's page",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefInboxOutput {
    pub chief: super::ChiefAgentView,
    /// The selected attached projects, ordered by project ID.
    pub projects: Vec<ChiefInboxProject>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct ChiefInboxProject {
    pub project: ProjectId,
    /// This project's mail to the Chief of Staff; an unreadable project is
    /// reported, never shown as empty.
    pub mail: Read<MessagePage>,
}

/// One attached project's mail to the Chief of Staff, under its Chief of
/// Staff admission, with complete bodies.
pub fn project<R: Snapshot>(input: &ChiefInbox, cx: &mut Cx<'_, R>) -> Result<MessagePage> {
    crate::ops::message::list(
        MessageList {
            cli_list: false,
            view: if input.all {
                MessageView::All
            } else {
                MessageView::Unread
            },
            mailbox: MessageBox::Inbox,
            from: None,
            kind: None,
            full: true,
            limit: input.limit,
            preview_chars: None,
            cursor: input.cursor.clone(),
            newest: false,
            owner_to: None,
        },
        cx,
    )
}

/// The inbox from targets already read and each project's own result.
pub fn output(
    targets: &se_store::ChiefTargets,
    projects: Vec<(ProjectId, Result<MessagePage>)>,
) -> ChiefInboxOutput {
    ChiefInboxOutput {
        chief: super::ChiefAgentView {
            id: targets.chief.agent.clone(),
            name: targets.name.clone(),
        },
        projects: projects
            .into_iter()
            .map(|(project, mail)| ChiefInboxProject {
                project,
                mail: match mail {
                    Ok(value) => Read::Present { value },
                    Err(error) => Read::Unreadable {
                        source: "attached project".into(),
                        reason: error.body.message(),
                        error: None,
                    },
                },
            })
            .collect(),
    }
}

/// Partial (2) when any project is unreadable or its page is incomplete.
pub(crate) fn exit_code(value: &ChiefInboxOutput) -> u8 {
    value
        .projects
        .iter()
        .map(|project| match &project.mail {
            Read::Present { value } => crate::ops::message::exit_code(value),
            _ => 2,
        })
        .max()
        .unwrap_or(0)
}
