//! What waits for the Owner on a paired machine, and the Owner's answers.
//! No source session reaches these calls: an agent never reads or answers them.
use super::*;
use se_types::{ErrorBody, Read, approval::PendingApprovalView};
use std::time::Duration;

/// An agent list goes on without its approvals after this long.
const ROW_TIMEOUT: Duration = Duration::from_secs(5);

type Waiting = Read<RemoteApprovalListBody>;

impl<B: Budget> RemoteBroker<B> {
    pub async fn approvals(
        &self,
        host: &str,
        mut request: RemoteApprovalList,
        admission: &Admission,
        terminal: &HumanTerminal,
        deadline: &B,
    ) -> Result<RemoteApprovalListBody> {
        let binding = self
            .owner_binding(host, admission, terminal, deadline)
            .await?;
        let device = &binding.config.device;
        scope(&device.scope, RemoteVerb::List, &mut request.targets)?;
        request.validate()?;
        let call = RemoteCallContext::human_device();
        let client = self.connection(&binding, &call).await?;
        read(client.as_ref(), request).await
    }

    pub async fn decide_approval(
        &self,
        host: &str,
        request: RemoteApprovalDecide,
        admission: &Admission,
        terminal: &HumanTerminal,
        deadline: &B,
    ) -> Result<RemoteApprovalDecideBody> {
        request.validate()?;
        let binding = self
            .owner_binding(host, admission, terminal, deadline)
            .await?;
        let device = &binding.config.device;
        allow_send(&device.scope, &request.target)?;
        let call = RemoteCallContext::human_device();
        let client = self.connection(&binding, &call).await?;
        // No retry here. An approval takes one answer, so after a lost reply
        // the same ID either still waits or is refused as answered.
        let mut result = client.decide_approval(call, request.clone()).await?;
        let approval = &result.approval;
        let checked = if result.schema != RemoteApprovalDecideResult::SCHEMA
            || approval.approval_id != request.approval_id
            || approval.project_id != request.target.project
            || approval.agent_id != request.target.agent
            || result.decision != request.decision()
            || !attributed(&result.attribution, device, None, false)
        {
            Err(refused(
                "remote approval answer came back for another approval, decision or grant",
            ))
        } else {
            check_size(&result, REMOTE_FRAME_BYTES as u32)
        };
        checked.map_err(|cause| {
            outcome_unknown("remote.approval_decide", &request.approval_id, cause)
        })?;
        result.approval.escape_untrusted();
        Ok(result.body)
    }

    /// The Owner's own connection to `host`. The caller has verified the Owner;
    /// an agent's admission is refused here again.
    async fn owner_binding(
        &self,
        host: &str,
        admission: &Admission,
        terminal: &HumanTerminal,
        deadline: &B,
    ) -> Result<Binding> {
        if !matches!(admission.actor, Actor::Human(_)) || admission.session.is_some() {
            return Err(refused("only the Owner reads and answers remote approvals"));
        }
        let call = RemoteCallContext::human_device();
        self.resolve(host, call, admission, terminal, deadline)
            .await
    }
}

async fn read(
    client: &dyn RemoteClient,
    request: RemoteApprovalList,
) -> Result<RemoteApprovalListBody> {
    let limit = request.max_bytes();
    let targets = request.targets.clone();
    let call = RemoteCallContext::human_device();
    let mut result = client.approvals(call, request).await?;
    check_size(&result, limit as u32)?;
    let foreign = |view: &PendingApprovalView| {
        let of_view = |t: &RemoteTarget| t.project == view.project_id && t.agent == view.agent_id;
        !se_types::approval::is_exact_approval_id(&view.approval_id)
            || !targets.is_empty() && !targets.iter().any(of_view)
    };
    if result.schema != RemoteApprovalListResult::SCHEMA || result.approvals.iter().any(foreign) {
        return Err(refused(
            "remote approval list returned a mismatched schema, approval ID or target",
        ));
    }
    for view in &mut result.approvals {
        view.escape_untrusted();
    }
    Ok(result.body)
}

/// What waits on `targets`, for the rows of an agent list. A failure here says
/// so in those rows and never costs the Owner the list itself.
pub(super) async fn waiting(client: &dyn RemoteClient, targets: &[RemoteTarget]) -> Waiting {
    let reading = async {
        // An old host is never asked, so its silence is not read as "none".
        if !client.capabilities().await?.approvals {
            return Ok::<Waiting, SeError>(Read::Unknown {
                what: crate::approvals_unsupported().to_string(),
            });
        }
        let request = RemoteApprovalList {
            targets: targets.to_vec(),
            compact: true,
        };
        let value = read(client, request).await?;
        Ok(Read::Present { value })
    };
    let unreadable = |reason: String, error: Option<ErrorBody>| Read::Unreadable {
        source: REMOTE_APPROVALS.into(),
        reason,
        error: error.map(Box::new),
    };
    match tokio::time::timeout(ROW_TIMEOUT, reading).await {
        Ok(Ok(waiting)) => waiting,
        Ok(Err(error)) => unreadable(error.to_string(), Some(error.into_body())),
        Err(_) => unreadable("that machine did not answer within 5 seconds".into(), None),
    }
}

/// Give each row what waits on its own agent.
pub(super) fn attach(rows: &mut [RemoteAgentView], waiting: &Waiting) {
    for row in rows {
        let of_row = |view: &&PendingApprovalView| {
            view.project_id == row.target.project && view.agent_id == row.target.agent
        };
        row.pending_approvals = Some(waiting.as_ref().map(|value| RemoteAgentApprovals {
            waiting: value.approvals.iter().filter(of_row).cloned().collect(),
            complete: value.omitted_approvals == 0,
        }));
    }
}

#[cfg(test)]
mod tests;
