//! What waits for the Owner here, read and answered from the Owner's paired
//! machine. Authorization has already refused every agent.
use super::*;
use std::collections::BTreeSet;

/// What a list reply holds besides the list itself. The asking machine measures
/// the whole reply against the limit, so the list gets only the rest.
const LIST_SCHEMA_BYTES: usize = "\"schema\":\"\",".len() + RemoteApprovalListResult::SCHEMA.len();

impl Service {
    fn queue(&self) -> Result<Arc<dyn crate::CustodyExecutor>> {
        let custody = self.router.execution.custody.get().cloned();
        custody.ok_or_else(|| {
            SeError::invalid("approval", "a live host coordinator with an approval queue")
        })
    }

    /// The `targets` the current grant still reaches with `verb`.
    async fn reachable(
        &self,
        authority: &se_core::remote::RemoteAdmission,
        verb: RemoteVerb,
        targets: Vec<RemoteTarget>,
    ) -> Result<Vec<RemoteTarget>> {
        let grant = authority.grant();
        let (id, revision) = (grant.grant.clone(), grant.authority_revision);
        let store = self.store.clone();
        self.blocking(move || {
            let now = session::now()?;
            store.read(|phase| phase.remote_reachable(&id, revision, verb, &targets, now))
        })
        .await
    }

    pub(super) async fn approvals(
        &self,
        request: auth::AuthorizedRemoteRequest,
    ) -> Result<RemoteApprovalListResult> {
        let RemoteRequest::ApprovalList(input) = request.request() else {
            return Err(SeError::invalid(
                "remote approvals",
                "an authorized approval list",
            ));
        };
        let mut waiting = self.queue()?.list_approvals(None, None)?;
        let mut targets: BTreeSet<RemoteTarget> = waiting.iter().map(target_of).collect();
        let selected = request.admission().targets();
        targets.retain(|target| selected.is_empty() || selected.contains(target));
        let targets = targets.into_iter().collect();
        let reachable = self
            .reachable(request.admission(), RemoteVerb::List, targets)
            .await?;
        waiting.retain(|view| reachable.contains(&target_of(view)));
        if input.compact {
            waiting = waiting.iter().map(|view| view.compact()).collect();
        }
        let limit = input.max_bytes() - LIST_SCHEMA_BYTES;
        let listed = crate::approvals::bounded_list(waiting, limit)?;
        Ok(RemoteApprovalListResult {
            schema: RemoteApprovalListResult::SCHEMA.into(),
            body: RemoteApprovalListBody {
                approvals: listed.approvals,
                omitted_requests: listed.omitted_requests,
                omitted_approvals: listed.omitted_approvals,
            },
        })
    }

    pub(super) async fn decide_approval(
        &self,
        request: auth::AuthorizedRemoteRequest,
    ) -> Result<RemoteApprovalDecideResult> {
        let RemoteRequest::ApprovalDecide(input) = request.request() else {
            return Err(SeError::invalid(
                "remote approval",
                "an authorized approval answer",
            ));
        };
        let queue = self.queue()?;
        let target = input.target.clone();
        let reachable = self
            .reachable(request.admission(), RemoteVerb::Send, vec![target])
            .await?;
        if reachable.is_empty() {
            return Err(se_core::scope::unreadable(
                "remote scope",
                "requested target is outside the machine session's scope; select an authorized target",
            ));
        }
        // A pairing revoked while this waited for the store answers nothing.
        drop(request.fence.output()?);
        let decision = crate::OwnerDecision {
            project: Some(&input.target.project),
            chief_home: None,
            agent: Some(&input.target.agent),
            target: &input.approval_id,
            exact_id: true,
            approve: input.approve,
            option_id: input.option_id.as_deref(),
            reason: input.reason.as_deref(),
            form_response: input.form_response.as_ref(),
        };
        let deadline = self.deadline(Duration::from_secs(25))?;
        let approval = queue.decide_approval(decision, &deadline).await?;
        Ok(RemoteApprovalDecideResult {
            schema: RemoteApprovalDecideResult::SCHEMA.into(),
            body: RemoteApprovalDecideBody {
                approval,
                decision: input.decision(),
                attribution: request.attribution().clone(),
            },
        })
    }
}

fn target_of(view: &se_core::ops::PendingApprovalView) -> RemoteTarget {
    RemoteTarget {
        project: view.project_id.clone(),
        agent: view.agent_id.clone(),
    }
}
