//! Requests that only a host naming them in its Upgrade reply takes. Any other
//! host would close the shared connection over them, so nothing is sent there.
use super::*;

impl Client {
    async fn approval_connection(&self) -> Result<Arc<Connection>> {
        let connection = self.connection().await?;
        if connection.peer().approvals {
            Ok(connection)
        } else {
            Err(crate::approvals_unsupported())
        }
    }

    pub(super) async fn list_approvals(
        &self,
        call: RemoteCallContext,
        request: RemoteApprovalList,
    ) -> Result<RemoteApprovalListResult> {
        let invocation = self.invocation(&call, RemoteRequest::ApprovalList(request))?;
        let connection = self.approval_connection().await?;
        match connection.once(Arc::new(call), invocation).await? {
            Reply::ApprovalList(value) if value.schema == RemoteApprovalListResult::SCHEMA => {
                Ok(*value)
            }
            _ => Err(unavailable(
                "remote approval list response type/schema mismatch",
            )),
        }
    }

    pub(super) async fn answer_approval(
        &self,
        call: RemoteCallContext,
        request: RemoteApprovalDecide,
    ) -> Result<RemoteApprovalDecideResult> {
        let id = request.approval_id.clone();
        let request = RemoteRequest::ApprovalDecide(Box::new(request));
        let invocation = self.invocation(&call, request)?;
        let connection = self.approval_connection().await?;
        match connection.once(Arc::new(call), invocation).await? {
            Reply::ApprovalDecide(value) if value.schema == RemoteApprovalDecideResult::SCHEMA => {
                Ok(*value)
            }
            _ => Err(unknown_mutation("remote.approval_decide", id)),
        }
    }

    pub(super) async fn ask_helper_outcome(
        &self,
        call: RemoteCallContext,
        request: RemoteHelperOutcome,
    ) -> Result<RemoteHelperOutcomeResult> {
        let invocation = self.invocation(&call, RemoteRequest::HelperOutcome(request))?;
        let connection = self.connection().await?;
        if !connection.peer().helper_notice {
            return Err(crate::helper_notice_unsupported());
        }
        match connection.once(Arc::new(call), invocation).await? {
            Reply::HelperOutcome(value) if value.schema == RemoteHelperOutcomeResult::SCHEMA => {
                Ok(*value)
            }
            _ => Err(unavailable(
                "remote helper outcome response type/schema mismatch",
            )),
        }
    }
}
