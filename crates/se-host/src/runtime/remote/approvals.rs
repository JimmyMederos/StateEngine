//! The Owner reading and answering, from this machine, what waits for approval
//! on a paired one. Admission has verified the Owner outside every agent tree.
use super::*;
use crate::runtime::admission::external::{RemoteApprovalAsk, RemoteApprovalCall};

pub(crate) async fn execute(
    context: &ExecutionContext,
    call: RemoteApprovalCall,
    deadline: &crate::client::lease::Deadline,
) -> Result<crate::OperationOutput> {
    let RemoteApprovalCall {
        admission,
        terminal,
        host,
        ask,
    } = call;
    #[cfg(feature = "remote")]
    let _work = context.mail_waits.client_work()?;
    let broker = broker(context, deadline).await?;
    let timeout = deadline.remaining()?;
    match ask {
        RemoteApprovalAsk::List(request) => {
            let reading = broker.approvals(&host, request, &admission, &terminal, deadline);
            let listed = tokio::time::timeout(timeout, reading)
                .await
                .map_err(|_| timed_out("remote.approval_list", None, timeout))??;
            encode("se.remote-approval-list/v1", &listed)
        }
        RemoteApprovalAsk::Decide(request) => {
            let id = request.approval_id.clone();
            let answering =
                broker.decide_approval(&host, *request, &admission, &terminal, deadline);
            let decided = tokio::time::timeout(timeout, answering)
                .await
                .map_err(|_| timed_out("remote.approval_decide", Some(id), timeout))??;
            encode("se.remote-approval-decide/v1", &decided)
        }
    }
}

fn encode(schema: &str, value: &impl serde::Serialize) -> Result<crate::OperationOutput> {
    Ok(crate::OperationOutput {
        schema: schema.to_owned(),
        value: serde_json::to_value(value)
            .map_err(|e| se_core::scope::unreadable("remote approval output", &e.to_string()))?,
        window: None,
    })
}
