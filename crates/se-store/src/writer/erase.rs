//! Erasure runs on the authoritative writer between commit groups, under its
//! lease, so no other commit interleaves with the request and its cleanup.
use super::*;
use se_types::{EventId, HumanId, IdempotencyKey};
/// The owner and the key their confirmation will use.
type OwnerKey = (HumanId, IdempotencyKey);
pub(super) enum EraseRequest {
    Plan(Vec<EventId>, Option<OwnerKey>, Reply<ErasurePlan>),
    Run(ErasurePlan, ErasureApproval, Reply<ErasureReport>),
}
impl SqliteClient {
    /// Plans under the writer's own lease at each event's committed revision;
    /// reads only, and changes nothing.
    pub fn erasure_plan(&self, events: Vec<EventId>) -> StoreResult<Completion<ErasurePlan>> {
        self.plan_erasure(events, None)
    }
    /// Plans as `erasure_plan` does, but refuses a key that already admitted an
    /// erasure of other events, whose confirmation could never succeed.
    pub fn erasure_plan_keyed(
        &self,
        events: Vec<EventId>,
        owner: HumanId,
        key: IdempotencyKey,
    ) -> StoreResult<Completion<ErasurePlan>> {
        self.plan_erasure(events, Some((owner, key)))
    }
    fn plan_erasure(
        &self,
        events: Vec<EventId>,
        admitted: Option<OwnerKey>,
    ) -> StoreResult<Completion<ErasurePlan>> {
        let (reply, wait) = completion::channel();
        self.send_erasure(EraseRequest::Plan(events, admitted, reply))?;
        Ok(wait)
    }
    pub fn erase(
        &self,
        plan: ErasurePlan,
        approval: ErasureApproval,
    ) -> StoreResult<Completion<ErasureReport>> {
        let (reply, wait) = completion::channel();
        self.send_erasure(EraseRequest::Run(plan, approval, reply))?;
        Ok(wait)
    }
    fn send_erasure(&self, request: EraseRequest) -> StoreResult<()> {
        let mut admission = self
            .shared
            .admission
            .lock()
            .map_err(|_| fail(StoreErrorCode::WriterClosed, "writer admission poisoned"))?;
        if admission.lifecycle != Lifecycle::Open {
            return Err(fail(
                StoreErrorCode::WriterClosed,
                "the writer is draining or recovering; nothing was erased",
            ));
        }
        if admission.requests == self.shared.request_limit {
            return Err(fail(
                StoreErrorCode::Backpressure,
                "writer request bound reached; nothing was erased",
            ));
        }
        self.sender
            .try_send(Command::Erase(Box::new(request)))
            .map_err(|e| refused(e, "writer did not accept the erasure; nothing was erased"))?;
        admission.requests += 1;
        Ok(())
    }
}
pub(super) fn execute(
    host: &mut SqliteHost,
    lease: &dyn RuntimeLease,
    shared: &Shared,
    request: EraseRequest,
) -> StoreResult<()> {
    let result = match request {
        EraseRequest::Plan(events, admitted, reply) => {
            let planned = host
                .reader
                .options()
                .and_then(|options| crate::erasure::plan_events(&options, events, lease))
                .and_then(|plan| {
                    if let Some((owner, key)) = &admitted {
                        crate::erasure::request::admit(host, owner, key, &plan)?;
                    }
                    Ok(plan)
                });
            shared.completed(0)?;
            reply.send(planned);
            return Ok(());
        }
        EraseRequest::Run(plan, approval, reply) => {
            (crate::erasure::erase(host, plan, approval, lease), reply)
        }
    };
    let (result, reply) = result;
    if result
        .as_ref()
        .is_err_and(|e| e.code == StoreErrorCode::CommitOutcomeUnknown)
    {
        host.engine.poisoned = true;
    }
    shared.completed(0)?;
    shared.set_recovering(host.engine.poisoned)?;
    reply.send(result);
    Ok(())
}
