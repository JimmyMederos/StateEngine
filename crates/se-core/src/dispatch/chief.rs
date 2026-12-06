//! Chief of Staff planning: the Owner's coordination controls, and the
//! operations that the CLI route or the host run in their own place.
use super::{Kernel, PlanStep, complete_step};
use crate::{commit::Cx, ops::AnyOp, scope};
use se_store::Snapshot;
use se_types::{Result, SeError};

pub(super) fn plan_chief<R: Snapshot>(
    kernel: &Kernel,
    op: AnyOp,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    match op {
        AnyOp::ChiefShow(_) => complete_step(crate::chief::show(kernel.command_home(), cx)),
        AnyOp::ChiefInit(input) => {
            let configuration = kernel.configuration.as_ref().ok_or_else(|| {
                scope::unreadable(
                    "Chief of Staff profile",
                    "adapter-resolved ConfigFile must be bound using Kernel::with_configuration",
                )
            })?;
            crate::chief::init(kernel, input, configuration, cx)
        }
        AnyOp::ChiefAttach(input) => {
            crate::chief::attachment(kernel, input.idempotency_key, false, cx)
        }
        AnyOp::ChiefRevoke(input) => {
            crate::chief::attachment(kernel, input.idempotency_key, true, cx)
        }
        // The Owner CLI route turns these into the agent launch and stop
        // operations in the coordination home's own scope.
        AnyOp::ChiefLaunch(_) | AnyOp::ChiefResume(_) | AnyOp::ChiefStop(_) => {
            Err(SeError::invalid(
                "chief launch, resume or stop",
                "the Owner's se chief command, which targets the coordination home",
            ))
        }
        // The host re-admits these on the attached project they name.
        AnyOp::ChiefSend(input) => {
            message_step(crate::chief::directive::send(kernel, input, cx)?, cx)
        }
        AnyOp::ChiefAssign(input) => crate::chief::directive::assign(kernel, input, cx),
        AnyOp::ChiefRead(input) => crate::chief::directive::read(kernel, input, cx),
        AnyOp::ChiefDismiss(input) => crate::chief::directive::dismiss(kernel, input, cx),
        // The host adds the Chief of Staff it read this project attached to.
        AnyOp::ChiefEscalate(input) => {
            message_step(crate::chief::directive::escalate(kernel, input, cx)?, cx)
        }
        // One snapshot per attached project, or a wake the host itself runs.
        op @ (AnyOp::ChiefStatus(_) | AnyOp::ChiefInbox(_) | AnyOp::ChiefWake(_)) => {
            Err(SeError::invalid(
                op.meta().name,
                "the running host, which reads or wakes each attached project separately",
            ))
        }
        _ => Err(SeError::invalid(
            "Chief of Staff planning",
            "a chief operation",
        )),
    }
}

/// A planned mail write as the dispatcher's step, like an ordinary send.
fn message_step<R: Snapshot>(
    step: crate::commit::OpStep<crate::commit::MessageSendOutput, crate::commit::MessageSendThen>,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    Ok(match step {
        crate::commit::OpStep::Complete(raw) => {
            crate::commit::OpStep::Complete(crate::ops::receipt::message(raw, cx)?.into())
        }
        crate::commit::OpStep::Commit { batch, then } => crate::commit::OpStep::Commit {
            batch,
            then: crate::ports::Then::MessageSend(then),
        },
        crate::commit::OpStep::Custody(never) => match never {},
    })
}
