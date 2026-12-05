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
        // One snapshot per attached project: the host runs this read.
        AnyOp::ChiefStatus(_) => Err(SeError::invalid(
            "chief.status",
            "the running host, which reads each attached project separately",
        )),
        _ => Err(SeError::invalid(
            "Chief of Staff planning",
            "a chief operation",
        )),
    }
}
