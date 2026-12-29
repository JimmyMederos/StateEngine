//! A remote launch cannot take over existing work or broaden its saved profile.
use super::{live_work::Operation, supervisor::LaunchHandoff, *};
use crate::{client::lease::Deadline, remote::auth::AdmissionPermit};
use se_core::ops::{LaunchReply, agent_launch::LaunchPlan, delegate::DelegateStartPlan};
use se_store::{Actor, Admission, Scope};
use se_types::Result;

impl LaunchCoordinator {
    pub(super) async fn launch_remote_admitted(
        self: &Arc<Self>,
        mut plan: LaunchPlan,
        admission: Admission,
        permit: AdmissionPermit,
        deadline: &Deadline,
    ) -> Result<LaunchReply> {
        let _live = self.admit_operation(Operation::launch(&plan))?;
        let stamp = plan
            .remote
            .as_ref()
            .ok_or_else(|| error("remote launch", "authenticated attribution is required"))?;
        if admission.actor != Actor::Remote(stamp.principal.clone())
            || admission.scope != Scope::Project(plan.project.id.clone())
            || admission.session.is_some()
            || plan.input.override_live
            || !plan.input.detach
            || (!plan.replayed
                && (!plan.control.processes.is_empty() || !plan.control.sessions.is_empty()))
        {
            return Err(error(
                "remote launch",
                "use an explicitly allowed idle agent and its saved launch profile; stop existing work through its native Owner before launching",
            ));
        }
        self.harness_for(plan.profile.provider)?;
        let images = self
            .preflight_relaunch(&mut plan, &admission, deadline)
            .await?;
        self.launch_prepared(
            plan,
            admission,
            deadline,
            LaunchHandoff {
                images,
                qualified_command: None,
                takeover: None,
            },
            Some(permit),
        )
        .await
    }

    /// A remote delegated worker: created under the caller's admitted permit,
    /// then started under its anchor's consent like any remote launch.
    pub(super) async fn delegate_remote_admitted(
        self: &Arc<Self>,
        plan: DelegateStartPlan,
        admission: Admission,
        permit: AdmissionPermit,
        deadline: &Deadline,
    ) -> Result<LaunchReply> {
        let live = self.admit_operation(Operation::Delegation)?;
        let origin = plan
            .remote
            .clone()
            .ok_or_else(|| error("remote delegation", "authenticated attribution is required"))?;
        if admission.actor != Actor::Remote(origin.attribution.principal.clone())
            || admission.scope != Scope::Project(plan.project.id.clone())
            || admission.session.is_some()
            || origin.anchor.project != plan.project.id
        {
            return Err(error(
                "remote delegation",
                "the native admission differs from the approved anchor's project",
            ));
        }
        let _owned = self
            .lock_delegation(&admission, &plan.idempotency_key, deadline)
            .await?;
        let write = super::delegate::CreateWrite::Remote(permit.for_next_write());
        let (agent, _, newly_created) = self
            .create_delegate(&plan, &admission, write, &live, deadline)
            .await?;
        let reply = match self
            .plan_delegate_launch(&plan, &agent, &admission, deadline)
            .await
        {
            Ok((mut launch, planned_cfg)) => {
                let worker_revision = match &launch.control.profile {
                    se_types::Read::Present { value } => Some(value.revision),
                    _ => None,
                };
                let worker_review = worker_revision
                    .ok_or_else(|| {
                        error(
                            "remote delegation",
                            "the delegated worker's saved profile revision is absent",
                        )
                    })
                    .and_then(|rev| {
                        se_core::remote::launch_review(&planned_cfg, rev, &launch.profile)
                    });
                let anchor_review = std::num::NonZeroU64::new(origin.review.profile)
                    .map(|value| se_store::Revision { value })
                    .ok_or_else(|| {
                        error(
                            "remote delegation",
                            "the anchor's reviewed profile revision is invalid",
                        )
                    })
                    .and_then(|rev| {
                        se_core::remote::launch_review(&planned_cfg, rev, &origin.anchor_profile)
                    });
                match (anchor_review, worker_review) {
                    (Ok(live_anchor), Ok(worker_review))
                        if live_anchor == origin.review
                            && worker_review.access.sandbox
                                != se_types::remote::LaunchSandbox::FullAccess
                            && live_anchor.access.admits(&worker_review.access) =>
                    {
                        launch.remote = Some(origin.attribution);
                        launch.delegated_from = Some(origin.anchor);
                        launch.remote_anchor_profile = Some(origin.anchor_profile);
                        launch.remote_basis = Some(se_store::remote::LaunchBasis {
                            review: origin.review,
                            child: None,
                            worker_review: Some(worker_review),
                        });
                        self.launch_remote_admitted(launch, admission.clone(), permit, deadline)
                            .await
                    }
                    (Err(error), _) | (_, Err(error)) => Err(error),
                    (Ok(_), Ok(_)) => Err(se_types::SeError::new(se_types::Detail::StateConflict(
                        se_types::details::StateConflict {
                            subject: "remote delegation".into(),
                            reason: "the delegated worker's or anchor's resolved permissions drifted or exceed the anchor's Owner-approved permissions".into(),
                            next_step: "Narrow the worker's profile or review the anchor's permissions before retrying with a new key.".into(),
                            stop_conflict: None,
                        },
                    ))),
                }
            }
            Err(error) => Err(error),
        };
        self.settle_delegate(reply, newly_created, &plan, &agent, deadline)
            .await
    }
}
