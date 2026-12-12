//! Closed saved-profile launches retain native custody and their boundary permit.
use super::*;
use se_core::ops::LaunchReply;
pub(super) mod result;

impl Service {
    pub(super) async fn launch(
        &self,
        request: auth::AuthorizedRemoteRequest,
    ) -> Result<RemoteLaunchResult> {
        self.router.check_open()?;
        let (authority, request, attribution, permit) = request.into_parts();
        let RemoteRequest::Launch(input) = request else {
            return Err(SeError::invalid(
                "remote launch",
                "an authorized launch request",
            ));
        };
        let principal = authority.grant().principal.clone();
        let (custody, admission, deadline) =
            self.native("remote launch", principal, &input.target.project)?;
        let context = self.router.context.clone();
        let configuration = self
            .router
            .execution
            .blocking
            .run_owned(&deadline, move || context.refresh_configuration())
            .await?
            .ok_or_else(|| {
                SeError::invalid(
                    "remote launch",
                    "readable saved native launch configuration",
                )
            })?;
        let store = crate::runtime::store::Store::for_execution(&self.router.execution);
        let planned_input = input.clone();
        let planned_attribution = attribution.clone();
        let plan = store
            .plan(admission.clone(), &deadline, None, move |kernel, cx| {
                se_core::remote::plan_launch(
                    authority,
                    planned_input,
                    planned_attribution,
                    kernel,
                    &configuration,
                    cx,
                )
            })
            .await?;
        let replayed = plan.replayed;
        let native_key = plan.input.idempotency_key.clone();
        let launched = RemoteLaunchStarted {
            target: input.target.clone(),
            session: plan.session.clone(),
            lifecycle: plan.lifecycle.clone(),
            details: Some(plan.details()),
        };
        let seed = plan.seed.clone();
        let key = input.idempotency_key.clone();
        let completion = result::Completion {
            target: input.target,
            key: key.clone(),
            operation: "remote.launch",
            attribution,
            admission: admission.clone(),
            native_key: native_key.clone(),
            replayed,
        };
        let activated = if replayed {
            let launch = launched.clone();
            store
                .read(admission.clone(), &deadline, move |cx| {
                    se_core::remote::launch_activated(cx, native_key, launch)
                })
                .await?
        } else {
            false
        };
        if activated {
            return result::started(self, &store, completion, launched, seed, &deadline).await;
        }
        let reply = custody
            .launch_remote(plan, admission.clone(), permit, &deadline)
            .await
            .map_err(|error| super::failure::original_key(error, "remote.launch", &key))?;
        result::finish(self, &store, completion, reply, &deadline).await
    }
}
