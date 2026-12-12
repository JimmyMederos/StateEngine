//! Protocol completion/canonical capture composition, with native custody unchanged.
use super::*;
mod capture;
mod status;

impl LaunchCoordinator {
    pub(in crate::process) async fn preflight_acp(
        &self,
        plan: &mut se_core::ops::agent_launch::LaunchPlan,
        admission: &se_store::Admission,
        deadline: &crate::client::lease::Deadline,
    ) -> se_types::Result<()> {
        let configuration = self.live_configuration();
        crate::harness::acp::AcpHarness::validate_launch(
            &configuration,
            &plan.profile.named_profile,
            plan.profile.model.as_deref(),
            plan.profile.harness.as_deref(),
        )?;
        // Refuse known capture/budget failures before stopping an incumbent.
        // Launch reads again after final capture; a live tail is never frozen here.
        if let Err(failure) = self.canonical_replay(plan, admission, deadline).await {
            if !plan.input.override_live
                || matches!(
                    failure.body.detail(),
                    se_types::Detail::CapabilityInvalid(_)
                )
            {
                return Err(failure);
            }
            plan.start_new_conversation(format!("Forced relaunch preserved the previous history and starts a new conversation because complete protocol replay was unavailable: {failure}"));
        }
        Ok(())
    }
}
