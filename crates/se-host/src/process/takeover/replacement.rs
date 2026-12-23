//! Stop the original selection, retain achieved effects, then launch once.
use super::*;
impl LaunchCoordinator {
    pub(super) async fn replace_selected(
        self: &Arc<Self>,
        plan: LaunchPlan,
        admission: Admission,
        deadline: &Deadline,
        stopped: Stopped,
        preflight: ReplacementPreflight,
    ) -> Result<AnyOutput> {
        let agent_guard = self
            .lock_agent_launch(&plan.project.id, &plan.agent.id, deadline)
            .await?;
        let mut reports = stopped.lock().await;
        let mut checked = self.replan_launch(&plan, &admission, deadline).await?;
        checked.prepare_replacement(&plan, None, false)?;
        if reports.is_empty() {
            ensure_takeover_replacement_budget(
                &plan.agent.name,
                self.options.stop_grace_ms,
                deadline,
            )?;
        }
        let mut failures = Vec::new();
        let embedded = self
            .retire_embedded_bindings(
                &plan.control,
                &plan.agent.id,
                &plan.input.idempotency_key,
                &admission,
                &None,
                deadline,
            )
            .await?;
        let mut records = plan.control.processes.clone();
        // A terminal native record can still need session/capture
        // cleanup after a previous host stopped between barriers.
        if records.is_empty()
            && embedded.is_empty()
            && let se_types::Read::Present { value } = &plan.control.latest_process
        {
            records.push(value.clone());
        }
        for record in records {
            let lifecycle = process_identity(&record)?.record.clone();
            if reports.contains_key(&lifecycle) {
                continue;
            }
            let mut selected = plan.clone();
            selected.control.processes = vec![record.clone()];
            selected.control.latest_process = se_types::Read::Present { value: record };
            match self
                .inspect_takeover(&selected, &admission, deadline, true)
                .await
            {
                Ok(report) => {
                    reports.insert(lifecycle, report);
                }
                Err(failure) => failures.push((lifecycle, failure)),
            }
        }
        if !failures.is_empty() {
            return Err(incomplete_takeover(reports.len(), &failures));
        }
        let report = combine_reports(
            reports
                .values()
                .cloned()
                .chain(embedded.iter().map(|binding| binding.report()))
                .collect(),
        )?;
        let mut next = self
            .replan_launch(&plan, &admission, deadline)
            .await
            .map_err(|failure| successor_failure(&report, failure))?;
        if !next.control.processes.is_empty() || !next.control.sessions.is_empty() {
            return Err(successor_failure(
                &report,
                error(
                    "takeover race",
                    "another lifecycle or session appeared while stopping the original selection; inspect and retry",
                ),
            ));
        }
        let qualified_command = preflight.take_qualified_command(&self.live_configuration(), &next);
        next.prepare_replacement(&plan, preflight.fallback, report.new_conversation)
            .map_err(|failure| successor_failure(&report, failure))?;
        let successor_admission = next.successor_admission(admission);
        self.launch_prepared(
            next,
            successor_admission,
            deadline,
            LaunchHandoff {
                images: preflight.images,
                qualified_command,
                takeover: Some((report.clone(), agent_guard)),
            },
            #[cfg(feature = "remote")]
            None,
        )
        .await
        .map_err(|failure| successor_failure(&report, failure))
        .map(AnyOutput::from)
    }
    pub(crate) async fn replan_launch(
        &self,
        plan: &LaunchPlan,
        admission: &Admission,
        deadline: &Deadline,
    ) -> Result<LaunchPlan> {
        let input = plan.input.clone();
        let seed = plan.seed.clone();
        let configuration = self.live_configuration();
        self.store
            .plan(
                admission.clone(),
                deadline,
                Some(seed),
                move |kernel, cx| {
                    se_core::ops::process_plan::launch(kernel, input, &configuration, cx)
                },
            )
            .await
    }
}

/// Some original lifecycles stayed unresolved, so no successor launched. Only
/// when every one is still settling is the whole takeover retryable; any
/// unreadable failure keeps it unreadable.
fn incomplete_takeover(closed: usize, failures: &[(se_types::LifecycleId, SeError)]) -> SeError {
    let unresolved = failures
        .iter()
        .map(|(lifecycle, failure)| format!("{lifecycle}: {failure}"))
        .collect::<Vec<_>>()
        .join("; ");
    let reason = format!(
        "{closed} original lifecycles closed; unresolved: {unresolved}. No successor launched"
    );
    if failures
        .iter()
        .all(|(_, failure)| crate::process::retryable_conflict(failure))
    {
        crate::process::settling(
            "takeover incomplete",
            &reason,
            "Wait a few seconds, then retry this same --force request with its original request key.",
        )
    } else {
        error(
            "takeover incomplete",
            format!("{reason}; retry this same --force request and key."),
        )
    }
}
