//! Answers how a temporary helper of a paired machine's agent ended here.
use super::*;
use se_types::Read;

impl Service {
    pub(super) async fn helper_outcome(
        &self,
        request: auth::AuthorizedRemoteRequest,
    ) -> Result<RemoteHelperOutcomeResult> {
        let RemoteRequest::HelperOutcome(input) = request.request() else {
            return Err(SeError::invalid(
                "remote helper outcome",
                "an authorized helper outcome request",
            ));
        };
        // Only a delegated worker is ever retired; other launches keep running
        // until someone stops them.
        let delegated = request
            .admission()
            .launched()
            .is_some_and(|launch| launch.delegated_from.is_some());
        let helper = if delegated {
            let (store, target) = (self.store.clone(), input.target.clone());
            let ending = self
                .blocking(move || store.read(|phase| phase.helper_ending(&target)))
                .await?;
            Read::Present {
                value: ending.map_or(RemoteHelperState::Running, |ending| {
                    RemoteHelperState::Ended {
                        reason: ending.reason,
                        notice: ending.notice.map(|text| {
                            se_types::terminal::preview_text(
                                &text,
                                REMOTE_HELPER_NOTICE_BYTES,
                                "...",
                            )
                        }),
                    }
                }),
            }
        } else {
            Read::Absent {
                checked: "no temporary helper started by this caller has that agent and session"
                    .into(),
            }
        };
        Ok(RemoteHelperOutcomeResult {
            schema: RemoteHelperOutcomeResult::SCHEMA.into(),
            body: RemoteHelperOutcomeBody {
                target: input.target.clone(),
                session: input.session.clone(),
                helper,
            },
        })
    }
}
