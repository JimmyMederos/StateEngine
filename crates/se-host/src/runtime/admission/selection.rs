//! Apply the CLI's routing selections to an authenticated caller: a project
//! selection may only bind an Owner to one project, and `--as <seat>` may only
//! narrow the verified Owner to one registered external seat.
use super::*;

impl AdmissionContext {
    /// Only an operation request narrows to a seat. A dedicated route (seat
    /// control, event subscription, adoption, remote Owner, hook) never reads
    /// `--as`, so carrying one fails closed instead of running as the Owner.
    pub(in crate::runtime) fn refuse_act_as_off_operation(
        selections: Option<&serde_json::Value>,
    ) -> Result<()> {
        let act_as = selections
            .and_then(|selections| selections.get("act_as"))
            .is_some_and(|value| !value.is_null());
        if act_as {
            return Err(SeError::invalid(
                "--as",
                "an agent operation; this request runs as the Owner or its session, so drop --as",
            ));
        }
        Ok(())
    }

    pub(super) fn apply_selections(
        &self,
        phase: se_store::ReadPhase,
        admission: &mut Admission,
        meta: &se_core::registry::OpMeta,
        selections: Option<&CliSelections>,
        (peer, presence): (&PeerProof, Option<&OwnerPresence>),
    ) -> Result<se_store::ReadPhase> {
        let Some(selections) = selections else {
            return Ok(phase);
        };
        if let Some(project) = &selections.project {
            match (&admission.actor, &admission.scope) {
                (Actor::Agent(_), Scope::Project(bound)) if bound != project => {
                    return super::super::executor::close_read(
                        Err(SeError::invalid(
                            "CLI project selection",
                            "the authenticated session's exact project",
                        )),
                        phase.close(),
                    );
                }
                (Actor::Human(_), _) => admission.scope = Scope::Project(project.clone()),
                _ => (),
            }
        }
        let Some(seat) = &selections.act_as else {
            return Ok(phase);
        };
        let checked = (|| {
            let op = format!("{} --as", meta.name);
            if !matches!(admission.actor, Actor::Human(_)) {
                return Err(SeError::new(se_types::Detail::OwnerRequired(
                    se_types::details::OwnerRequired { op },
                )));
            }
            OwnerPresence::require_owner_cli(presence, peer, &op)?;
            se_core::external_seat::check_operation(meta.name)?;
            match &admission.scope {
                Scope::Project(project) => Ok(project.clone()),
                Scope::Registry => Err(SeError::new(se_types::Detail::ProjectRequired(
                    se_types::details::ProjectRequired { choices: vec![] },
                ))),
            }
        })();
        let project = match checked {
            Ok(project) => project,
            Err(error) => return super::super::executor::close_read(Err(error), phase.close()),
        };
        let (phase, resolved) = phase
            .with_snapshot(se_core::admission::read_scope(admission), |snapshot| {
                se_core::external_seat::resolve(snapshot, seat, true)
            })
            .map_err(|error| store_error(&error))?;
        let narrowed = resolved.and_then(|(agent, _, _)| {
            let session = if se_core::external_seat::admits_without_session(meta.name) {
                None
            } else {
                let now_us = super::super::start::now_unix_micros()?;
                self.external
                    .active_lease(&project, &agent, now_us)?
                    .map(|lease| lease.session_id)
            };
            se_core::external_seat::narrow(meta, admission, agent, session)
        });
        match narrowed {
            Ok(narrowed) => {
                *admission = narrowed;
                Ok(phase)
            }
            Err(error) => super::super::executor::close_read(Err(error), phase.close()),
        }
    }
}
