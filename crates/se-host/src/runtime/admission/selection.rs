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
                "a seat command (whoami, msg list|read|ack|dismiss|send, working-state, session publish-turn, atlas inspect|find|changes); this request runs as the Owner or its session, so drop --as",
            ));
        }
        Ok(())
    }

    pub(super) fn apply_selections(
        &self,
        admission: &mut Admission,
        operation: &ops::AnyOp,
        selections: Option<&CliSelections>,
        (peer, presence): (&PeerProof, Option<&OwnerPresence>),
    ) -> Result<()> {
        let Some(selections) = selections else {
            return Ok(());
        };
        if let Some(project) = &selections.project {
            match (&admission.actor, &admission.scope) {
                (Actor::Agent(_), Scope::Project(bound)) if bound != project => {
                    return Err(SeError::invalid(
                        "CLI project selection",
                        "the authenticated session's exact project",
                    ));
                }
                (Actor::Human(_), _) => admission.scope = Scope::Project(project.clone()),
                _ => (),
            }
        }
        if let Some(seat) = &selections.act_as {
            *admission = self.act_as_seat(admission, operation.meta(), seat, (peer, presence))?;
        }
        Ok(())
    }

    /// The same Owner check as external seat approval, then the shared seat
    /// narrowing. Only `session.publish_turn` borrows the seat's live lease
    /// session; everything else acts with no session.
    fn act_as_seat(
        &self,
        owner: &Admission,
        meta: &se_core::registry::OpMeta,
        seat: &str,
        (peer, presence): (&PeerProof, Option<&OwnerPresence>),
    ) -> Result<Admission> {
        let op = format!("{} --as", meta.name);
        let Actor::Human(human) = &owner.actor else {
            return Err(SeError::new(se_types::Detail::OwnerRequired(
                se_types::details::OwnerRequired { op },
            )));
        };
        OwnerPresence::require_owner_cli(presence, peer, &op)?;
        se_core::external_seat::check_operation(meta.name)?;
        let Scope::Project(project) = &owner.scope else {
            return Err(SeError::new(se_types::Detail::ProjectRequired(
                se_types::details::ProjectRequired { choices: vec![] },
            )));
        };
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let (agent, _, _) = crate::external::lifecycle::resolve_external_agent(
            phase,
            project,
            human,
            owner.generation,
            seat,
            true,
        )?;
        let session = if se_core::external_seat::admits_without_session(meta.name) {
            None
        } else {
            let now_us = super::super::start::now_unix_micros()?;
            self.external
                .active_lease(project, &agent, now_us)?
                .map(|lease| lease.session_id)
        };
        se_core::external_seat::narrow(meta, owner, agent, session)
    }
}
