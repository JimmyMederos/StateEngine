//! Original notice coordinates are retained before the sole authenticated offer.
//! An uncertain write is queried by its old key and is never sent a second time.
use super::*;
use se_types::Read;
use sha2::{Digest, Sha256};

pub fn input(notice: &se_types::NoticeId) -> String {
    let digest = Sha256::digest(notice.as_str().as_bytes());
    format!("msg_{}", se_types::hex_lower(&digest[..16]))
}
impl<H: HostPort> Coordinator<'_, H> {
    /// A lost runtime cannot reconstruct an offer from its replacement epoch.
    /// Keep the original coordinates until actual captured delivery or recipient
    /// disposition is durable; never turn queue admission into a read receipt.
    pub async fn reconcile_recovered_grapt_notice(
        &self,
        work: &impl GraptWork,
        deadline: &Deadline,
    ) -> Result<()> {
        if work.grapt().is_none() || work.mail_in_flight() {
            return Ok(());
        }
        let slot = self
            .0
            .services()
            .get(work.project_id(), work.agent_id(), deadline)
            .await?
            .ok_or_else(|| error("Grapt recovered notice", "original private service absent"))?;
        let notice = lock_service(&slot, deadline).await?.journal.notice.clone();
        let Some(notice) = notice else {
            return Ok(());
        };
        self.reconcile_grapt_notice(work, deadline).await?;
        let ids = notice.messages.clone();
        let agent = work.agent_id().clone();
        let resolved = self.0.store_read(work.cleanup_admission().clone(), deadline, move |cx| {
            use se_store::Snapshot;
            for id in ids {
                let message = se_core::scope::require_present(cx.read.message(id.parse()?).map_err(|e| se_core::store_error::store_error(&e))?, "Grapt original notice message", "Retain the original coordinates and restore access to this recipient's messages.")?;
                if message.recipient != se_store::Actor::Agent(agent.clone()) { return Err(error("Grapt recovered notice", "original recipient differs")); }
                if message.delivered.is_none() && message.read.is_none() && message.dismissed.is_none() && message.superseded_by.is_none() { return Ok(false); }
            }
            Ok(true)
        }).await?;
        if !resolved {
            return Err(error(
                "Grapt recovered notice",
                "original admission is retained; its messages still await captured delivery or recipient disposition, so no replacement notice was offered",
            ));
        }
        let mut service = lock_service(&slot, deadline).await?;
        if !service.journal.notice.as_ref().is_some_and(|current| {
            current.input == notice.input && current.messages == notice.messages
        }) {
            return Err(error(
                "Grapt recovered notice",
                "original notice coordinates changed during reconciliation",
            ));
        }
        service.journal.notice = None;
        service.persist(self.0, deadline).await
    }
    pub async fn offer_grapt_notice(
        &self,
        work: &impl GraptWork,
        reservation: &se_core::ops::mail::Reservation,
        deadline: &Deadline,
    ) -> Result<String> {
        let managed = work
            .grapt()
            .cloned()
            .ok_or_else(|| error("Grapt native notice", "original service binding absent"))?;
        let key = input(&reservation.notice_id);
        let messages = reservation
            .ids
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let slot = self
            .0
            .services()
            .get(work.project_id(), work.agent_id(), deadline)
            .await?
            .ok_or_else(|| error("Grapt notice custody", "private service absent"))?;
        let mut service = lock_service(&slot, deadline).await?;
        let qualified = managed.current()?;
        let control = qualified.control.clone();
        let (notice, offer) = if let Some(notice) = &service.journal.notice {
            if notice.input != key || notice.messages != messages {
                return Err(error(
                    "Grapt notice custody",
                    "an older notice remains uncertain; reconcile its original key before another offer",
                ));
            }
            (notice.clone(), false)
        } else {
            let binding = qualified.binding(&managed.session, deadline).await?;
            binding.require_ready()?;
            let notice = custody::Notice {
                effect: Some(reservation.effect_id),
                input: key.clone(),
                binding,
                messages,
            };
            service.journal.notice = Some(notice.clone());
            service.persist(self.0, deadline).await?;
            (notice, true)
        };
        drop(service);
        let receipt = if offer {
            control
                .offer_notice(&notice.binding, &notice.input, &notice.messages, deadline)
                .await?
        } else {
            control
                .acceptance(
                    &notice.binding.service,
                    &notice.binding.session_id,
                    &notice.input,
                    deadline,
                )
                .await?
        };
        match receipt.verify_notice(&notice.binding, &notice.input, &notice.messages)? {
            Read::Present { .. } => Ok(key),
            Read::Absent { .. } => Err(error(
                "Grapt notice acceptance",
                "original lookup is null; retain pending/no-replay",
            )),
            _ => Err(error(
                "Grapt notice acceptance",
                "original acceptance unreadable; retain pending/no-replay",
            )),
        }
    }
    pub async fn reconcile_grapt_notice(
        &self,
        work: &impl GraptWork,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some(managed) = work.grapt() else {
            return Ok(());
        };
        let slot = self
            .0
            .services()
            .get(work.project_id(), work.agent_id(), deadline)
            .await?
            .ok_or_else(|| error("Grapt notice readback", "original service absent"))?;
        let notice = lock_service(&slot, deadline).await?.journal.notice.clone();
        let Some(notice) = notice else {
            return Ok(());
        };
        let control = managed.current()?.control;
        let receipt = control
            .acceptance(
                &notice.binding.service,
                &notice.binding.session_id,
                &notice.input,
                deadline,
            )
            .await?;
        match receipt.verify_notice(&notice.binding, &notice.input, &notice.messages)? {
            Read::Present { .. } => Ok(()),
            _ => Err(error(
                "Grapt notice readback",
                "original input remains pending/no-replay; no replacement was offered",
            )),
        }
    }
    pub async fn retire_grapt_notice(
        &self,
        work: &impl GraptWork,
        notice: &se_types::NoticeId,
        deadline: &Deadline,
    ) -> Result<()> {
        if work.grapt().is_none() || work.mail_in_flight() {
            return Ok(());
        }
        let slot = self
            .0
            .services()
            .get(work.project_id(), work.agent_id(), deadline)
            .await?
            .ok_or_else(|| error("Grapt notice retirement", "original service absent"))?;
        let mut service = lock_service(&slot, deadline).await?;
        if !service
            .journal
            .notice
            .as_ref()
            .is_some_and(|value| value.input == input(notice))
        {
            return Err(error(
                "Grapt notice retirement",
                "original coordinates differ from captured delivery",
            ));
        }
        service.journal.notice = None;
        service.persist(self.0, deadline).await
    }
    /// Persist journal retirement for an already-settled notice effect while
    /// the host still retains `work.mail.flight` for retryability.
    pub async fn retire_settled_grapt_notice(
        &self,
        work: &impl GraptWork,
        notice: &se_types::NoticeId,
        deadline: &Deadline,
    ) -> Result<()> {
        if work.grapt().is_none() {
            return Ok(());
        }
        let slot = self
            .0
            .services()
            .get(work.project_id(), work.agent_id(), deadline)
            .await?
            .ok_or_else(|| error("Grapt notice retirement", "original service absent"))?;
        let mut service = lock_service(&slot, deadline).await?;
        service
            .retire_settled_notice(self.0, notice, deadline)
            .await
    }
}

impl Service {
    /// Persist journal retirement for an already-settled notice on this
    /// retained service. If a prior retirement cleared the in-memory notice
    /// before failing publication, a retry still reconciles and persists the
    /// retired journal state before returning `Ok`.
    pub async fn retire_settled_notice<H: HostPort>(
        &mut self,
        host: &H,
        notice: &se_types::NoticeId,
        deadline: &Deadline,
    ) -> Result<()> {
        match self.journal.notice.as_ref() {
            None => return self.persist(host, deadline).await,
            Some(value) if value.input == input(notice) => {}
            Some(_) => {
                return Err(error(
                    "Grapt notice retirement",
                    "original coordinates differ from captured delivery",
                ));
            }
        }
        self.journal.notice = None;
        self.persist(host, deadline).await
    }
}
