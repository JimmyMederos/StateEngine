//! Read actual capture/disposition facts; a written pipe is never delivery.
use super::*;
use se_store::{PositionPurpose, Role, StoredText};

impl LaunchCoordinator {
    pub(super) async fn reconcile_mail(
        &self,
        work: &mut owned::Work,
        target: &core::MailTarget,
        deadline: &Deadline,
    ) -> Result<()> {
        self.clear_settled_flight(work, target, deadline).await?;
        let Some(flight) = work.mail.flight.as_mut() else {
            return self.reconcile_captured_mail(work, target, deadline).await;
        };
        let evidence = flight.evidence.clone().ok_or_else(|| {
            scope::unreadable("mail transport outcome", "the retained write attempt is unproved; preserve pending mail and stop/relaunch the binding before another offer")
        })?;
        if !flight.observed {
            let req = core::ObserveOffer {
                target: target.clone(),
                effect: flight.reservation.effect_id,
                attempt: flight.attempt,
                evidence,
            };
            commit::step(
                &self.store,
                admission(target),
                deadline,
                move |k, cx| core::observe_offer(k, cx, req),
                core::observation_committed,
            )
            .await?;
            flight.observed = true;
        }
        // Preserve the attempted offer before an authenticated read can fail.
        if work.grapt.is_some() {
            self.grapt()
                .reconcile_grapt_notice(work.notice_work(), deadline)
                .await?;
        }
        self.reconcile_captured_mail(work, target, deadline).await
    }

    /// Captured canonical input can settle delivery even after cancellation.
    /// This reads committed capture only and never offers provider input.
    pub(super) async fn reconcile_captured_mail(
        &self,
        work: &mut owned::Work,
        target: &core::MailTarget,
        deadline: &Deadline,
    ) -> Result<()> {
        self.clear_settled_flight(work, target, deadline).await?;
        let mut captured_notice = None;
        if let Some(flight) = work.mail.flight.as_mut() {
            // Only a witnessed zero-byte failure permits a fresh attempt on a
            // later commit/retry wake. Uncertain acceptance retains this flight.
            if flight
                .evidence
                .as_ref()
                .is_some_and(|e| matches!(e.report, se_store::mail::OfferReport::Failed { .. }))
            {
                work.mail.flight = None;
                self.settle_mail(work, target, deadline).await?;
                return Ok(());
            }
            let (recipient, session) = (target.agent.clone(), target.session.clone());
            let (through, expected) = (flight.reservation.through.clone(), flight.text_sha256);
            let captured = self
                .store
                .read(admission(target), deadline, move |cx| {
                    let pos = cx
                        .read
                        .cursor_position(&through, PositionPurpose::Checked)
                        .map_err(|e| store_error(&e))?;
                    match cx
                        .read
                        .mail_input(recipient, session, pos, expected, Duration::from_secs(1))
                        .map_err(|e| store_error(&e))?
                    {
                        Read::Present { value } => match &value.body {
                            EventBody::SessionTurn {
                                role: Role::User,
                                text: StoredText::Present(text),
                                ..
                            } if <[u8; 32]>::from(Sha256::digest(text.as_bytes())) == expected => {
                                Ok(Some(value.header.event))
                            }
                            EventBody::SessionTurn {
                                text: StoredText::Erased { .. },
                                ..
                            } => Err(scope::unreadable(
                                "mail input capture",
                                "captured bytes were erased before correlation",
                            )),
                            _ => Ok(None),
                        },
                        Read::Absent { .. } => Ok(None),
                        Read::Unknown { what } => {
                            Err(scope::unreadable("mail input capture", &what))
                        }
                        Read::Unreadable { source, reason, .. } => {
                            Err(scope::unreadable(&source, &reason))
                        }
                    }
                })
                .await?;
            if let Some(event) = captured {
                self.confirm_captured(target, flight, &event, deadline)
                    .await?;
                let (more, mut ids, notice) = (
                    flight.reservation.more_pending,
                    flight.reservation.ids.clone(),
                    flight.reservation.notice_id.clone(),
                );
                work.mail.flight = None;
                captured_notice = Some(notice);
                work.mail.backlog = more;
                if more {
                    ids.retain(|id| !work.mail.seen.contains(id));
                    work.mail.seen.extend(ids);
                } else {
                    work.mail.seen.clear();
                }
            }
        }
        self.settle_mail(work, target, deadline).await?;
        if work.mail.flight.is_none()
            && work.grapt.is_some()
            && let Some(notice) = captured_notice
        {
            self.grapt()
                .retire_grapt_notice(work.notice_work(), &notice, deadline)
                .await?;
        }
        Ok(())
    }

    async fn confirm_captured(
        &self,
        target: &core::MailTarget,
        flight: &Flight,
        event: &se_types::EventId,
        deadline: &Deadline,
    ) -> Result<()> {
        let (expected, ids) = (flight.text_sha256, flight.reservation.ids.clone());
        let undelivered = self
            .store
            .read(admission(target), deadline, move |cx| {
                let mut out = Vec::new();
                for id in ids {
                    let msg = scope::require_present(
                        cx.read.message(id.clone()).map_err(|e| store_error(&e))?,
                        "reserved mail",
                        scope::COMMITTED_READ_RECOVERY,
                    )?;
                    if msg.delivered.is_none() {
                        out.push(id);
                    }
                }
                Ok(out)
            })
            .await?;
        let effect = flight.reservation.effect_id;
        let hex = se_types::hex_lower(effect.as_bytes());
        for message in undelivered {
            let req = core::InputAccepted {
                key: IdempotencyKey::new(format!("mail.delivered.{hex}.{}", message.as_str()))?,
                target: target.clone(),
                effect,
                message,
                evidence: event.clone(),
                accepted_text_sha256: expected,
            };
            commit::step(
                &self.store,
                admission(target),
                deadline,
                move |k, cx| core::confirm_delivery(k, cx, req),
                core::observation_committed,
            )
            .await?;
        }
        Ok(())
    }

    async fn settle_mail(
        &self,
        work: &mut owned::Work,
        target: &core::MailTarget,
        deadline: &Deadline,
    ) -> Result<()> {
        let recipient = target.agent.clone();
        let resolved = self
            .store
            .read(admission(target), deadline, move |cx| {
                let mut resolved = Vec::new();
                let mut after = None;
                for _ in 0..100 {
                    let mut page = budget();
                    page.page.after = after;
                    let notices = cx
                        .read
                        .mail_notices(recipient.clone(), page)
                        .map_err(|e| store_error(&e))?;
                    for record in notices.items() {
                        let original = record.original.as_deref().unwrap_or(&record.current);
                        let EventBody::EffectRequested {
                            effect,
                            intent: se_store::EffectIntent::MailNotice(notice),
                            ..
                        } = &original.body
                        else {
                            return Err(scope::unreadable(
                                "mail settlement",
                                "notice inventory differs from its immutable Bell intent",
                            ));
                        };
                        let mut evidence = Vec::new();
                        for message in &notice.ids {
                            match cx
                                .read
                                .mail_resolution(message.clone(), recipient.clone())
                                .map_err(|e| store_error(&e))?
                            {
                                Read::Present { value } => evidence.push(value.header.event),
                                Read::Absent { .. } => break,
                                Read::Unknown { what } => {
                                    return Err(scope::unreadable("mail disposition", &what));
                                }
                                Read::Unreadable { source, reason, .. } => {
                                    return Err(scope::unreadable(&source, &reason));
                                }
                            }
                        }
                        if evidence.len() == notice.ids.len() {
                            resolved.push((*effect, evidence));
                        }
                    }
                    let Some(next) = notices.next() else {
                        if !notices.window().complete() {
                            return Err(scope::unreadable(
                                "mail settlement inventory",
                                "bounded notice inventory is incomplete; preserve unresolved debt",
                            ));
                        }
                        return Ok(resolved);
                    };
                    after = Some(next.clone());
                }
                Err(scope::unreadable(
                    "mail settlement inventory",
                    "more than 10000 pending notices; settle the backlog before removing the project",
                ))
            })
            .await?;
        let mut step = Ok(());
        for (effect, evidence) in resolved {
            let req = core::SettleResolved {
                target: target.clone(),
                effect,
                evidence,
            };
            step = commit::step(
                &self.store,
                admission(target),
                deadline,
                move |k, cx| core::settle_resolved(k, cx, req),
                |_, cx, t, r| {
                    core::settlement_committed(cx, t, r).map(|v| Read::Present { value: v })
                },
            )
            .await
            .map(|_| ());
            if step.is_err() {
                break;
            }
        }
        self.clear_settled_flight(work, target, deadline).await?;
        step
    }

    /// Clear `work.mail.flight` directly when its effect is already settled,
    /// retiring any durable Grapt notice first so neither a retirement error
    /// nor a later pending-inventory failure can strand the notice.
    async fn clear_settled_flight(
        &self,
        work: &mut owned::Work,
        target: &core::MailTarget,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some((effect, notice)) = work
            .mail
            .flight
            .as_ref()
            .map(|f| (f.reservation.effect_id, f.reservation.notice_id.clone()))
        else {
            return Ok(());
        };
        if self
            .store
            .read(admission(target), deadline, move |cx| {
                let rec = scope::require_present(
                    cx.read.effect(effect).map_err(|e| store_error(&e))?,
                    "mail flight effect",
                    scope::COMMITTED_READ_RECOVERY,
                )?;
                Ok(matches!(rec.current.body, EventBody::EffectSettled { .. }))
            })
            .await?
        {
            if work.grapt.is_some() {
                self.grapt()
                    .retire_settled_grapt_notice(work.notice_work(), &notice, deadline)
                    .await?;
            }
            work.mail.flight = None;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "listener", target_os = "linux"))]
mod settlement_tests {
    //! The real coordinator's settlement over a real store, with no provider.
    use super::*;
    use crate::runtime::test_support as support;
    use se_core::ops::remove_commit;
    use support::*;

    /// Protects: a resolved notice backlog past one bounded page settles in
    /// full through the real settlement path with no new unread mail, so no
    /// notice debt survives for project removal to inherit.
    #[test]
    fn a_resolved_backlog_past_one_page_settles_without_new_mail() -> Check {
        const BACKLOG: usize = 120;
        let f = Fixture::new()?;
        seed(&f)?;
        let session = support::session::session()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(4)
            .build()?;
        let result: Check = rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let execution = host.execution_context();
            let target = mail_target(&f, &session)?;
            resolved_notice_backlog(&f, &target, BACKLOG, &execution.writer, &execution.reader)
                .await?;
            let coordinator =
                LaunchCoordinator::open(&host, coordinator_options()?, &bound()?).await?;
            let metadata = owned::LifecycleMetadata {
                project: se_types::Named {
                    id: f.project.clone(),
                    name: "Fixture project".into(),
                },
                agent: se_types::Named {
                    id: f.a.clone(),
                    name: "Fixture agent".into(),
                },
                owner: f.owner.clone(),
                session: session.clone(),
                lifecycle: se_types::LifecycleId::from_parts(1_700_000_000_000, [3; 10])?,
                request: "settlement-fixture".parse()?,
                conversation: se_types::Read::Absent {
                    checked: "fixture".into(),
                },
                model: None,
                provider: se_store::Provider::Claude,
                capture: true,
                attended: false,
                ephemeral_one_shot: false,
            };
            let mut work = owned::Work::recovered(metadata, admission(&target));
            // The unpaginated reader stopped at the first page and refused the
            // rest, so this is the debt removal would have had to inherit.
            let before = pending_debt(&coordinator, &target, &bound()?).await?;
            assert!(
                before.len() >= BACKLOG,
                "the seeded backlog was not removal debt: {}",
                before.len()
            );
            coordinator
                .settle_mail(&mut work, &target, &bound()?)
                .await?;
            let after = pending_debt(&coordinator, &target, &bound()?).await?;
            assert!(
                after.is_empty(),
                "settled notices are still debt: {}",
                after.len()
            );
            drop(coordinator);
            drop(execution);
            release_host(&f, host).await
        });
        result?;
        Ok(())
    }

    async fn pending_debt(
        coordinator: &LaunchCoordinator,
        target: &core::MailTarget,
        deadline: &Deadline,
    ) -> Result<Vec<se_store::ProjectionRecord>> {
        coordinator
            .store
            .read(admission(target), deadline, remove_commit::pending_effects)
            .await
    }
}
