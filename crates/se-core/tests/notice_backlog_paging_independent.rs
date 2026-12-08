//! Regression test: an unread-mail backlog that outgrew the
//! bounded notice page must still reserve, settle and drain. The old reader
//! demanded one complete 100-item page and failed every reservation above
//! it; the paginated reader plus the 63-settlements-per-batch cap must keep
//! every atomic batch inside the store's 1..64 event ceiling and shrink the
//! whole backlog to zero.
//!
//! Seeding route: a reserved message is delivered while it stays unread.
//! `apply/mail.rs` refuses a second reservation only while an earlier notice
//! still holds an *undelivered* message, so delivered-unread mail lets the
//! backlog grow; because the messages stay unread, `build_notice` never folds
//! those notices early either.
#![cfg(any(target_os = "linux", windows))]
use se_core::{
    commit::{Cx, OpStep},
    dispatch::{CallFacts, Kernel},
    ops::mail::*,
};
use se_store::{mail::MailSnapshot, *};
use se_types::{EventId, MessageId};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[allow(
    dead_code,
    reason = "This judge only needs the host epoch clock from the shared fixture."
)]
#[path = "../../se-store/tests/support/host_fixture.rs"]
mod native_host;
use native_host::{DRAIN_DEADLINE, epoch, host, options, wait, wait_drained};
#[path = "../../se-store/tests/support/capture_fixture.rs"]
#[allow(
    dead_code,
    reason = "Shared session fixture also serves capture judges."
)]
mod capture_fixture;
use capture_fixture::{activated, prepared, record, session};

/// The store admits 1..64 events per atomic batch; the planner must not exceed it.
const BATCH_CAP: usize = 64;
fn kernel() -> Result<Kernel, Box<dyn std::error::Error>> {
    Ok(Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: 1_700_000_000_000_000,
        door: Door::Cli,
    })?)
}

/// A real recipient store whose unsettled notice backlog is seeded, reserved,
/// settled and drained through the public mail planner.
struct Backlog<'a> {
    f: &'a Fixture,
    owner: SqliteWriter,
    writer: SqliteClient,
    reader: SqliteReader,
    scope: ReadScope,
    target: MailTarget,
    batches: usize,
}

impl<'a> Backlog<'a> {
    fn new(f: &'a Fixture) -> Result<Self, Box<dyn std::error::Error>> {
        let (runtime, lease) = host(f)?;
        let owner = runtime.start_writer(options(256)?, lease)?;
        let writer = owner.client();
        let reader = present(SqliteFactory::open_reader(&f.options)?)?;
        let sid = session()?;
        let activation = f.batch(
            f.owner_project(),
            Some(request(&format!("backlog-activation-{}", serial()))?),
            vec![prepared(f, &sid, &f.a), activated(&sid)?],
        )?;
        wait(writer.submit(activation)?)??;
        let mut scope = f.self_scope(&f.a);
        scope.admission.session = Some(sid.clone());
        Ok(Self {
            f,
            owner,
            writer,
            reader,
            scope,
            target: MailTarget {
                project: f.project.clone(),
                agent: f.a.clone(),
                session: sid,
                epoch: epoch()?,
                generation: 1,
                fingerprint: [7; 32],
            },
            batches: 0,
        })
    }

    /// Every batch this judge submits, whatever produced it, obeys the cap.
    fn submit(&mut self, batch: AtomicBatch) -> Result<CommitReceipt, Box<dyn std::error::Error>> {
        assert!(
            !batch.events.is_empty() && batch.events.len() <= BATCH_CAP,
            "atomic batch carries {} events; the store admits 1..{BATCH_CAP}",
            batch.events.len()
        );
        self.batches += 1;
        Ok(wait(self.writer.submit(batch)?)??)
    }

    /// Plan one bounded reservation, commit it and read it back.
    fn reserve(&mut self, key: &str) -> Result<(Reservation, usize), Box<dyn std::error::Error>> {
        let kernel = kernel()?;
        let step = {
            let mut read = self.reader.snapshot(self.scope.clone())?;
            reserve_notice_bounded(
                &kernel,
                &mut Cx {
                    read: &mut read,
                    admission: &self.scope.admission,
                },
                ReserveNotice {
                    target: self.target.clone(),
                    key: request(key)?.key,
                    notice_id: record()?,
                    effect_id: record()?,
                },
                32,
            )?
        };
        let OpStep::Commit { batch, then } = step else {
            return Err("reservation did not plan an atomic batch".into());
        };
        let size = batch.events.len();
        let receipt = self.submit(batch)?;
        let mut read = self.reader.snapshot(self.scope.clone())?;
        let reservation = committed(
            &kernel,
            &mut Cx {
                read: &mut read,
                admission: &self.scope.admission,
            },
            then,
            receipt,
        )?;
        Ok((reservation, size))
    }

    /// One backlog round: send a message, reserve it as its own notice and
    /// deliver it while unread, leaving one more unsettled notice behind.
    fn seed_round(&mut self, index: usize) -> Result<MessageId, Box<dyn std::error::Error>> {
        let message = message()?;
        let sent = self.send(&message, &format!("backlog-send-{index}"))?;
        let (reservation, size) = self.reserve(&format!("backlog-reserve-{index}"))?;
        assert_eq!(
            reservation.ids,
            vec![message.clone()],
            "round {index} reserved the wrong mail"
        );
        assert!(
            !reservation.more_pending,
            "round {index} reported surplus work"
        );
        assert!(size <= BATCH_CAP, "round {index} batch of {size}");
        self.deliver(&message, sent)?;
        Ok(message)
    }

    /// Owner task mail: the store exempts owner-authored mail from the
    /// per-pair agent send rate cap, so the judge seeds its backlog like a
    /// busy project's real owner mail instead of rotating senders.
    fn send(
        &mut self,
        message: &MessageId,
        key: &str,
    ) -> Result<EventId, Box<dyn std::error::Error>> {
        let receipt = self.submit(self.f.send(
            Actor::Human(self.f.owner.clone()),
            Actor::Agent(self.f.a.clone()),
            message.clone(),
            "unread backlog message",
            key,
        )?)?;
        Ok(receipt.primary_event)
    }

    fn deliver(&mut self, message: &MessageId, evidence: EventId) -> Check {
        let batch = self.f.batch(
            self.f.admission(
                Scope::Project(self.f.project.clone()),
                Actor::Agent(self.f.a.clone()),
            ),
            None,
            vec![EventBody::MessageDelivered {
                message: message.clone(),
                recipient: Actor::Agent(self.f.a.clone()),
                evidence,
            }],
        )?;
        self.submit(batch)?;
        Ok(())
    }

    /// The recipient reads its whole backlog in store-sized batches.
    fn read_all(&mut self, messages: &[MessageId]) -> Check {
        for chunk in messages.chunks(BATCH_CAP) {
            let bodies = chunk
                .iter()
                .map(|message| EventBody::MessageRead {
                    message: message.clone(),
                    recipient: Actor::Agent(self.f.a.clone()),
                })
                .collect();
            let batch = self.f.batch(
                self.f.admission(
                    Scope::Project(self.f.project.clone()),
                    Actor::Agent(self.f.a.clone()),
                ),
                None,
                bodies,
            )?;
            self.submit(batch)?;
        }
        Ok(())
    }

    /// A lone recipient read whose committed event settles the last notice.
    fn read_one(&mut self, message: &MessageId) -> Result<EventId, Box<dyn std::error::Error>> {
        let batch = self.f.batch(
            self.f.admission(
                Scope::Project(self.f.project.clone()),
                Actor::Agent(self.f.a.clone()),
            ),
            None,
            vec![EventBody::MessageRead {
                message: message.clone(),
                recipient: Actor::Agent(self.f.a.clone()),
            }],
        )?;
        Ok(self.submit(batch)?.primary_event)
    }

    /// The unsettled notice backlog, counted across bounded pages.
    fn notice_count(&mut self) -> Result<usize, Box<dyn std::error::Error>> {
        let mut count = 0;
        let mut after = None;
        for _ in 0..64 {
            let page = {
                let mut read = self.reader.snapshot(self.scope.clone())?;
                read.mail_notices(self.f.a.clone(), budget(100, 262_144, after.clone())?)?
            };
            count += page.items().len();
            after = page.next().cloned();
            if after.is_none() {
                return Ok(count);
            }
        }
        Err("notice backlog exceeded bounded pagination".into())
    }

    /// Witness-settle the live notice from its committed read marker.
    fn settle_last(
        &mut self,
        effect: RecordId,
        evidence: EventId,
    ) -> Result<Settlement, Box<dyn std::error::Error>> {
        let kernel = kernel()?;
        let step = {
            let mut read = self.reader.snapshot(self.scope.clone())?;
            settle_resolved(
                &kernel,
                &mut Cx {
                    read: &mut read,
                    admission: &self.scope.admission,
                },
                SettleResolved {
                    target: self.target.clone(),
                    effect,
                    evidence: vec![evidence],
                },
            )?
        };
        let OpStep::Commit { batch, then } = step else {
            return Err("resolved notice did not plan a settlement".into());
        };
        let receipt = self.submit(batch)?;
        let mut read = self.reader.snapshot(self.scope.clone())?;
        Ok(settlement_committed(
            &mut Cx {
                read: &mut read,
                admission: &self.scope.admission,
            },
            then,
            receipt,
        )?)
    }

    fn finish(self) -> Check {
        let Self { owner, .. } = self;
        drop(wait_drained(owner.drain(DRAIN_DEADLINE))??);
        Ok(())
    }
}

/// At 105 notices: the backlog outgrows the single 100-item page
/// the old reader demanded, so reservation must page past it, keep every
/// atomic batch inside the 1..64 event ceiling and settle the whole backlog.
#[test]
fn notice_backlog_beyond_one_page_pages_and_settles_within_the_cap() -> Check {
    let f = Fixture::new()?;
    let mut backlog = Backlog::new(&f)?;
    let mut messages = Vec::new();
    for index in 0..105 {
        messages.push(backlog.seed_round(index)?);
    }
    {
        let mut read = backlog.reader.snapshot(backlog.scope.clone())?;
        let page = read.mail_notices(f.a.clone(), budget(100, 262_144, None)?)?;
        assert_eq!(page.items().len(), 100, "the first bounded notice page");
        assert!(
            page.next().is_some(),
            "105 unsettled notices must span more than one page"
        );
    }
    // Resolve every reserved message; notices settle only inside a reservation.
    backlog.read_all(&messages)?;
    // The first drain reservation folds 63 notices plus its own: exactly the cap.
    let first = message()?;
    let first_sent = backlog.send(&first, "backlog-drain-send-0")?;
    let (drained, size) = backlog.reserve("backlog-drain-0")?;
    assert_eq!(
        size, BATCH_CAP,
        "the capped drain batch sits at the store ceiling"
    );
    assert!(
        drained.more_pending,
        "the first drain must report surplus backlog"
    );
    // The second drain folds everything the cap left behind in one batch.
    backlog.deliver(&first, first_sent)?;
    backlog.read_one(&first)?;
    let second = message()?;
    backlog.send(&second, "backlog-drain-send-1")?;
    let (drained_rest, size) = backlog.reserve("backlog-drain-1")?;
    assert_eq!(size, 44, "the remaining 43 notices fold in one batch");
    assert!(
        !drained_rest.more_pending,
        "the last drain reports no surplus"
    );
    // The live notice witness-settles from its committed read marker.
    let evidence = backlog.read_one(&second)?;
    let settlement = backlog.settle_last(drained_rest.effect_id, evidence)?;
    assert_eq!(
        settlement.effect, drained_rest.effect_id,
        "the settlement settled the wrong notice"
    );
    assert_eq!(backlog.notice_count()?, 0, "the whole backlog must settle");
    assert!(backlog.batches > 0, "no batch was ever submitted");
    backlog.finish()?;
    Ok(())
}

/// Across repeated capped drain rounds: 135 unsettled notices span
/// two bounded pages, more than one reservation round can fold. Every
/// reservation must stay safe, keep its batch inside the cap, shrink the
/// backlog monotonically on every call and settle the whole backlog to zero.
#[test]
fn notice_backlog_drains_monotonically_across_capped_rounds() -> Check {
    const BACKLOG: usize = 135;
    let f = Fixture::new()?;
    let mut backlog = Backlog::new(&f)?;
    let mut messages = Vec::with_capacity(BACKLOG);
    for index in 0..BACKLOG {
        messages.push(backlog.seed_round(index)?);
    }
    {
        let mut read = backlog.reader.snapshot(backlog.scope.clone())?;
        let page = read.mail_notices(f.a.clone(), budget(100, 262_144, None)?)?;
        assert_eq!(page.items().len(), 100, "the first bounded notice page");
        assert!(
            page.next().is_some(),
            "a 135-notice backlog spans more than one bounded page"
        );
    }
    backlog.read_all(&messages)?;
    // Drain: every reservation folds up to the per-batch cap of resolved
    // notices; the backlog must shrink on every single call.
    let mut live: Option<(MessageId, EventId)> = None;
    let mut previous = BACKLOG;
    let mut rounds = 0;
    loop {
        if let Some((resolved, resolved_sent)) = live.take() {
            backlog.deliver(&resolved, resolved_sent)?;
            backlog.read_one(&resolved)?;
        }
        let message = message()?;
        let sent = backlog.send(&message, &format!("backlog-drain-send-{rounds}"))?;
        let (reservation, size) = backlog.reserve(&format!("backlog-drain-{rounds}"))?;
        assert!(size <= BATCH_CAP, "round {rounds} batch of {size}");
        if rounds == 0 {
            assert_eq!(size, BATCH_CAP, "the first capped drain batch");
            assert!(
                reservation.more_pending,
                "the first drain must report surplus backlog"
            );
        }
        let now = backlog.notice_count()?;
        assert!(
            now < previous,
            "round {rounds}: the backlog grew from {previous} to {now}"
        );
        previous = now;
        rounds += 1;
        if now == 1 {
            // Only this round's live reservation remains unsettled.
            let evidence = backlog.read_one(&message)?;
            let settlement = backlog.settle_last(reservation.effect_id, evidence)?;
            assert_eq!(
                settlement.effect, reservation.effect_id,
                "the settlement settled the wrong notice"
            );
            break;
        }
        live = Some((message, sent));
    }
    assert_eq!(backlog.notice_count()?, 0, "the whole backlog must settle");
    backlog.finish()?;
    Ok(())
}
