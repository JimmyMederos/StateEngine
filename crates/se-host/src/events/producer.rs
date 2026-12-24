//! Reads one subscriber's stored and live events in order and queues them. The
//! bounded queue holds it back, so a slow reader costs no memory.
use super::{
    ControlFrame, SubscribeFrame,
    admit::AdmittedSubscribe,
    cursor::{self, Position},
    scan,
    stream::{is_cancelled, revoked_error, wait_for_cancel},
};
use crate::{client::lease::Deadline, http::mail::SubscriptionSignal, runtime::HostedRouter};
use se_store::StoreInfo;
use se_types::{Result, SeError};
use std::{ops::ControlFlow, sync::Arc};
use tokio::sync::{mpsc, oneshot, watch};

pub(super) enum ProducerEvent {
    /// A frame, and the cursor a reader has reached once it has it.
    Frame(SubscribeFrame, String),
    /// Events were passed that this stream does not carry.
    Advance(String),
}

/// What tells a producer that there may be something to read.
pub(super) struct Wakes {
    commits: watch::Receiver<u64>,
    /// Absent on a stream without live kinds.
    live: Option<watch::Receiver<u64>>,
}

impl Wakes {
    pub(super) fn subscribe(router: &HostedRouter, sub: &AdmittedSubscribe) -> Self {
        let mut commits = router.execution.mail_waits.commits.subscribe();
        commits.borrow_and_update();
        Self {
            commits,
            live: sub.wants_live().then(|| router.execution.live.subscribe()),
        }
    }
}

/// A live feed that is not subscribed to, or has closed, never wakes.
async fn live_changed(live: &mut Option<watch::Receiver<u64>>) {
    if let Some(receiver) = live
        && receiver.changed().await.is_ok()
    {
        return;
    }
    std::future::pending().await
}

pub(super) struct Producer {
    pub(super) router: HostedRouter,
    pub(super) sub: Arc<AdmittedSubscribe>,
    pub(super) info: StoreInfo,
    pub(super) position: Position,
    pub(super) live_expired: bool,
    /// The queue was full when the stream passed events it does not carry, so
    /// its reader still has to learn how far it came.
    pub(super) advance_owed: bool,
    pub(super) max_scan_items: usize,
    pub(super) cancel_signal: Option<Arc<SubscriptionSignal>>,
    pub(super) shutdown: watch::Receiver<Option<Deadline>>,
    pub(super) stop_rx: oneshot::Receiver<()>,
    pub(super) tx: mpsc::Sender<ProducerEvent>,
}

impl Producer {
    /// Produce until the stream ends; `fatal` carries the reason to its reader.
    pub(super) async fn run(mut self, wakes: Wakes, fatal: oneshot::Sender<SeError>) {
        if let Err(error) = self.produce(wakes).await {
            // A reader that is gone needs no reason.
            let _ = fatal.send(error);
        }
    }

    async fn produce(&mut self, mut wakes: Wakes) -> Result<()> {
        let mut stored = self.sub.after_cursor.is_some();
        loop {
            if is_cancelled(&self.cancel_signal) {
                return Err(revoked_error());
            }
            if stored {
                wakes.commits.borrow_and_update();
                match self.stored_batch().await? {
                    ControlFlow::Continue(has_more) => stored = has_more,
                    ControlFlow::Break(()) => return Ok(()),
                }
            }
            if let Some(live) = &mut wakes.live {
                live.borrow_and_update();
                if self.live_batch().await?.is_break() {
                    return Ok(());
                }
            }
            if stored {
                continue;
            }
            tokio::select! {
                biased;
                _ = &mut self.stop_rx => return Ok(()),
                _ = self.shutdown.changed() => return Ok(()),
                () = wait_for_cancel(&self.cancel_signal) => return Err(revoked_error()),
                changed = wakes.commits.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    stored = true;
                }
                () = live_changed(&mut wakes.live) => {}
                room = self.tx.reserve(), if self.advance_owed => {
                    let Ok(room) = room else { return Ok(()) };
                    room.send(ProducerEvent::Advance(self.cursor()?));
                    self.advance_owed = false;
                }
            }
        }
    }

    /// Queue the next stored events; says whether more are waiting.
    async fn stored_batch(&mut self) -> Result<ControlFlow<(), bool>> {
        let outcome = scan::scan_events(
            &self.router,
            Arc::clone(&self.sub),
            self.position,
            self.max_scan_items,
        )
        .await?;
        let had_frames = !outcome.frames.is_empty();
        for frame in outcome.frames {
            let cursor = frame.cursor.clone();
            if self
                .send(SubscribeFrame::Event(frame), cursor)
                .await?
                .is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        let passed = !had_frames && outcome.next.seq > self.position.seq;
        self.position = outcome.next;
        if passed {
            self.advance()?;
        }
        Ok(ControlFlow::Continue(outcome.has_more))
    }

    /// Queue what the live feed has after this stream's position.
    async fn live_batch(&mut self) -> Result<ControlFlow<()>> {
        let Some(position) = self.position.live else {
            return Ok(ControlFlow::Continue(()));
        };
        let batch = self.router.execution.live.after(position, &self.sub);
        if !batch.frames.is_empty() {
            // Stored events are read under a fresh check of this session; so
            // are these.
            scan::verify_live_authority(&self.router, &self.sub).await?;
        }
        if std::mem::take(&mut self.live_expired) || batch.lost {
            let first = batch.frames.first().map(|(position, _)| *position);
            self.position.live = Some(first.map_or(batch.head, |first| first.saturating_sub(1)));
            let head_cursor = self.cursor()?;
            let gap = ControlFrame::LiveGap {
                head_cursor: head_cursor.clone(),
            };
            if self
                .send(SubscribeFrame::Control(gap), head_cursor)
                .await?
                .is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        for (position, mut frame) in batch.frames {
            self.position.live = Some(position);
            let cursor = self.cursor()?;
            frame.cursor.clone_from(&cursor);
            if self
                .send(SubscribeFrame::Event(frame), cursor)
                .await?
                .is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        // Past the last frame, only changes this stream does not carry are left.
        if self.position.live != Some(batch.head) {
            self.position.live = Some(batch.head);
            self.advance()?;
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Tell the reader how far the stream came past events it does not carry,
    /// so that its heartbeats never name a position the live feed has dropped.
    fn advance(&mut self) -> Result<()> {
        let sent = self.tx.try_send(ProducerEvent::Advance(self.cursor()?));
        // A closed queue has no reader left to tell.
        self.advance_owed = matches!(sent, Err(mpsc::error::TrySendError::Full(_)));
        Ok(())
    }

    fn cursor(&self) -> Result<String> {
        cursor::encode(&self.info, self.router.execution.generation, self.position)
    }

    /// Queue one frame, or stop once nobody reads the stream any more.
    async fn send(&mut self, frame: SubscribeFrame, cursor: String) -> Result<ControlFlow<()>> {
        tokio::select! {
            biased;
            _ = &mut self.stop_rx => Ok(ControlFlow::Break(())),
            _ = self.shutdown.changed() => Ok(ControlFlow::Break(())),
            () = wait_for_cancel(&self.cancel_signal) => Err(revoked_error()),
            sent = self.tx.send(ProducerEvent::Frame(frame, cursor)) => Ok(match sent {
                Ok(()) => ControlFlow::Continue(()),
                Err(_) => ControlFlow::Break(()),
            }),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        events::{
            EventStreamKind,
            admit::SubscribePrincipal,
            live::{LiveChange, RETAINED},
        },
        runtime::test_support::*,
    };

    /// Protects: a reader too slow to be told at once how far the stream came
    /// past changes it does not carry is told as soon as its queue has room.
    #[test]
    fn a_full_queue_still_learns_of_the_changes_it_passed() -> Check {
        let f = Fixture::new()?;
        seed(&f)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let host = prepared_host(&f, &rt).await?;
            let router = host.router()?;
            let sub = Arc::new(AdmittedSubscribe {
                principal: SubscribePrincipal::Owner {
                    human: f.owner.clone(),
                },
                project_filter: Some(f.project.clone()),
                agent_filter: Some(f.b.clone()),
                after_cursor: None,
                filter: Some(vec![EventStreamKind::AgentChanged]),
                max_batch_bytes: 65536,
            });
            let start = scan::resolve_start_cursor(&router, &sub).await?;
            let info = start.info.clone();
            let (tx, mut queue) = mpsc::channel(1);
            tx.try_send(ProducerEvent::Advance("earlier".into()))
                .map_err(|_| "the fixture queue was full")?;
            let (stop, stop_rx) = oneshot::channel();
            let (_shutdown, shutdown) = watch::channel(None);
            let wakes = Wakes::subscribe(&router, &sub);
            let producer = Producer {
                router: router.clone(),
                sub,
                info: start.info,
                position: start.position,
                live_expired: false,
                advance_owed: false,
                max_scan_items: 1,
                cancel_signal: None,
                shutdown,
                stop_rx,
                tx,
            };
            let (fatal, _failure) = oneshot::channel();
            let running = tokio::spawn(producer.run(wakes, fatal));
            let passed = RETAINED + 1;
            for _ in 0..passed {
                router.execution.live.publish(LiveChange::SeatActivity {
                    project: f.project.clone(),
                    agent: f.a.clone(),
                    session: session::session()?,
                    state: "busy",
                });
                // The stream keeps up with the feed, whatever its reader does.
                tokio::task::yield_now().await;
            }
            queue.recv().await.ok_or("the producer ended")?;
            let told = tokio::time::timeout(std::time::Duration::from_secs(5), queue.recv());
            let Some(ProducerEvent::Advance(cursor)) = told.await? else {
                return Err("the reader was not told how far the stream came".into());
            };
            let generation = router.execution.generation;
            let resumed = cursor::decode_and_verify(&cursor, &info, generation)?;
            assert_eq!(resumed.position.live, Some(passed as u64));
            let _ended = stop.send(());
            running.await?;
            drop(router);
            release_host(&f, host).await
        })
    }
}
