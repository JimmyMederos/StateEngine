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
    /// Stored events were passed that this stream does not carry.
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
        if !had_frames && outcome.next.seq > self.position.seq {
            // A full queue already holds something newer to report.
            let _ = self
                .tx
                .try_send(ProducerEvent::Advance(outcome.safe_cursor));
        }
        self.position = outcome.next;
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
        self.position.live = Some(batch.head);
        Ok(ControlFlow::Continue(()))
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
