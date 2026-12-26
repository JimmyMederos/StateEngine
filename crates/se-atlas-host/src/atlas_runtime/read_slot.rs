//! One background slot for optional reads a caller must not wait on past a
//! deadline. The caller stops waiting at the deadline; a late read finishes
//! on its own thread and frees the slot, so at most one is ever outstanding.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// How often a waiting read looks whether the slot is free.
const POLL: Duration = Duration::from_millis(5);

/// What a bounded read gave its caller.
#[derive(Debug)]
pub enum Bounded<T> {
    Done(T),
    /// The deadline passed first; the read finishes in the background.
    Late,
    /// An earlier late read still holds the slot.
    Busy,
    /// The read thread could not start, or stopped without an answer.
    Failed(String),
}

#[derive(Default)]
pub struct ReadSlot {
    busy: Arc<AtomicBool>,
    waiting: Arc<AtomicBool>,
}

/// Frees the slot when the read ends, even by unwinding.
struct Release(Arc<AtomicBool>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl ReadSlot {
    pub fn within<T: Send + 'static>(
        &self,
        deadline: Instant,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Bounded<T> {
        if self.busy.swap(true, Ordering::AcqRel) {
            return Bounded::Busy;
        }
        self.run(deadline, read)
    }

    /// The same, but a read that finds the slot taken waits for it as long
    /// as its deadline allows. Only one waits, as it keeps its caller's
    /// thread; any further one is told so at once.
    pub fn queued<T: Send + 'static>(
        &self,
        deadline: Instant,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Bounded<T> {
        if self.busy.swap(true, Ordering::AcqRel) {
            if self.waiting.swap(true, Ordering::AcqRel) {
                return Bounded::Busy;
            }
            let _waiting = Release(Arc::clone(&self.waiting));
            while self.busy.swap(true, Ordering::AcqRel) {
                if Instant::now() >= deadline {
                    return Bounded::Busy;
                }
                thread::sleep(POLL);
            }
        }
        self.run(deadline, read)
    }

    /// Run `read` on the slot the caller has just taken.
    fn run<T: Send + 'static>(
        &self,
        deadline: Instant,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Bounded<T> {
        let release = Release(Arc::clone(&self.busy));
        let (send, receive) = mpsc::sync_channel(1);
        let spawned = thread::Builder::new()
            .name("se-atlas-bounded-read".into())
            .spawn(move || {
                let value = read();
                // Free the slot before answering, so a caller that got this
                // answer never finds its own read still holding it.
                drop(release);
                // The caller may have stopped waiting; a late answer is dropped.
                let _ = send.send(value);
            });
        if let Err(error) = spawned {
            return Bounded::Failed(format!("the read thread did not start: {error}"));
        }
        match receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(value) => Bounded::Done(value),
            Err(mpsc::RecvTimeoutError::Timeout) => Bounded::Late,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Bounded::Failed("the read thread stopped without an answer".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Many agents that come back at once must not keep every thread of the
    /// host: one reads, one waits its turn, the rest go on without.
    #[test]
    fn one_read_waits_for_the_slot_and_a_further_one_does_not() {
        let slot = Arc::new(ReadSlot::default());
        let deadline = Instant::now() + Duration::from_secs(20);
        let (go, held) = mpsc::channel::<()>();
        let queue = |read: Box<dyn FnOnce() -> u8 + Send>| {
            let slot = Arc::clone(&slot);
            thread::spawn(move || slot.queued(deadline, read))
        };
        let until = |flag: &AtomicBool| {
            while !flag.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(POLL);
            }
        };
        let first = queue(Box::new(move || held.recv().map_or(0, |()| 1)));
        until(&slot.busy);
        let second = queue(Box::new(|| 2));
        until(&slot.waiting);
        assert!(matches!(slot.queued(deadline, || 3), Bounded::Busy));
        assert!(go.send(()).is_ok());
        assert!(matches!(first.join(), Ok(Bounded::Done(1))));
        assert!(matches!(second.join(), Ok(Bounded::Done(2))));
        assert!(matches!(slot.queued(deadline, || 4), Bounded::Done(4)));
    }
}
