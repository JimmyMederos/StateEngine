//! Ending a read whose caller left. The host learns that a client went away
//! on another thread than the one that reads for it, so the wish to stop is
//! a flag every [`super::Budget`] started for that read looks at.
use std::{
    cell::RefCell,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

thread_local! {
    static STOP: RefCell<Option<(Arc<AtomicBool>, Instant)>> = const { RefCell::new(None) };
}

/// Run `read` so that what it asks of the index ends soon after `stop` is
/// set, as it would at its own deadline. The caller waits until `until`.
pub fn stoppable<T>(stop: Arc<AtomicBool>, until: Instant, read: impl FnOnce() -> T) -> T {
    struct Before(Option<(Arc<AtomicBool>, Instant)>);
    impl Drop for Before {
        fn drop(&mut self) {
            STOP.set(self.0.take());
        }
    }
    let _before = Before(STOP.replace(Some((stop, until))));
    read()
}

/// Who waits for the read this thread is making, when that is known.
pub(crate) fn current() -> Option<(Arc<AtomicBool>, Instant)> {
    STOP.with_borrow(Clone::clone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::Budget;
    use std::{sync::atomic::Ordering, time::Duration};

    #[test]
    fn a_budget_ends_when_its_caller_leaves_and_no_other_does() {
        let left = Arc::new(AtomicBool::new(false));
        let far = Duration::from_secs(3_600);
        stoppable(Arc::clone(&left), Instant::now() + far, || {
            let budget = Budget::start(far);
            assert!(!budget.expired());
            left.store(true, Ordering::Release);
            assert!(budget.expired());
        });
        assert!(!Budget::start(far).expired());
    }
}
