//! Ending a read whose caller left. The host learns that a client went away
//! on another thread than the one that reads for it, so the wish to stop is
//! a flag every [`super::Budget`] started for that read looks at.
use std::{
    cell::RefCell,
    sync::{Arc, atomic::AtomicBool},
};

thread_local! {
    static STOP: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Run `read` so that what it asks of the index ends soon after `stop` is
/// set, as it would at its own deadline.
pub fn stoppable<T>(stop: Arc<AtomicBool>, read: impl FnOnce() -> T) -> T {
    struct Before(Option<Arc<AtomicBool>>);
    impl Drop for Before {
        fn drop(&mut self) {
            STOP.set(self.0.take());
        }
    }
    let _before = Before(STOP.replace(Some(stop)));
    read()
}

/// The flag of the read this thread is making.
pub(super) fn current() -> Option<Arc<AtomicBool>> {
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
        stoppable(Arc::clone(&left), || {
            let budget = Budget::start(far);
            assert!(!budget.expired());
            left.store(true, Ordering::Release);
            assert!(budget.expired());
        });
        assert!(!Budget::start(far).expired());
    }
}
