//! Doing the parts of one answer on a few threads.
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

/// Threads that read files for one answer at most.
pub(super) const FILE_READERS: usize = 16;

/// What `work` makes of each item, in the items' order, on up to `most`
/// threads: one more for every `share` items. Items are begun in order, so
/// what a deadline inside `work` leaves out is the end of the list. `None`
/// for one whose thread died.
pub fn in_order<T: Sync, R: Send>(
    items: &[T],
    most: usize,
    share: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<Option<R>> {
    let threads = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(most)
        .min(items.len().div_ceil(share.max(1)));
    let next = AtomicUsize::new(0);
    let some = || {
        let mut done = Vec::new();
        loop {
            let at = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(at) else {
                return done;
            };
            done.push((at, work(item)));
        }
    };
    let parts: Vec<Vec<(usize, R)>> = match threads {
        0 | 1 => vec![some()],
        _ => thread::scope(|scope| {
            let running: Vec<_> = (0..threads).map(|_| scope.spawn(some)).collect();
            running
                .into_iter()
                .map(|thread| thread.join().unwrap_or_default())
                .collect()
        }),
    };
    let mut out: Vec<Option<R>> = items.iter().map(|_| None).collect();
    for (at, made) in parts.into_iter().flatten() {
        if let Some(slot) = out.get_mut(at) {
            *slot = Some(made);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_keep_the_order_of_their_items() {
        for (count, most, share) in [(0, 8, 4), (1, 8, 4), (7, 0, 0), (500, 8, 8), (500, 1, 8)] {
            let items: Vec<usize> = (0..count).collect();
            let doubled = in_order(&items, most, share, |item| item * 2);
            let expected: Vec<_> = items.iter().map(|item| Some(item * 2)).collect();
            assert_eq!(
                doubled, expected,
                "{count} items, {most} threads, {share} on each"
            );
        }
    }

    #[test]
    fn an_item_whose_thread_died_is_told_from_one_that_was_done() {
        // On one processor the caller's own thread does the work.
        if thread::available_parallelism().map_or(1, usize::from) < 2 {
            return;
        }
        let done = in_order(&[0, 1, 2, 3], 2, 2, |item| {
            assert_ne!(*item, 3, "an item no thread survives");
            *item
        });
        assert_eq!(done.len(), 4);
        assert_eq!(done[3], None);
        assert!(
            done.iter()
                .zip(0..)
                .all(|(got, at)| got.is_none_or(|got| got == at))
        );
    }
}
