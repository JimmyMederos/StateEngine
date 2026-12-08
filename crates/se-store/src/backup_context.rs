use crate::{error::*, *};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
pub(crate) const MAX_WAL_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) struct State {
    pub store: StoreId,
    pub incarnation: u64,
    pub generation: u64,
    pub path: PathBuf,
    pub slots: crate::read_slots::ReadSlots,
    pub pending: AtomicBool,
    pub pinned: AtomicBool,
    pub abort: AtomicBool,
}
/// A backup's reservation; it owns the pending slot unless a held fence lent it.
pub(crate) struct Pin(BackupContext, bool);
/// The pending-backup reservation held without a copy: while it lives, no backup is
/// copying or publishing a generation except one its holder lends the slot to.
pub(crate) struct Fence(BackupContext);
impl Drop for Fence {
    fn drop(&mut self) {
        self.0.state.pending.store(false, Ordering::Release);
    }
}
impl Drop for Pin {
    fn drop(&mut self) {
        self.0.state.abort.store(false, Ordering::Release);
        self.0.state.pinned.store(false, Ordering::Release);
        if self.1 {
            self.0.state.pending.store(false, Ordering::Release);
        }
    }
}
impl BackupContext {
    pub(crate) fn bound(
        info: &StoreInfo,
        generation: u64,
        path: PathBuf,
        slots: crate::read_slots::ReadSlots,
    ) -> Self {
        Self {
            state: Arc::new(State {
                store: info.id.clone(),
                incarnation: info.incarnation,
                generation,
                path,
                slots,
                pending: AtomicBool::new(false),
                pinned: AtomicBool::new(false),
                abort: AtomicBool::new(false),
            }),
        }
    }
    pub(crate) fn pin(
        &self,
        info: &StoreInfo,
        lease: &LeaseIdentity,
        path: &std::path::Path,
        held: Option<&Fence>,
    ) -> StoreResult<Pin> {
        if info.id != self.state.store
            || info.incarnation != self.state.incarnation
            || lease.generation != self.state.generation
            || lease.mode != LeaseMode::Host
            || self.state.path != path
        {
            return Err(fail(
                StoreErrorCode::GenerationChanged,
                "backup context/store/path/generation differs",
            ));
        }
        // A caller holding this context's fence lends its slot, so no other
        // backup can start between the caller's work and this copy.
        let owned = match held {
            Some(fence) if Arc::ptr_eq(&fence.0.state, &self.state) => false,
            Some(_) => {
                return Err(fail(
                    StoreErrorCode::GenerationChanged,
                    "the held backup fence belongs to another store context",
                ));
            }
            None => {
                self.state
                    .pending
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .map_err(|_| {
                        fail(
                            StoreErrorCode::Backpressure,
                            "one backup generation is already pending",
                        )
                    })?;
                true
            }
        };
        self.state.abort.store(false, Ordering::Release);
        self.state.pinned.store(true, Ordering::Release);
        Ok(Pin(self.clone(), owned))
    }
    /// Waits until `deadline` for a running backup to finish publishing, then holds its slot.
    pub(crate) fn fence(&self, deadline: std::time::Instant) -> StoreResult<Fence> {
        loop {
            let taken = self.state.pending.compare_exchange(
                false,
                true,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            if taken.is_ok() {
                return Ok(Fence(self.clone()));
            }
            if std::time::Instant::now() >= deadline {
                return Err(fail(
                    StoreErrorCode::Backpressure,
                    "a backup is still being written; retry once it finishes",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    pub(crate) fn suppress_checkpoint(&self, wal_frames: i64, hard: bool) -> bool {
        if !self.state.pinned.load(Ordering::Acquire) {
            return false;
        }
        if hard || wal_frames >= 16384 {
            self.state.abort.store(true, Ordering::Release);
        }
        true
    }
}

impl Pin {
    pub(crate) fn release_reader(&self) {
        self.0.state.pinned.store(false, Ordering::Release);
    }
}
