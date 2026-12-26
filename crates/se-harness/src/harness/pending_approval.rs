//! A provider may reuse a request ID after cancellation. Only a session's
//! monotonically increasing local key can name a request to the Owner.
use super::binding::{ApprovalSummary, PendingApproval};
use se_core::ops::ApprovalGrant;
use se_types::{Result, SeError};
use std::{collections::BTreeMap, time::SystemTime};

pub(super) const MAX_PENDING_APPROVALS: usize = 32;

pub(super) struct Entry<T> {
    pub request: T,
    pub view: PendingApproval,
    responded: bool,
}

impl<T> Entry<T> {
    pub fn new(
        request: T,
        key: String,
        tool: String,
        summary: ApprovalSummary,
        grant: ApprovalGrant,
    ) -> Self {
        let requested_at_us = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .unwrap_or(0);
        Self {
            request,
            view: PendingApproval {
                harness_request_id: key,
                tool,
                summary,
                grant,
                requested_at_us,
            },
            responded: false,
        }
    }
}

pub(super) struct PendingApprovalQueue<T> {
    entries: BTreeMap<String, Entry<T>>,
    next: u64,
}

impl<T> Default for PendingApprovalQueue<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<T> PendingApprovalQueue<T> {
    pub fn contains(&self, matches: impl Fn(&T) -> bool) -> bool {
        self.entries.values().any(|e| matches(&e.request))
    }

    /// Check duplicate IDs before capacity: refusing a duplicate would answer
    /// the original request. The provider decides how to signal a full queue.
    pub fn insert(
        &mut self,
        subject: &str,
        prefix: &str,
        build: impl FnOnce(String) -> Entry<T>,
    ) -> Result<bool> {
        if self.entries.len() >= MAX_PENDING_APPROVALS {
            return Ok(false);
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| SeError::invalid(subject, "an unused approval sequence number"))?;
        let key = format!("{prefix}:{}", self.next);
        self.entries.insert(key.clone(), build(key));
        Ok(true)
    }

    pub fn cancel(&mut self, matches: impl Fn(&T) -> bool) -> bool {
        let open = self.entries.len();
        self.entries.retain(|_, e| !matches(&e.request));
        self.entries.len() < open
    }

    fn pending(&self) -> impl Iterator<Item = &PendingApproval> {
        self.entries
            .values()
            .filter(|e| !e.responded)
            .map(|e| &e.view)
    }

    pub fn list(&self) -> Vec<PendingApproval> {
        self.pending().cloned().collect()
    }

    pub fn has_pending(&self) -> bool {
        self.pending().next().is_some()
    }

    pub fn begin(
        &mut self,
        id: &str,
        subject: &str,
        encode: impl FnOnce(&Entry<T>) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .get_mut(id)
            .filter(|e| !e.responded)
            .ok_or_else(|| {
                SeError::invalid(
                    subject,
                    "an active pending approval request on this session",
                )
            })?;
        let frame = encode(entry)?;
        entry.responded = true;
        Ok(frame)
    }

    pub fn rollback(&mut self, id: &str) {
        if let Some(entry) = self.entries.get_mut(id) {
            entry.responded = false;
        }
    }

    pub fn finish(&mut self, id: &str) {
        self.entries.remove(id);
    }

    pub fn clear(&mut self) {
        // The sequence survives: even a stale answer must never match a new key.
        self.entries.clear();
    }
}
