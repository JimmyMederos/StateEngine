//! Recorded provider metadata shares the immutable capture log and its consent.
use crate::StoredEvent;
use se_types::Read;
pub const TRANSCRIPT_EVENT_PREFIX: &str = "se.notice.v1/";
/// Stable identity for a notice at a byte offset in a pinned transcript.
pub fn transcript_notice_identity(
    category: &str,
    offset: u64,
    kind: &str,
    incarnation: &[u8],
) -> String {
    format!(
        "{TRANSCRIPT_EVENT_PREFIX}{category}/{offset}/{kind}/{}",
        se_types::hex_lower(incarnation)
    )
}
/// SQL for a notice row of `turn_data t`: the prefix as a binary range, so it
/// agrees with `starts_with` and matches the `turn_data_agent_notice` index
/// predicate term for term. Keep the two texts identical.
pub(crate) const NOTICE_ROW_SQL: &str =
    "t.role='system' AND t.vendor_ref>='se.notice.v1/' AND t.vendor_ref<'se.notice.v10'";
/// The compaction notices among [`NOTICE_ROW_SQL`] rows.
pub(crate) const COMPACTION_NOTICE_SQL: &str =
    "t.vendor_ref>='se.notice.v1/compact/' AND t.vendor_ref<'se.notice.v1/compact0'";
/// Permission refusal and Owner approval notices among [`NOTICE_ROW_SQL`] rows.
pub(crate) const PERMISSION_NOTICE_SQL: &str = "((t.vendor_ref>='se.notice.v1/refusal/' AND t.vendor_ref<'se.notice.v1/refusal0') OR (t.vendor_ref>='se.notice.v1/approval/' AND t.vendor_ref<'se.notice.v1/approval0'))";
pub struct TranscriptRecords {
    pub events: Vec<StoredEvent>,
    pub last_compaction: Read<StoredEvent>,
    pub omitted: u64,
}
