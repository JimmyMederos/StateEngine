-- Transcript metadata reads seek notice rows alone instead of every turn an
-- agent recorded. The predicate is a binary range so it matches the Rust
-- prefix check exactly; readers repeat it verbatim so the planner can use it.
CREATE INDEX IF NOT EXISTS turn_data_agent_notice ON turn_data(project_id,agent_id,event_seq,session_id,vendor_ref,role) WHERE role='system' AND vendor_ref>='se.notice.v1/' AND vendor_ref<'se.notice.v10';
PRAGMA user_version=19;
