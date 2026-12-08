-- Forgetting a captured turn also clears the source digest that a later
-- capture replaying it from another session recorded in its progress facts.
-- That one key may change, and only under the writer's erasure permit for the
-- exact progress row; every other update still refuses.
DROP TRIGGER aux_data_no_update;
CREATE TRIGGER aux_data_no_update BEFORE UPDATE ON aux_data
WHEN NOT (NEW.event_seq=OLD.event_seq
  AND json_extract(OLD.facts,'$.replay_evidence.sha256') IS NOT NULL
  AND NEW.facts IS json_set(OLD.facts,'$.replay_evidence.sha256',json('null'))
  AND se_erase_body_allowed(OLD.event_seq,'replay_evidence')=1)
BEGIN SELECT RAISE(ABORT,'history-immutable'); END;
PRAGMA user_version=21;
