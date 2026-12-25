-- Helpers an agent started on a paired machine and has yet to hear the end of.
CREATE TABLE remote_helpers(
  source_address TEXT NOT NULL CHECK(length(source_address)<=4096),
  peer_host TEXT NOT NULL CHECK(length(peer_host)<=256),
  target TEXT NOT NULL CHECK(length(target)<=4096),
  session_id BLOB NOT NULL CHECK(length(session_id)=16),
  facts TEXT NOT NULL CHECK(length(facts)<=16384),
  event_seq INTEGER NOT NULL REFERENCES events(seq),
  PRIMARY KEY(source_address,peer_host,target,session_id)
) STRICT;
CREATE INDEX remote_helpers_page ON remote_helpers(source_address,event_seq);
PRAGMA user_version=23;
