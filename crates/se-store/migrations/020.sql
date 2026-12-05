-- One coordination home per data home: a rootless project that holds the
-- Chief of Staff's own records. Attachments are granted per project by its
-- Owner; a revoked row keeps its revision and history.
CREATE TABLE coordination_home(
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  project_id BLOB NOT NULL UNIQUE REFERENCES projects(project_id),
  chief_id BLOB CHECK(chief_id IS NULL OR length(chief_id)=16),
  revision INTEGER NOT NULL CHECK(revision>0),
  last_seq INTEGER NOT NULL REFERENCES events(seq)
) STRICT;
CREATE TABLE coordination_attachments(
  project_id BLOB PRIMARY KEY REFERENCES projects(project_id),
  home_id BLOB NOT NULL REFERENCES coordination_home(project_id),
  state TEXT NOT NULL CHECK(state IN ('attached','revoked')),
  revision INTEGER NOT NULL CHECK(revision>0),
  last_seq INTEGER NOT NULL REFERENCES events(seq),
  CHECK(project_id!=home_id)
) STRICT, WITHOUT ROWID;
-- Every agent ever designated Chief of Staff, append-only. Stored events
-- keep their Chief of Staff authorship after the Owner designates another.
CREATE TABLE coordination_chiefs(
  chief_id BLOB PRIMARY KEY CHECK(length(chief_id)=16),
  home_id BLOB NOT NULL REFERENCES coordination_home(project_id),
  last_seq INTEGER NOT NULL REFERENCES events(seq)
) STRICT, WITHOUT ROWID;
PRAGMA user_version=20;
