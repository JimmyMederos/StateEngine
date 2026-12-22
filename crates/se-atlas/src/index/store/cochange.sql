-- Which files recent commits changed together, read from Git in the
-- background. Rebuilt from HEAD at any time; no answer depends on it.
CREATE TABLE IF NOT EXISTS history_commits (
 id INTEGER PRIMARY KEY, oid BLOB NOT NULL UNIQUE CHECK(length(oid) IN (20,32)),
 unix_seconds INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS history_paths (
 id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE CHECK(length(CAST(path AS BLOB)) BETWEEN 1 AND 4096)
) STRICT;
-- A commit without rows was read and says nothing: a merge or a bulk change.
CREATE TABLE IF NOT EXISTS history_files (
 commit_id INTEGER NOT NULL REFERENCES history_commits(id) ON DELETE CASCADE,
 path_id INTEGER NOT NULL REFERENCES history_paths(id),
 PRIMARY KEY(commit_id,path_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS history_files_path ON history_files(path_id,commit_id);
-- The commit the stored range starts at, and whether all of it was read.
CREATE TABLE IF NOT EXISTS history_head (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), oid BLOB NOT NULL,
 complete INTEGER NOT NULL CHECK(complete IN (0,1))
) STRICT;
