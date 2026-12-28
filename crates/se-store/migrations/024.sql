-- Agents carried between data homes: a principal may be closed by a move, and
-- one imported agent's operation may hold more events than older versions read.
-- No table changes; the version keeps those older versions out of this store.
PRAGMA user_version=24;
