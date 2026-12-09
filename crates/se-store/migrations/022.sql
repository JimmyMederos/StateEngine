-- Launch and move admission only need the previous moves of one project.
CREATE INDEX events_project_moves ON events(project_id,seq DESC) WHERE kind='project.moved';
PRAGMA user_version=22;
