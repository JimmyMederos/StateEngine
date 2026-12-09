use super::read_assignment;
use rusqlite::{Connection, params};

/// An agent imported under a spelling only its import registered still holds
/// work: reading its assignment for a transition or a project removal decodes
/// the stored spelling instead of refusing it.
#[test]
fn an_imported_registered_spelling_assignee_reads_back() -> Result<(), Box<dyn std::error::Error>> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(include_str!("../../../migrations/001.sql"))?;
    db.execute_batch(include_str!("../../../migrations/016.sql"))?;
    // Rows below stand in for the project and principal this fixture does not build.
    db.execute_batch("PRAGMA foreign_keys=OFF")?;
    let (project_key, agent_key) = ([0x11_u8; 16], [0x22_u8; 16]);
    let mut scope = vec![1];
    scope.extend_from_slice(&project_key);
    let agent = "archive/seat";
    db.execute(
        "INSERT INTO identities VALUES (?1,'project','archive/project',X'00','legacy-shape',NULL)",
        [project_key],
    )?;
    db.execute(
        "INSERT INTO identities VALUES (?1,'agent',?2,?3,'registered-exception',X'01')",
        params![agent_key, agent, scope],
    )?;
    db.execute(
        "INSERT INTO operations (operation_id,scope_key,actor_id,recorded_incarnation,writer_mode,durability)
         VALUES (?1,?2,?1,1,'direct','full')",
        params![agent_key, scope],
    )?;
    let assignment = se_types::EventId::from_parts(1_700_000_000_000, [7; 10])?;
    let assignment_key =
        crate::identity::canonical(assignment.as_str()).ok_or("canonical event ID")?;
    for (seq, event) in [(1, agent_key.to_vec()), (2, assignment_key.clone())] {
        db.execute(
            "INSERT INTO events (seq,event_id,project_id,actor_id,origin_id,door,kind,schema_version,
             recorded_incarnation,entity_revision,writer_mode,durability,operation_id,occurred_at_us,recorded_at_us)
             VALUES (?1,?2,?3,?4,?4,'import','principal.registered',1,1,1,'direct','full',?4,0,0)",
            params![seq, event, project_key, agent_key],
        )?;
    }
    db.execute(
        "INSERT INTO import_runs VALUES (?1,1,1,1,'complete')",
        [agent_key],
    )?;
    db.execute(
        "INSERT INTO legacy_ids VALUES (?1,'agent',?2,?1,1)",
        params![agent_key, agent],
    )?;
    db.execute(
        "INSERT INTO assignments VALUES (?1,?2,?3,'open',1,2,2)",
        params![project_key, assignment_key, agent_key],
    )?;

    let project = crate::identity::project_from_key(&db, &project_key)?;
    let (assignee, record) = read_assignment(&db, &project_key, &scope, &project, &assignment)?;
    assert_eq!(assignee, agent_key);
    assert_eq!(record.assignee.as_str(), agent);
    assert_eq!(record.latest_event, assignment);
    Ok(())
}
