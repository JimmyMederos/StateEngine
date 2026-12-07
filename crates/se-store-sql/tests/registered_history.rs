use rusqlite::{Connection, params};
use se_store_sql::identity::{decode_agent, project_from_key, registered_ids, wire};
use se_types::{AgentId, ProjectId, ProviderSessionId, validate_id_filename};

#[test]
fn registered_history_remains_readable_and_refuses_native_leaf_use()
-> Result<(), Box<dyn std::error::Error>> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(include_str!("../../se-store/migrations/001.sql"))?;
    let project_key = [0x11_u8; 16];
    let agent_key = [0x22_u8; 16];
    let mut scope = vec![1];
    scope.extend_from_slice(&project_key);
    let project = "archive/project";
    let agent = "archive/seat";
    db.execute(
        "INSERT INTO identities VALUES (?1,'project',?2,X'00','legacy-shape',NULL)",
        params![project_key, project],
    )?;
    db.execute(
        "INSERT INTO identities VALUES (?1,'agent',?2,?3,'registered-exception',X'01')",
        params![agent_key, agent, scope],
    )?;
    db.execute(
        "INSERT INTO operations (operation_id,scope_key,actor_id,recorded_incarnation,writer_mode,durability)
         VALUES (?1,?2,?3,1,'direct','full')",
        params![agent_key, scope, agent_key],
    )?;
    db.execute(
        "INSERT INTO events (seq,event_id,project_id,actor_id,origin_id,door,kind,schema_version,
         recorded_incarnation,entity_revision,writer_mode,durability,operation_id,occurred_at_us,recorded_at_us)
         VALUES (1,?1,?2,?1,?1,'import','principal.registered',1,1,1,'direct','full',?1,0,0)",
        params![agent_key, project_key],
    )?;
    db.execute(
        "INSERT INTO import_runs VALUES (?1,1,1,1,'complete')",
        [agent_key],
    )?;
    db.execute(
        "INSERT INTO legacy_ids VALUES (?1,'agent',?2,?1,1)",
        params![agent_key, agent],
    )?;

    let project = project_from_key(&db, &project_key)?;
    let decoded_agent = decode_agent(&db, wire(&db, "agent", &agent_key, &scope)?, &scope)?;
    assert_eq!(project.as_str(), "archive/project");
    assert_eq!(decoded_agent.as_str(), agent);
    assert!(decode_agent(&db, agent.into(), &[0]).is_err());
    assert!(ProjectId::from_legacy(project.as_str()).is_err());
    assert!(AgentId::from_legacy(decoded_agent.as_str()).is_err());
    assert!(AgentId::from_registered_legacy_input(agent, &registered_ids(&db, &scope)).is_err());
    assert!(ProviderSessionId::new(agent).is_err());
    assert!(validate_id_filename(project.as_str(), "project ID").is_err());
    assert!(validate_id_filename(decoded_agent.as_str(), "agent ID").is_err());
    for (key, refused) in [
        ([0x33_u8; 16], "bad\u{0000}id"),
        ([0x44; 16], "selp-placeholder"),
    ] {
        db.execute(
            "INSERT INTO identities VALUES (?1,'project',?2,X'00','legacy-shape',NULL)",
            params![key, refused],
        )?;
        assert!(project_from_key(&db, &key).is_err());
    }
    Ok(())
}
