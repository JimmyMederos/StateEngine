//! Proof that remote Atlas queries redact witnessed and captured edit
//! authorship while local Owner reads continue to report it.
use super::{Seeded, default_opts, support};
use se_host::remote::*;
use se_store::*;
use se_types::{
    AgentId, EventId, ProjectId, Read,
    code::{
        AtlasFormat, AtlasTarget, AtlasText as _, AuthorHint, ChangeBaseline, CodeChange,
        QueryText, RootId,
    },
};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use support::{Check, Fixture, present, require};

struct SeededAuthors {
    witness_agent: AgentId,
    capture_agent: AgentId,
    capture_event: EventId,
}

fn find_epoch_db(
    state_dir: &Path,
    project: &ProjectId,
    root: &RootId,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let dir = state_dir
        .join(se_types::code::ATLAS_STATE_DIRECTORY)
        .join(project.as_str())
        .join(root.as_str());
    let current = std::fs::read_to_string(dir.join("atlas.v5.current"))?;
    Ok(dir.join(current.trim()))
}

pub(super) async fn verify_edit_authorship_redaction(
    dest_fx: &Fixture,
    dest_atlas: &se_atlas_host::atlas_runtime::read_port::AtlasOwnerPort,
    client: &dyn RemoteClient,
    seeded: &Seeded,
    root: &RootId,
) -> Check {
    let authors = seed_witnessed_and_captured_edits(dest_fx, client, seeded, root).await?;
    assert_owner_sees_authorship(dest_fx, dest_atlas, seeded, &authors)?;
    assert_remote_redacts_authorship(client, seeded, &authors).await
}

async fn seed_witnessed_and_captured_edits(
    dest_fx: &Fixture,
    client: &dyn RemoteClient,
    seeded: &Seeded,
    root: &RootId,
) -> Result<SeededAuthors, Box<dyn std::error::Error>> {
    let lib_path = seeded.repo_a.join("src/lib.rs");
    let caller_path = seeded.repo_a.join("src/caller.rs");
    let lib_src = std::fs::read_to_string(&lib_path)?;
    std::fs::write(&lib_path, format!("{lib_src}// witnessed edit marker\n"))?;
    let caller_src = std::fs::read_to_string(&caller_path)?;
    std::fs::write(
        &caller_path,
        format!("{caller_src}// captured edit marker\n"),
    )?;

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let reply = client
            .atlas(
                RemoteCallContext::human_device(),
                RemoteAtlas {
                    project: seeded.prj_a.clone(),
                    query: RemoteAtlasQuery::Changes {
                        since: ChangeBaseline::RelativeMillis(60 * 60 * 1000),
                        paths: Vec::new(),
                        languages: Vec::new(),
                        options: default_opts(),
                    },
                },
            )
            .await?;
        let (mut saw_lib, mut saw_caller) = (false, false);
        if let RemoteAtlasBody::Changes(ref ch) = reply.body
            && let Read::Present { value } = &ch.answer.data
        {
            for item in value.items() {
                if let CodeChange::Edit(edit) = item {
                    saw_lib |= edit.pointer.path.as_str() == "src/lib.rs";
                    saw_caller |= edit.pointer.path.as_str() == "src/caller.rs";
                }
            }
        }
        if saw_lib && saw_caller {
            break;
        }
        require(
            Instant::now() < deadline,
            "timed out waiting for incremental edits in Atlas changes",
        )?;
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    let witness_agent = AgentId::from_parts(1_700_000_099_001, [0x91; 10])?;
    let capture_agent = AgentId::from_parts(1_700_000_099_002, [0x92; 10])?;
    let capture_event = EventId::from_parts(1_700_000_099_003, [0x93; 10])?;
    let witnessed = AuthorHint::Witnessed {
        agent: witness_agent.clone(),
        name: Some("alpha-witness".into()),
    };
    let captured = AuthorHint::Captured {
        agent: capture_agent.clone(),
        name: Some("beta-capture".into()),
        evidence: capture_event.clone(),
    };
    let db_path = find_epoch_db(&dest_fx.options.state_directory, &seeded.prj_a, root)?;
    let conn = rusqlite::Connection::open(&db_path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    for (rel, hint) in [("src/lib.rs", &witnessed), ("src/caller.rs", &captured)] {
        let json = serde_json::to_string(hint)?;
        let rows = conn.execute(
            "INSERT OR REPLACE INTO authors(generation, ordinal, resolved_at_generation, hint_json)
             SELECT generation, ordinal, generation, ?1 FROM changes
             WHERE path = ?2 ORDER BY generation DESC, ordinal LIMIT 1",
            [json.as_str(), rel],
        )?;
        require(rows == 1, format!("failed to seed author for {rel}"))?;
    }
    Ok(SeededAuthors {
        witness_agent,
        capture_agent,
        capture_event,
    })
}

fn assert_owner_sees_authorship(
    dest_fx: &Fixture,
    dest_atlas: &se_atlas_host::atlas_runtime::read_port::AtlasOwnerPort,
    seeded: &Seeded,
    authors: &SeededAuthors,
) -> Check {
    let owner_adm = dest_fx.admission(
        Scope::Project(seeded.prj_a.clone()),
        Actor::Human(dest_fx.owner.clone()),
    );
    let owner_scope = ReadScope {
        admission: owner_adm.clone(),
        visibility: Visibility::Owner,
    };
    let reader = present(SqliteFactory::open_reader(&dest_fx.options)?)?;
    let local_opts = se_core::ops::AtlasOptions {
        root: None,
        cursor: None,
        limit: None,
        byte_budget: 16_384,
        format: AtlasFormat::Json,
        explain: false,
        require_complete: false,
    };
    let now_ms = support::now()? / 1000;
    let mut snap = reader.snapshot(owner_scope)?;
    let local_changes = se_host::atlas_queries::owner_read(
        dest_atlas,
        None,
        &se_core::ops::AtlasRead::Changes(se_core::ops::AtlasChanges {
            since: ChangeBaseline::RelativeMillis(60 * 60 * 1000),
            paths: Vec::new(),
            languages: Vec::new(),
            options: local_opts.clone(),
        }),
        &mut snap,
        &owner_adm,
        now_ms,
    )?;
    let local_changes_json = serde_json::to_string(&local_changes)?;
    for expected in [
        "alpha-witness",
        "beta-capture",
        authors.witness_agent.as_str(),
        authors.capture_agent.as_str(),
        authors.capture_event.as_str(),
    ] {
        require(
            local_changes_json.contains(expected),
            format!("local owner changes missing {expected}: {local_changes_json}"),
        )?;
    }

    let local_diff = se_host::atlas_queries::owner_read(
        dest_atlas,
        None,
        &se_core::ops::AtlasRead::Impact(se_core::ops::AtlasImpact {
            target: None,
            diff: Some("HEAD".into()),
            depth: 2,
            include_name_only: false,
            options: local_opts,
        }),
        &mut snap,
        &owner_adm,
        now_ms,
    )?;
    let local_diff_json = serde_json::to_string(&local_diff)?;
    require(
        local_diff_json.contains("alpha-witness")
            && local_diff_json.contains(authors.witness_agent.as_str()),
        format!("local owner diff impact missing witnessed author: {local_diff_json}"),
    )
}

async fn assert_remote_redacts_authorship(
    client: &dyn RemoteClient,
    seeded: &Seeded,
    authors: &SeededAuthors,
) -> Check {
    let forbidden = [
        "alpha-witness",
        "beta-capture",
        authors.witness_agent.as_str(),
        authors.capture_agent.as_str(),
        authors.capture_event.as_str(),
        "Witnessed",
        "Captured",
        "edited by",
    ];
    let check_clean = |label: &str, text: &str| -> Check {
        for needle in forbidden {
            require(
                !text.contains(needle),
                format!("remote {label} leaked authorship marker `{needle}`: {text}"),
            )?;
        }
        Ok(())
    };

    for format in [AtlasFormat::Compact, AtlasFormat::Json] {
        let mut opts = default_opts();
        opts.format = format;
        let queries: Vec<(&str, RemoteAtlasQuery)> = vec![
            (
                "changes",
                RemoteAtlasQuery::Changes {
                    since: ChangeBaseline::RelativeMillis(60 * 60 * 1000),
                    paths: Vec::new(),
                    languages: Vec::new(),
                    options: opts.clone(),
                },
            ),
            (
                "inspect-lib",
                RemoteAtlasQuery::Inspect {
                    target: AtlasTarget::Auto(QueryText::new("src/lib.rs")?),
                    section: None,
                    include_body: false,
                    options: opts.clone(),
                },
            ),
            (
                "inspect-caller",
                RemoteAtlasQuery::Inspect {
                    target: AtlasTarget::Auto(QueryText::new("src/caller.rs")?),
                    section: None,
                    include_body: false,
                    options: opts.clone(),
                },
            ),
            (
                "impact-diff",
                RemoteAtlasQuery::Impact {
                    target: None,
                    diff: Some("HEAD".into()),
                    depth: 2,
                    include_name_only: false,
                    options: opts.clone(),
                },
            ),
        ];
        for (label, query) in queries {
            let reply = client
                .atlas(
                    RemoteCallContext::human_device(),
                    RemoteAtlas {
                        project: seeded.prj_a.clone(),
                        query,
                    },
                )
                .await?;
            if let RemoteAtlasBody::Impact(ref impact) = reply.body
                && let Some(ref scope) = impact.diff
            {
                require(
                    scope.edits.is_empty(),
                    format!(
                        "remote impact --diff leaked recent editors: {:?}",
                        scope.edits
                    ),
                )?;
            }
            let raw_json = serde_json::to_string(&reply)?;
            check_clean(&format!("{label}/{format:?}/json"), &raw_json)?;
            if format == AtlasFormat::Compact {
                let compact = se_host::atlas_queries::compact(
                    &reply.body.into(),
                    opts.byte_budget as usize,
                    false,
                    se_host::atlas_queries::Surface::Cli,
                )?
                .ok_or("expected compact output")?;
                check_clean(&format!("{label}/compact"), &compact)?;
            }
        }
    }
    Ok(())
}
