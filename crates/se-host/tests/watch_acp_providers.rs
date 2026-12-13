//! Regression test: `se watch` target observation succeeds for projects
//! containing ACP and Grapt agents alongside Claude and Codex.
#![cfg(all(
    feature = "remote",
    any(target_os = "linux", target_os = "macos", windows)
))]
use se_host::{HostedRuntime, initialize_host_process};
use se_remote_host::{read::SecurityStoreRead, session::SecurityStore, view_request::ViewRequest};
use se_store::*;
use se_types::{
    AgentId,
    remote::{RemoteTarget, RemoteWatch},
};
use std::time::{Duration, Instant};

#[path = "support/wave2_host_fixture.rs"]
mod support;
use support::*;

fn save_profile(
    agent_id: &AgentId,
    provider: Provider,
    harness: Option<&str>,
) -> EventBody<InputText> {
    EventBody::ProfileSaved {
        agent: agent_id.clone(),
        profile: Profile {
            provider_settings: Default::default(),
            provider,
            model: None,
            permission: PermissionProfile::WorkspaceWrite,
            harness: harness.map(str::to_owned),
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        expected: Expected::Absent,
    }
}

fn seed_four_providers(f: &Fixture) -> Result<(AgentId, AgentId), Box<dyn std::error::Error>> {
    seed(f)?;
    let (mut direct, lease) = direct(f)?;
    let acp_agent = agent()?;
    let grapt_agent = agent()?;
    for (id, name) in [(&acp_agent, "Gemini"), (&grapt_agent, "GraptWorker")] {
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request(name)?),
                vec![EventBody::PrincipalRegistered {
                    principal: Actor::Agent(id.clone()),
                    kind: PrincipalKind::Agent,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: name.into(),
                    role: "builder".into(),
                    ephemeral: None,
                    expected: Expected::Absent,
                }],
            )?,
            &*lease,
        )?;
    }
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("profiles")?),
            vec![
                save_profile(&f.a, Provider::Claude, None),
                save_profile(&f.b, Provider::Codex, None),
                save_profile(&acp_agent, Provider::Acp, Some("gemini")),
                save_profile(&grapt_agent, Provider::Grapt, None),
            ],
        )?,
        &*lease,
    )?;
    direct.close()?;
    drop(lease);
    Ok((acp_agent, grapt_agent))
}

#[test]
fn watch_targets_succeeds_for_claude_codex_acp_and_grapt_agents() -> Check {
    let initialized = initialize_host_process()?;
    let f = Fixture::new()?;
    let (acp_agent, grapt_agent) = seed_four_providers(&f)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    rt.block_on(async {
        let runtime =
            HostedRuntime::prepare(initialized, start(&f)?, rt.handle().clone(), &bound()?).await?;
        let execution = runtime.execution_context();
        let security = SecurityStore::new(
            execution.reader.as_ref().clone(),
            execution.writer.clone(),
            execution.generation.get(),
            f.owner.clone(),
        )?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut owner_project = f.owner_project();
        owner_project.generation = execution.generation.get();

        let target = |id: &AgentId| RemoteTarget {
            project: f.project.clone(),
            agent: id.clone(),
        };
        let watch =
            |targets: Vec<RemoteTarget>| -> Result<ViewRequest, Box<dyn std::error::Error>> {
                Ok(ViewRequest::local(
                    owner_project.clone(),
                    RemoteWatch {
                        targets,
                        cursors: vec![],
                        visible: None,
                        budget: 65_536,
                        measure: false,
                    },
                )?)
            };

        // 1. Per-project watch covering all 4 agents (Claude, Codex, ACP, Grapt).
        let views = security.targets(
            &watch(vec![
                target(&f.a),
                target(&f.b),
                target(&acp_agent),
                target(&grapt_agent),
            ])?,
            deadline,
        )?;
        assert_eq!(views.len(), 4);
        assert_eq!(views[0].provider, se_types::Provider::Claude);
        assert_eq!(views[1].provider, se_types::Provider::Codex);
        assert_eq!(views[2].provider, se_types::Provider::Acp);
        assert_eq!(views[2].agent_name, "Gemini");
        assert_eq!(views[3].provider, se_types::Provider::Grapt);

        // 2. Per-agent watch targeting the ACP agent alone.
        let single = security.targets(&watch(vec![target(&acp_agent)])?, deadline)?;
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].provider, se_types::Provider::Acp);
        assert_eq!(single[0].agent_name, "Gemini");

        drop(security);
        drop(runtime);
        Ok(())
    })
}
