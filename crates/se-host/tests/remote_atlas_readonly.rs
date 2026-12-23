//! End-to-end proof of read-only remote Atlas queries over paired loopback
//! transport, verifying every query family, record exclusion, narrow project
//! scope, watch-only refusal, coordination-home isolation, revocation, budget
//! caps, and ANSI/BiDi output sanitization.
#![cfg(all(
    feature = "remote",
    any(target_os = "linux", target_os = "macos", windows)
))]

use futures_util::StreamExt as _;
use se_host::remote::{
    auth::{Security, VerifiedLocalOwner},
    keys::{CursorCipher, ProtectedCredential},
    listener::{ClientEndpoint, ClientListener},
    publish::LivePublisher,
    service::Service,
    session::SecurityStore,
    *,
};
use se_remote::{
    channel::{PeerIo, Socket},
    client::ClientConnector,
    transport_io::{BudgetIo, Controls, FramedIo},
    wire::{Phase, ServerFrame},
};

#[derive(Clone)]
pub(crate) struct LoopbackPeer {
    security: Arc<Security>,
}

impl PeerIo for LoopbackPeer {
    fn open<'a>(
        &'a self,
        route: RemoteRoute,
        device: &'a MachineSession,
        signer: Arc<dyn CredentialSource>,
    ) -> RemoteFuture<'a, Socket> {
        Box::pin(async move {
            let controls = Arc::new(Controls::default());
            let tcp = tokio::net::TcpStream::connect(route.address)
                .await
                .map_err(|e| se_types::SeError::invalid("loopback tcp", &e.to_string()))?;
            let io = FramedIo::new(BudgetIo::new(tcp, controls.clone()));
            let uri = format!("ws://localhost{CLIENT_DATA_PATH}");
            let (mut socket, _) = tokio_tungstenite::client_async(uri, io)
                .await
                .map_err(|e| se_types::SeError::invalid("loopback ws", &e.to_string()))?;
            let channel = match socket.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
                    match se_remote::wire::decode::<ServerFrame>(t.as_bytes(), Phase::PreAuth)? {
                        ServerFrame::Open { channel } => channel,
                        other => {
                            return Err(se_types::SeError::invalid(
                                "open frame",
                                &format!("{other:?}"),
                            ));
                        }
                    }
                }
                other => {
                    return Err(se_types::SeError::invalid("open ws", &format!("{other:?}")));
                }
            };
            let credential = signer.credential()?;
            self.security
                .authorize_channel(se_host::remote::ssh::Authorization {
                    channel,
                    hello: RemoteHello {
                        protocol: se_types::ApiVersion {
                            major: CLIENT_PROTOCOL_MAJOR,
                            minor: CLIENT_PROTOCOL_MINOR,
                        },
                        host: device.host,
                        grant: device.grant.clone(),
                        device: device.device.clone(),
                        authority_revision: device.authority_revision,
                    },
                    credential,
                })
                .await?;
            match socket.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
                    match se_remote::wire::decode::<ServerFrame>(t.as_bytes(), Phase::PreAuth)? {
                        ServerFrame::Ready(_) => (),
                        other => {
                            return Err(se_types::SeError::invalid(
                                "ready frame",
                                &format!("{other:?}"),
                            ));
                        }
                    }
                }
                other => {
                    return Err(se_types::SeError::invalid(
                        "ready ws",
                        &format!("{other:?}"),
                    ));
                }
            }
            controls.authenticated();
            Ok(socket)
        })
    }
}
use se_host::*;
use se_store::remote::*;
use se_store::*;
use se_types::{
    AgentId, NativePath, ProjectId, Read,
    code::{AtlasFormat, AtlasTarget, ChangeBaseline, QueryText, RelativePath, RootId, SearchKind},
};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

#[path = "remote_atlas_readonly/authorship.rs"]
mod authorship;
#[path = "remote_atlas_readonly/calls_and_coverage.rs"]
mod calls_and_coverage;
#[path = "remote_atlas_readonly/older_host.rs"]
mod older_host;
#[path = "remote_atlas_readonly/scope.rs"]
mod scope;
#[path = "support/wave2_host_fixture.rs"]
mod support;
use support::*;

pub(crate) struct FixedSecret {
    secret: [u8; 32],
    digest: [u8; 32],
}
impl FixedSecret {
    fn new(byte: u8) -> Self {
        let secret = [byte; 32];
        let digest = Sha256::digest(secret).into();
        Self { secret, digest }
    }
}
impl CredentialSource for FixedSecret {
    fn credential_sha256(&self) -> [u8; 32] {
        self.digest
    }
    fn credential(&self) -> se_types::Result<LinkSecret> {
        Ok(LinkSecret::new(self.secret))
    }
}

fn rev(n: u64) -> Result<Revision, Box<dyn std::error::Error>> {
    Ok(Revision {
        value: std::num::NonZeroU64::new(n).ok_or("zero revision")?,
    })
}

fn git(dir: &Path, args: &[&str]) -> Check {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()?;
    require(
        out.status.success(),
        format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn init_repo(dir: &Path, with_fanout: bool) -> Check {
    std::fs::create_dir_all(dir.join("src"))?;
    git(dir, &["init", "-b", "main"])?;
    let mut lib = String::from(
        "pub mod caller;\npub mod ansi_note;\npub fn greet_remote_atlas(name: &str) -> String {\n    format!(\"hello {name}\")\n}\n",
    );
    if with_fanout {
        lib.push_str("pub mod hub;\npub mod fanout;\n");
        std::fs::create_dir_all(dir.join("src/fanout"))?;
        std::fs::write(
            dir.join("src/hub.rs"),
            "pub struct HubFanoutError {\n    pub code: u32,\n}\npub fn make_hub_error(code: u32) -> HubFanoutError {\n    HubFanoutError { code }\n}\n",
        )?;
        let mut fanout_mod = String::new();
        std::fs::create_dir_all(dir.join("tests"))?;
        for idx in 0..60u32 {
            fanout_mod.push_str(&format!("pub mod service_handler_{idx:02};\n"));
            std::fs::write(
                dir.join(format!("src/fanout/service_handler_{idx:02}.rs")),
                format!(
                    "use crate::hub::{{HubFanoutError, make_hub_error}};\npub fn invoke_service_handler_{idx:02}() -> HubFanoutError {{\n    make_hub_error({idx})\n}}\n"
                ),
            )?;
            std::fs::write(
                dir.join(format!("tests/fanout_integration_check_{idx:02}.rs")),
                format!(
                    "use crate::hub::HubFanoutError;\n#[test]\nfn verifies_hub_fanout_{idx:02}() {{\n    let _err = HubFanoutError {{ code: {idx} }};\n}}\n"
                ),
            )?;
        }
        std::fs::write(dir.join("src/fanout/mod.rs"), fanout_mod)?;
        calls_and_coverage::write_kept_out(dir)?;
    }
    std::fs::write(dir.join("src/lib.rs"), &lib)?;
    std::fs::write(
        dir.join("src/caller.rs"),
        "use crate::greet_remote_atlas;\npub fn run_greeting() -> String {\n    greet_remote_atlas(\"world\")\n}\n",
    )?;
    std::fs::write(
        dir.join("src/ansi_note.rs"),
        "// marker_ansi_payload \x1b[31mred\x1b[0m \u{202e}bidi\npub fn ansi_sentinel() -> u32 { 7 }\npub fn ansi_caller() -> u32 { ansi_sentinel() } // \x1b[31mcall\x1b[0m \u{202e}bidi\n",
    )?;
    git(dir, &["add", "."])?;
    git(dir, &["commit", "-m", "initial commit"])?;
    std::fs::write(
        dir.join("src/lib.rs"),
        lib.replace("hello {name}", "hi {name}"),
    )?;
    Ok(())
}

fn register_project(
    f: &Fixture,
    d: &mut SqliteDirect,
    l: &Lease,
    project: &ProjectId,
    name: &str,
    repo: &Path,
) -> Check {
    let canonical = std::fs::canonicalize(repo)?;
    let native = NativePath::from_local(canonical.clone())?;
    let root = Root {
        canonical_key: canonical.to_string_lossy().as_bytes().to_vec(),
        path: native,
    };
    let head = f.admission(
        Scope::Project(project.clone()),
        Actor::Human(f.owner.clone()),
    );
    d.append(
        f.batch(
            head,
            Some(fixture::request(&format!("reg-{name}"))?),
            vec![EventBody::ProjectRegistered {
                project: project.clone(),
                name: name.into(),
                owner: f.owner.clone(),
                roots: vec![root],
                history_from: None,
                expected: Expected::Absent,
            }],
        )?,
        l,
    )?;
    Ok(())
}

fn make_grant(
    f: &Fixture,
    seed: u8,
    host: RemoteHostId,
    source_host: RemoteHostId,
    secret_digest: [u8; 32],
    scope: RemoteScope,
    at: i64,
) -> Result<GrantRecord, Box<dyn std::error::Error>> {
    Ok(GrantRecord {
        grant: RemoteGrantId::from_parts(1_700_000_000_000 + u64::from(seed), [seed; 10])?,
        principal: RemotePrincipalId::from_parts(
            1_700_000_000_000 + u64::from(seed),
            [seed + 1; 10],
        )?,
        device: RemoteDeviceId::from_parts(1_700_000_000_000 + u64::from(seed), [seed + 2; 10])?,
        credential_sha256: CredentialDigest(secret_digest),
        host,
        store: f.store.clone(),
        subject: RemoteSubject::Machine { host: source_host },
        scope,
        issued_at_us: at,
        last_use_at_us: at,
        expires_at_us: at + GRANT_INACTIVITY_US,
        authority_revision: rev(1)?,
        lease_revision: rev(1)?,
        state: GrantState::Active,
    })
}

fn insert_grant(
    f: &Fixture,
    d: &mut SqliteDirect,
    l: &Lease,
    grant: &GrantRecord,
    tag: &str,
) -> Check {
    d.append(
        f.batch(
            f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            Some(fixture::request(tag)?),
            vec![EventBody::RemoteSecurity {
                transition: SecurityTransition::Connect {
                    grant: Box::new(grant.clone()),
                },
            }],
        )?,
        l,
    )?;
    Ok(())
}

pub(crate) fn machine_session(
    grant: &GrantRecord,
) -> Result<MachineSession, Box<dyn std::error::Error>> {
    Ok(MachineSession {
        host: grant.host,
        grant: grant.grant.clone(),
        device: grant.device.clone(),
        subject: grant.subject.clone(),
        scope: grant.scope.clone(),
        authority_revision: grant.authority_revision.value.get(),
        expires_at: se_types::UnixMicros::new(u64::try_from(grant.expires_at_us)?)?,
    })
}

pub(crate) fn default_opts() -> RemoteAtlasOptions {
    RemoteAtlasOptions {
        root: None,
        cursor: None,
        limit: None,
        byte_budget: 16_384,
        format: AtlasFormat::Compact,
        explain: false,
        require_complete: false,
    }
}

pub(crate) struct Seeded {
    pub(crate) repo_a: std::path::PathBuf,
    pub(crate) prj_a: ProjectId,
    pub(crate) prj_b: ProjectId,
    pub(crate) prj_chief: ProjectId,
    pub(crate) wild_secret: Arc<FixedSecret>,
    pub(crate) narrow_secret: Arc<FixedSecret>,
    pub(crate) watch_secret: Arc<FixedSecret>,
    pub(crate) grant_wild: GrantRecord,
    pub(crate) grant_narrow: GrantRecord,
    pub(crate) grant_watch: GrantRecord,
}

fn seed_destination(
    dest_fx: &Fixture,
    dest_host: RemoteHostId,
) -> Result<Seeded, Box<dyn std::error::Error>> {
    let repo_a = dest_fx.options.state_directory.join("repo-a");
    let repo_b = dest_fx.options.state_directory.join("repo-b");
    init_repo(&repo_a, true)?;
    init_repo(&repo_b, false)?;
    let prj_a = ProjectId::from_parts(1_700_000_010_000, [0x11; 10])?;
    let prj_b = ProjectId::from_parts(1_700_000_010_001, [0x22; 10])?;
    let prj_chief = ProjectId::from_parts(1_700_000_010_002, [0x33; 10])?;
    let agent_a = AgentId::from_parts(1_700_000_010_003, [0x44; 10])?;
    let src_host = RemoteHostId(se_types::Sha256::from_bytes([0x55; 32]));
    let wild_secret = Arc::new(FixedSecret::new(0x71));
    let narrow_secret = Arc::new(FixedSecret::new(0x72));
    let watch_secret = Arc::new(FixedSecret::new(0x73));
    let at = support::now()?;
    let grant_wild = make_grant(
        dest_fx,
        40,
        dest_host,
        src_host,
        wild_secret.digest,
        RemoteScope {
            targets: Vec::new(),
            verbs: vec![RemoteVerb::List],
        },
        at,
    )?;
    let grant_narrow = make_grant(
        dest_fx,
        50,
        dest_host,
        src_host,
        narrow_secret.digest,
        RemoteScope {
            targets: vec![RemoteTarget {
                project: prj_a.clone(),
                agent: agent_a.clone(),
            }],
            verbs: vec![RemoteVerb::List],
        },
        at,
    )?;
    let grant_watch = make_grant(
        dest_fx,
        60,
        dest_host,
        src_host,
        watch_secret.digest,
        RemoteScope {
            targets: Vec::new(),
            verbs: vec![RemoteVerb::Watch],
        },
        at,
    )?;
    let (mut d, l) = support::direct(dest_fx)?;
    register_project(dest_fx, &mut d, &l, &prj_a, "repo-a", &repo_a)?;
    register_project(dest_fx, &mut d, &l, &prj_b, "repo-b", &repo_b)?;
    seed_project_records(dest_fx, &mut d, &l, &prj_a, &agent_a, &prj_chief)?;
    insert_grant(dest_fx, &mut d, &l, &grant_wild, "g-wild")?;
    insert_grant(dest_fx, &mut d, &l, &grant_narrow, "g-narrow")?;
    insert_grant(dest_fx, &mut d, &l, &grant_watch, "g-watch")?;
    d.close()?;
    drop(l);
    Ok(Seeded {
        repo_a,
        prj_a,
        prj_b,
        prj_chief,
        wild_secret,
        narrow_secret,
        watch_secret,
        grant_wild,
        grant_narrow,
        grant_watch,
    })
}

fn seed_project_records(
    dest_fx: &Fixture,
    d: &mut SqliteDirect,
    l: &Lease,
    prj_a: &ProjectId,
    agent_a: &AgentId,
    prj_chief: &ProjectId,
) -> Check {
    let prj_a_owner = dest_fx.admission(
        Scope::Project(prj_a.clone()),
        Actor::Human(dest_fx.owner.clone()),
    );
    d.append(
        dest_fx.batch(
            prj_a_owner.clone(),
            Some(fixture::request("agent-a")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(agent_a.clone()),
                kind: PrincipalKind::Agent,
                name: "worker-a".into(),
                role: "worker".into(),
                owner: dest_fx.owner.clone(),
                ephemeral: None,
                created_by: None,
                expected: Expected::Absent,
            }],
        )?,
        l,
    )?;
    d.append(
        dest_fx.batch(
            prj_a_owner,
            Some(fixture::request("secret-msg")?),
            vec![EventBody::MessageSent {
                message: fixture::message()?,
                recipient: Actor::Agent(agent_a.clone()),
                body: InputText::Inline("SECRET_REMOTE_LEAK_CANARY_9999".into()),
                kind: "note".into(),
                refs: Vec::new(),
                reply_to: None,
                quiet: true,
            }],
        )?,
        l,
    )?;
    d.append(
        dest_fx.batch(
            dest_fx.admission(
                Scope::Project(prj_chief.clone()),
                Actor::Human(dest_fx.owner.clone()),
            ),
            Some(fixture::request("chief-home")?),
            vec![EventBody::CoordinationHomeCreated {
                home: prj_chief.clone(),
                owner: dest_fx.owner.clone(),
                name: "Chief of Staff".into(),
                expected: Expected::Absent,
            }],
        )?,
        l,
    )?;
    Ok(())
}

async fn wait_for_index(
    client: &dyn RemoteClient,
    project: &ProjectId,
) -> Result<RootId, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let reply = client
            .atlas(
                RemoteCallContext::human_device(),
                RemoteAtlas {
                    project: project.clone(),
                    query: RemoteAtlasQuery::Map {
                        options: default_opts(),
                    },
                },
            )
            .await?;
        require(reply.schema == RemoteAtlasResult::SCHEMA, "schema mismatch")?;
        if let RemoteAtlasBody::Map(ref map) = reply.body
            && let Read::Present { value } = &map.answer.data
            && value.current
            && !value.areas.is_empty()
        {
            return Ok(map.answer.index.root.clone());
        }
        require(
            Instant::now() < deadline,
            "timed out waiting for remote Atlas index",
        )?;
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

async fn exercise_find_and_privacy(client: &dyn RemoteClient, prj_a: &ProjectId) -> Check {
    let find_req = |q: &str, search_kind: SearchKind| -> se_types::Result<RemoteAtlas> {
        Ok(RemoteAtlas {
            project: prj_a.clone(),
            query: RemoteAtlasQuery::Find {
                query: QueryText::new(q)?,
                search_kind,
                paths: Vec::new(),
                languages: Vec::new(),
                mode: None,
                order: Default::default(),
                full: false,
                regex: false,
                options: default_opts(),
            },
        })
    };
    let find_res = client
        .atlas(
            RemoteCallContext::human_device(),
            find_req("greet_remote_atlas", SearchKind::All)?,
        )
        .await?;
    require(find_res.body.kind() == RemoteAtlasKind::Find, "find kind")?;
    let find_compact = se_host::atlas_queries::compact(
        &find_res.body.into(),
        16_384,
        false,
        se_host::atlas_queries::Surface::Cli,
    )?
    .ok_or("expected compact find output")?;
    require(
        find_compact.contains("greet_remote_atlas"),
        "find compact missing symbol",
    )?;

    let ansi_res = client
        .atlas(
            RemoteCallContext::human_device(),
            find_req("marker_ansi_payload", SearchKind::Text)?,
        )
        .await?;
    let ansi_compact = se_host::atlas_queries::compact(
        &ansi_res.body.into(),
        16_384,
        false,
        se_host::atlas_queries::Surface::Cli,
    )?
    .ok_or("expected compact ansi output")?;
    require(
        ansi_compact.contains("marker_ansi_payload")
            && !ansi_compact.contains('\x1b')
            && !ansi_compact.contains('\u{202e}'),
        format!("ANSI/BiDi leaked: {ansi_compact:?}"),
    )?;

    for excluded in [
        SearchKind::Message,
        SearchKind::Working,
        SearchKind::Edit,
        SearchKind::Commit,
        SearchKind::Turn,
    ] {
        let mut req = find_req("SECRET_REMOTE_LEAK_CANARY_9999", excluded)?;
        if let RemoteAtlasQuery::Find { options, .. } = &mut req.query {
            options.require_complete = true;
        }
        let err = client
            .atlas(RemoteCallContext::human_device(), req)
            .await
            .err()
            .ok_or(format!(
                "record-only search kind {excluded:?} must be refused rather than returning empty"
            ))?;
        require(
            err.to_string().contains("project records are excluded"),
            format!("unexpected refusal for {excluded:?}: {err}"),
        )?;
    }

    let all_res = client
        .atlas(
            RemoteCallContext::human_device(),
            find_req("SECRET_REMOTE_LEAK_CANARY_9999", SearchKind::All)?,
        )
        .await?;
    let all_json = serde_json::to_string(&all_res)?;
    require(
        !all_json.contains("SECRET_REMOTE_LEAK_CANARY_9999"),
        "private message leaked via SearchKind::All",
    )
}

async fn exercise_other_five_queries(client: &dyn RemoteClient, prj_a: &ProjectId) -> Check {
    let inspect_res = client
        .atlas(
            RemoteCallContext::human_device(),
            RemoteAtlas {
                project: prj_a.clone(),
                query: RemoteAtlasQuery::Inspect {
                    target: AtlasTarget::Auto(QueryText::new("greet_remote_atlas")?),
                    section: None,
                    include_body: true,
                    options: default_opts(),
                },
            },
        )
        .await?;
    require(
        inspect_res.body.kind() == RemoteAtlasKind::Inspect,
        "inspect kind",
    )?;

    let refs_res = client
        .atlas(
            RemoteCallContext::human_device(),
            RemoteAtlas {
                project: prj_a.clone(),
                query: RemoteAtlasQuery::Refs {
                    target: AtlasTarget::Auto(QueryText::new("greet_remote_atlas")?),
                    kinds: Vec::new(),
                    include_name_only: true,
                    options: default_opts(),
                },
            },
        )
        .await?;
    require(refs_res.body.kind() == RemoteAtlasKind::Refs, "refs kind")?;

    let impact_res = client
        .atlas(
            RemoteCallContext::human_device(),
            RemoteAtlas {
                project: prj_a.clone(),
                query: RemoteAtlasQuery::Impact {
                    target: None,
                    diff: Some("HEAD".into()),
                    depth: 2,
                    include_name_only: false,
                    options: default_opts(),
                },
            },
        )
        .await?;
    require(
        impact_res.body.kind() == RemoteAtlasKind::Impact,
        "impact diff kind",
    )?;
    if let RemoteAtlasBody::Impact(ref impact) = impact_res.body {
        require(
            impact.diff.is_some(),
            "expected diff scope on impact --diff HEAD",
        )?;
    }

    let outline_res = client
        .atlas(
            RemoteCallContext::human_device(),
            RemoteAtlas {
                project: prj_a.clone(),
                query: RemoteAtlasQuery::Outline {
                    path: RelativePath::new("src/lib.rs")?,
                    options: default_opts(),
                },
            },
        )
        .await?;
    require(
        outline_res.body.kind() == RemoteAtlasKind::Outline,
        "outline kind",
    )?;

    let changes_res = client
        .atlas(
            RemoteCallContext::human_device(),
            RemoteAtlas {
                project: prj_a.clone(),
                query: RemoteAtlasQuery::Changes {
                    since: ChangeBaseline::RelativeMillis(60 * 60 * 1000),
                    paths: Vec::new(),
                    languages: Vec::new(),
                    options: default_opts(),
                },
            },
        )
        .await?;
    require(
        changes_res.body.kind() == RemoteAtlasKind::Changes,
        "changes kind",
    )?;
    exercise_high_fanout_compact_impact(client, prj_a).await
}

async fn exercise_high_fanout_compact_impact(
    client: &dyn RemoteClient,
    prj_a: &ProjectId,
) -> Check {
    // High-fanout compact impact at small (2 KiB and 4 KiB) budgets must succeed
    // even when typed wire JSON exceeds the old 4 * budget + 8192 formula.
    for budget in [2_048u32, 4_096u32] {
        let mut opts = default_opts();
        opts.byte_budget = budget;
        opts.format = AtlasFormat::Compact;
        let fanout_res = client
            .atlas(
                RemoteCallContext::human_device(),
                RemoteAtlas {
                    project: prj_a.clone(),
                    query: RemoteAtlasQuery::Impact {
                        target: Some(AtlasTarget::Auto(QueryText::new("HubFanoutError")?)),
                        diff: None,
                        depth: 2,
                        include_name_only: false,
                        options: opts,
                    },
                },
            )
            .await?;
        let wire_bytes = serde_json::to_vec(&fanout_res)?.len();
        require(
            wire_bytes < remote_atlas_wire_cap() as usize,
            format!("wire bytes {wire_bytes} exceeded frame cap"),
        )?;
        if budget == 4_096 {
            let old_cap = (budget * 4 + 8_192) as usize;
            require(
                wire_bytes > old_cap,
                format!("fanout regression test must exceed old cap {old_cap}, got {wire_bytes}"),
            )?;
        }
        let compact = se_host::atlas_queries::compact(
            &fanout_res.body.into(),
            budget as usize,
            false,
            se_host::atlas_queries::Surface::Cli,
        )?
        .ok_or("expected compact fanout impact")?;
        require(
            compact.len() <= budget as usize && compact.contains("service_handler_"),
            format!(
                "compact fanout impact invalid at {budget}: len={}",
                compact.len()
            ),
        )?;
    }
    Ok(())
}

struct ListenerHandle {
    addr: std::net::SocketAddr,
    security: Arc<Security>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<se_host::remote::listener::ListenerExit>,
}

fn start_remote_listener(
    dest_fx: &Fixture,
    dest_rt: &HostedRuntime,
    owner: &VerifiedLocalOwner,
    files: Arc<dyn StateFiles>,
    dest_key: Arc<ProtectedCredential>,
    dest_host: RemoteHostId,
) -> Result<ListenerHandle, Box<dyn std::error::Error>> {
    let dest_router = dest_rt.router()?;
    let dest_exec = dest_rt.execution_context();
    let sec_store = Arc::new(SecurityStore::new(
        present(SqliteFactory::open_reader(&dest_fx.options)?)?,
        dest_exec.writer.clone(),
        dest_exec.generation.get(),
        dest_fx.owner.clone(),
    )?);
    let blocking = Arc::new(RemoteBlockingRunner(dest_exec.blocking.clone()));
    let security = Arc::new(Security::new(
        sec_store.clone(),
        &*dest_key,
        dest_exec.generation,
        blocking.clone(),
    )?);
    let cipher = Arc::new(CursorCipher::initialize(
        owner,
        files,
        dest_fx.options.state_directory.clone(),
    )?);
    let service = Arc::new(Service::new(
        dest_router,
        sec_store,
        LivePublisher::new(security.instance())?,
        cipher.clone(),
        dest_host,
    ));
    let listener = ClientListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let addr = listener.address();
    let endpoint = Arc::new(ClientEndpoint {
        security: security.clone(),
        key: dest_key,
        cipher,
        service,
        blocking,
    });
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(listener.serve(endpoint, stop_rx));
    Ok(ListenerHandle {
        addr,
        security,
        stop_tx,
        task,
    })
}

#[test]
fn remote_atlas_readonly_end_to_end_and_security_boundaries() -> Check {
    let initialized = initialize_host_process()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let handle = rt.handle().clone();
    rt.block_on(run_e2e(initialized, handle))
}

async fn run_e2e(initialized: HostProcessInitialization, handle: tokio::runtime::Handle) -> Check {
    let dest_fx = Fixture::new()?;
    support::seed(&dest_fx)?;
    let owner = VerifiedLocalOwner::from_native(
        &dest_fx.admission(Scope::Registry, Actor::Human(dest_fx.owner.clone())),
        &se_core::admission::HumanTerminal::OutsideAgentTree,
    )?;
    let files: Arc<dyn StateFiles> = Arc::new(se_host::state_files::Files::open(
        &dest_fx.options.state_directory,
    )?);
    let dest_key = Arc::new(ProtectedCredential::initialize(
        &owner,
        files.clone(),
        dest_fx
            .options
            .state_directory
            .join("remote-keys")
            .join("host"),
    )?);
    let dest_host = RemoteHostId(se_types::Sha256::from_bytes(dest_key.credential_sha256()));
    let seeded = seed_destination(&dest_fx, dest_host)?;

    let mut dest_rt = HostedRuntime::prepare(
        initialized,
        support::start(&dest_fx)?,
        handle.clone(),
        &bound()?,
    )
    .await?;
    dest_rt.configure(se_config::config_policy::ConfigFile::default())?;
    dest_rt.install_native_atlas()?;
    let hosted_listener = dest_rt.listen(handle.clone(), &bound()?).await?;
    let dest_stop = dest_rt.local_stop();
    let dest_atlas = dest_rt.execution_context().atlas.clone();
    let lh = start_remote_listener(&dest_fx, &dest_rt, &owner, files, dest_key, dest_host)?;

    let consumer = async {
        let result: Check = async {
            let peer = LoopbackPeer {
                security: lh.security.clone(),
            };
            let connector = ClientConnector::new(Arc::new(peer.clone()));
            let route = RemoteRoute {
                forward: None,
                address: lh.addr,
                host: dest_host,
            };
            let wild_client = connector
                .connect(
                    route.clone(),
                    machine_session(&seeded.grant_wild)?,
                    seeded.wild_secret.clone(),
                )
                .await?;
            let root_a = wait_for_index(&*wild_client, &seeded.prj_a).await?;
            exercise_find_and_privacy(&*wild_client, &seeded.prj_a).await?;
            exercise_other_five_queries(&*wild_client, &seeded.prj_a).await?;
            calls_and_coverage::exercise(&*wild_client, &seeded.prj_a).await?;
            older_host::verify_older_host_is_named(&peer, &route, &seeded).await?;
            authorship::verify_edit_authorship_redaction(
                &dest_fx,
                &dest_atlas,
                &*wild_client,
                &seeded,
                &root_a,
            )
            .await?;
            scope::verify_narrow_scope(&connector, &route, &seeded).await?;
            scope::verify_watch_chief_and_revoke(
                &connector,
                &route,
                &lh.security,
                owner,
                &seeded,
                &*wild_client,
            )
            .await?;
            let _ = wild_client.close().await;
            Ok(())
        }
        .await;
        let _ = lh.stop_tx.send(true);
        dest_stop.request();
        result
    };
    let (exit, result) = join(dest_rt.serve(hosted_listener), consumer).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), lh.task).await;
    let _ = exit.finish(&bound()?).await;
    result
}
