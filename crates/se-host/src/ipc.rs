use crate::ClaudeHookInput;
use se_types::{ApiVersion, Generation, HostEpoch, IdempotencyKey, NativePath, Secret};
use std::num::NonZeroU32;
#[cfg(unix)]
pub type BorrowedChannel<'a> = std::os::fd::BorrowedFd<'a>;
#[cfg(windows)]
pub type BorrowedChannel<'a> = std::os::windows::io::BorrowedHandle<'a>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcEndpoint {
    UnixSocket(NativePath),
    WindowsPipe(String),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointRecord {
    pub schema: u16,
    pub address: IpcEndpoint,
    pub epoch: HostEpoch,
    pub generation: Generation,
    pub kind: crate::HostKind,
    pub listener_port: Option<u16>,
    pub api: ApiVersion,
    pub package_version: String,
    pub image_sha256: se_types::Sha256,
}
pub struct PeerProof {
    pub(crate) native: se_proc::native_ipc::NativeIpcPeer,
}
impl PeerProof {
    pub fn native(&self) -> &se_proc::native_ipc::NativeIpcPeer {
        &self.native
    }
}
pub struct NativeIpcPlatform;
impl NativeIpcPlatform {
    pub fn peer_bounded(
        &self,
        channel: BorrowedChannel<'_>,
        bound: &se_proc::native_ipc::IpcIoBound,
    ) -> se_types::Result<PeerProof> {
        se_proc::native_ipc::observe_ipc_peer_bounded(
            channel,
            se_proc::native_ipc::IpcPeerSide::Client,
            bound,
        )
        .map(|native| PeerProof { native })
        .map_err(crate::client::lease::native_error)
    }
    /// The server must be the endpoint's exact process instance and image. The
    /// same live instance on another image is a host an upgrade left running.
    pub fn verify_server_bounded(
        &self,
        channel: BorrowedChannel<'_>,
        endpoint: &EndpointRecord,
        bound: &se_proc::native_ipc::IpcIoBound,
    ) -> se_types::Result<PeerProof> {
        let owner = &endpoint.epoch.owner;
        let map_err = |err| {
            if se_proc::native_ipc::verify_ipc_stop_server(channel, owner, bound).is_ok() {
                crate::host_process::replaced_executable(owner.fields().pid.get()).with_cause(err)
            } else {
                crate::client::lease::native_error(err)
            }
        };
        let native = se_proc::native_ipc::observe_ipc_peer_bounded(
            channel,
            se_proc::native_ipc::IpcPeerSide::Server,
            bound,
        )
        .map_err(map_err)?;
        native
            .verify_instance(owner, endpoint.image_sha256)
            .map_err(map_err)?;
        Ok(PeerProof { native })
    }
}
#[derive(Clone, Debug)]
pub struct ServerChallenge {
    pub version: ApiVersion,
    pub epoch: HostEpoch,
    pub nonce: [u8; 32],
    pub image_sha256: se_types::Sha256,
}
pub const MAX_CAPABILITIES: usize = 32;
pub const MAX_CAPABILITY_LEN: usize = 64;
pub const CAPABILITY_IPC_CAPABILITIES: &str = "ipc.capabilities";
/// The host accepts `session.publish_turn`.
pub const CAPABILITY_SESSION_PUBLISH_TURN: &str = "session.publish_turn";
/// The host accepts the external `session_activity` request and gates `mail_wait` on it.
pub const CAPABILITY_SESSION_ACTIVITY: &str = "session.activity";
/// The host accepts `tool_approval_list` and `tool_approval_decide`, and its approvals
/// carry `summary_complete` and the redacted `request`.
pub const CAPABILITY_TOOL_APPROVALS: &str = "tool_approvals";
/// An approval ID stands for one parked request and is never used again, a request
/// without its own action is incomplete, approvals carry `grant`, and
/// `tool_approval_decide` accepts `exact_id`.
pub const CAPABILITY_TOOL_APPROVALS_BOUND: &str = "tool_approvals.bound";
/// The host answers `project.status` with `all`, paged by `cursor` and `limit`, and
/// `harness.list` for the Owner, whose rows describe each harness's launch and whether
/// this host can start it.
pub const CAPABILITY_IPC_OWNER_QUERIES: &str = "ipc.owner_queries";
/// `agent.list` accepts `only_temp` and `only_active`, applied before the page limit, and
/// `state` follows an external agent's seat.
pub const CAPABILITY_AGENT_LIST_FILTERS: &str = "agent.list_filters";
/// The host refuses a stop marked `if_idle` while anything is live, reports temporary
/// agents that outlived a stopped parent, accepts turns with some usage counts missing,
/// and lets an Owner connect while an agent launch is being recorded.
pub const CAPABILITY_HOST_ALWAYS_ON: &str = "host.always_on";
/// An ACP request is shown as sent and says when an earlier update disagrees, an
/// update that changes a waiting call ends its approval, `request` carries `options`
/// and `redacted_paths`, and `tool_approval_decide` accepts `option_id`.
pub const CAPABILITY_TOOL_APPROVALS_ACP_EXACT: &str = "tool_approvals.acp_exact";
/// The host resolves built-in harness names on `project.init` and accepts per-agent
/// `profile`, `external`, and `no_provider_mcp`.
pub const CAPABILITY_PROJECT_INIT_OPTIONS: &str = "project.init_options";
/// The host accepts `config.set` and `config.get` for `agent.<AGENT>.external`.
pub const CAPABILITY_AGENT_EXTERNAL_CONFIG: &str = "agent.external_config";
/// The host enforces optimistic-concurrency preconditions (`expected_session_id` on
/// `agent.stop`, `expected_harness`/`expected_model`/`expected_profile` on `agent.launch`,
/// and `session_id` on external `session_activity` and `mail_wait`).
pub const CAPABILITY_SESSION_PRECONDITIONS: &str = "session.preconditions";
/// The host accepts `temporary`, `idle_ttl_seconds` and `can_create` on `agent.create`,
/// and `delegate.cancel` retires a temporary external agent.
pub const CAPABILITY_AGENT_TEMPORARY_EXTERNAL: &str = "agent.temporary_external";
/// Temporary helpers of an external agent stop when its seat is revoked, retired, or
/// dropped without reconnecting within the grace.
pub const CAPABILITY_EXTERNAL_PARENT_CASCADE: &str = "external.parent_cascade";
/// Agent rows and events carry `creator_session_id`, `delegate.cancel` accepts
/// `expected_creator_session_id`, and a caller whose session ended starts nothing.
pub const CAPABILITY_SESSION_PROVENANCE: &str = "session.provenance";
/// The long-poll IPC exchange carries `message.wait`, so an `mcp --stdio` seat can wait
/// for mail with `stateengine_msg_wait`.
pub const CAPABILITY_MCP_MSG_WAIT: &str = "mcp.msg_wait";
/// `delegation.allow` and `delegation.remote_allow` take named ACP harnesses, and
/// `config.get` tells an unset list from an empty one.
pub const CAPABILITY_DELEGATION_HARNESS_ALLOW: &str = "delegation.harness_allow";
/// An ACP agent's form waits in the approval queue with the grant `elicitation_form`,
/// and `tool_approval_decide` accepts `form_response`.
pub const CAPABILITY_ACP_ELICITATION_FORM: &str = "acp.elicitation_form";
/// The Owner reads and answers approvals of paired machines through
/// `remote_approval_list` and `remote_approval_decide`, and `remote.list`
/// tells the Owner what waits on each remote agent, or that it is unknown.
pub const CAPABILITY_REMOTE_APPROVALS: &str = se_types::remote::REMOTE_APPROVALS;
/// An agent that starts a helper with `remote.delegate` gets one `done` mail
/// when that helper ends, as with a local `delegate.start`.
pub const CAPABILITY_REMOTE_HELPER_NOTICE: &str = se_types::remote::REMOTE_HELPER_NOTICE;
/// The host accepts `agent.configure` to atomically update a saved agent's
/// harness, model, reasoning effort, permission profile, and/or role, and
/// isolates resumed conversations across harness switches.
pub const CAPABILITY_AGENT_CHANGE_HARNESS: &str = "agent.change_harness";
/// Saved agents carry a first-class `role` set at `agent.create`, updated via
/// `config.set agent.<AGENT>.role` or `agent.configure`, preserved across
/// renames, shown on status/list/receipts, and included in every managed start.
pub const CAPABILITY_AGENT_ROLE: &str = "agent.role";
/// `agent.export`, `agent.move` and `agent.import` carry one saved agent
/// between data homes.
pub const CAPABILITY_AGENT_TRANSFER: &str = "agent.transfer";
/// Every `se.error/v1` envelope includes `committed: "no" | "yes" | "unknown"`.
pub const CAPABILITY_ERRORS_COMMITTED: &str = "errors.committed";
/// `project.init` accepts `no_config_write` to register a project without touching home `config.toml`.
pub const CAPABILITY_INIT_NO_CONFIG_WRITE: &str = "init.no_config_write";
/// `se mcp --stdio --as <agent>` accepts `--no-role` to omit the saved agent role from MCP `initialize` instructions.
pub const CAPABILITY_MCP_NO_ROLE: &str = "mcp.no_role";
/// Host accepts `CliSelections.folder` and expanded `Language::Named` variants on Atlas IPC replies.
pub const CAPABILITY_ATLAS_ASK: &str = "atlas.ask";
/// Host accepts optional `prepared_image` metadata on `OwnerInput::Add`.
pub const CAPABILITY_REMOTE_PREPARED_IMAGE: &str = "remote.prepared_image";
/// `agent.stop` accepts `if_idle: true` to atomically refuse stopping an agent that is at work,
/// and `state-conflict` refusals on conditional `agent.stop` carry structured `stop_conflict` detail.
pub const CAPABILITY_AGENT_STOP_IF_IDLE: &str = "agent.stop_if_idle";
pub const HOST_CAPABILITIES: &[&str] = &[
    CAPABILITY_IPC_CAPABILITIES,
    crate::events::EVENTS_SUBSCRIBE_CAPABILITY,
    CAPABILITY_SESSION_PUBLISH_TURN,
    CAPABILITY_SESSION_ACTIVITY,
    CAPABILITY_TOOL_APPROVALS,
    CAPABILITY_TOOL_APPROVALS_BOUND,
    CAPABILITY_TOOL_APPROVALS_ACP_EXACT,
    CAPABILITY_PROJECT_INIT_OPTIONS,
    CAPABILITY_AGENT_EXTERNAL_CONFIG,
    CAPABILITY_SESSION_PRECONDITIONS,
    CAPABILITY_AGENT_TEMPORARY_EXTERNAL,
    CAPABILITY_EXTERNAL_PARENT_CASCADE,
    CAPABILITY_SESSION_PROVENANCE,
    CAPABILITY_MCP_MSG_WAIT,
    CAPABILITY_DELEGATION_HARNESS_ALLOW,
    CAPABILITY_IPC_OWNER_QUERIES,
    crate::events::EVENTS_LIVE_UPDATES_CAPABILITY,
    CAPABILITY_AGENT_LIST_FILTERS,
    CAPABILITY_HOST_ALWAYS_ON,
    CAPABILITY_ACP_ELICITATION_FORM,
    CAPABILITY_REMOTE_APPROVALS,
    CAPABILITY_REMOTE_HELPER_NOTICE,
    CAPABILITY_AGENT_CHANGE_HARNESS,
    CAPABILITY_AGENT_ROLE,
    CAPABILITY_AGENT_TRANSFER,
    CAPABILITY_ERRORS_COMMITTED,
    CAPABILITY_INIT_NO_CONFIG_WRITE,
    CAPABILITY_MCP_NO_ROLE,
    CAPABILITY_ATLAS_ASK,
    CAPABILITY_REMOTE_PREPARED_IMAGE,
    CAPABILITY_AGENT_STOP_IF_IDLE,
];

pub struct ClientHello {
    pub version: ApiVersion,
    pub expected_generation: Option<Generation>,
    pub maximum_reply_bytes: NonZeroU32,
    pub authority: PresentedAuthority,
    pub client_capabilities: Option<Vec<String>>,
}
pub enum PresentedAuthority {
    OwnerProof {
        nonce: [u8; 32],
        mac: Secret,
    },
    Session(Secret),
    Launch(Secret),
    /// Request an identity-free connection scoped to the native caller's cwd.
    GuestBootstrap(se_types::NativePath),
    /// Renew the original session after expiry using its native process custody.
    SessionBootstrap(Secret),
    /// A short-lived ticket issued for this native connection.
    Lease(Secret),
    /// Open a pending external seat claim bound to native peer/birth, nonce, and generation.
    ExternalClaim(Box<crate::external::ExternalClaimBootstrap>),
    /// An owner-approved external seat capability, strictly held in transport process memory.
    ExternalSession(Secret),
}
#[derive(Clone, Debug)]
pub struct ConnectionTicket {
    pub project: se_types::ProjectId,
    pub agent: Option<se_types::AgentId>,
    pub session: Option<se_types::SessionId>,
    pub secret: std::sync::Arc<Secret>,
    pub lifetime_ms: u64,
}
#[derive(Clone, Debug)]
pub struct ServerHello {
    pub version: ApiVersion,
    pub epoch: HostEpoch,
    pub generation: Generation,
    pub maximum_reply_bytes: NonZeroU32,
    pub lease: Option<ConnectionTicket>,
    pub package_version: Option<String>,
    pub store_id: Option<String>,
    pub capabilities: Option<Vec<String>>,
}
pub struct AuthorizedConnection {
    pub(crate) _private: (),
}
pub struct RawOperation {
    pub name: String,
    pub arguments: serde_json::Value,
    /// Raw ingress only: the registry decoder requires this for every public
    /// mutation before admission; None is legal only for reads or the closed
    /// natural-key capture/marker exception, never an admitted keyless write.
    pub key: Option<IdempotencyKey>,
}
pub struct OperationOutput {
    pub schema: String,
    pub value: serde_json::Value,
    pub window: Option<se_types::Window>,
}
pub enum IpcRequest {
    Adopt(crate::adoption::Input),
    #[cfg(feature = "remote")]
    RemoteOwner(Box<crate::remote::OwnerInput>),
    External(Box<crate::external::ExternalRequest>),
    Subscribe(Box<crate::events::SubscribeRequest>),
    Operation(RawOperation),
    Hook(ClaudeHookInput),
}
pub struct IpcEnvelope {
    pub version: ApiVersion,
    pub request_id: u64,
    pub generation: Generation,
    pub authority: Option<PresentedAuthority>,
    /// Native CLI console observation. Owner MAC plus a matching native peer
    /// check are required before it can establish human presence.
    pub presence: Option<crate::client::presence::OwnerPresence>,
    /// Raw CLI route metadata, decoded by the core's sole CliSelections DTO
    /// inside the admitted snapshot. Never merged into MCP operation inputs;
    /// hooks carry None and a supplied filter never widens authority.
    pub cli_selections: Option<serde_json::Value>,
    pub request: IpcRequest,
}
pub struct IpcResponse {
    pub version: ApiVersion,
    pub request_id: u64,
    pub generation: Generation,
    pub result: IpcResult,
}
pub enum IpcResult {
    Output(Box<OperationOutput>),
    #[cfg(feature = "remote")]
    Bootstrap(Box<crate::remote::BootstrapSession>),
    Error(se_types::ErrorEnvelope),
}
impl From<OperationOutput> for IpcResult {
    fn from(output: OperationOutput) -> Self {
        Self::Output(Box::new(output))
    }
}
#[cfg(feature = "remote")]
impl From<crate::remote::OwnerOutput> for IpcResult {
    fn from(output: crate::remote::OwnerOutput) -> Self {
        match output {
            crate::remote::OwnerOutput::Plain(plain) => Self::Output(plain),
            crate::remote::OwnerOutput::Bootstrap(session) => Self::Bootstrap(session),
        }
    }
}

#[cfg(feature = "listener")]
#[path = "ipc/listener.rs"]
mod listener;
#[cfg(feature = "listener")]
pub use listener::*;

/// Downgrade newly added Atlas wire fields and enum variants when replying
/// to an older client that did not advertise `CAPABILITY_ATLAS_ASK`.
#[cfg(feature = "listener")]
pub(crate) fn downgrade_legacy_atlas_output(output: &mut se_core::ops::AnyOutput) {
    use se_core::ops::{AnyOutput, AskReply};
    use se_types::remote::RemoteAtlasBody;
    match output {
        AnyOutput::AtlasFind(v) => downgrade_find(&mut v.value.answer),
        AnyOutput::AtlasOutline(v) => downgrade_outline(&mut v.value.answer),
        AnyOutput::AtlasRefs(v) => downgrade_refs(&mut v.value.answer),
        AnyOutput::AtlasImpact(v) => downgrade_impact(&mut v.value.answer, v.value.diff.as_mut()),
        AnyOutput::AtlasChanges(v) => downgrade_index(&mut v.value.answer.index),
        AnyOutput::AtlasMap(v) => downgrade_index(&mut v.value.answer.index),
        AnyOutput::AtlasInspect(v) => downgrade_inspect(
            &mut v.value.focus,
            v.value.outline.as_mut(),
            v.value.refs.as_mut(),
            v.value.impact.as_mut(),
            v.value.changes.as_mut(),
        ),
        AnyOutput::AtlasAsk(v) => {
            for answer in &mut v.value.answers {
                match &mut answer.reply {
                    AskReply::Find(found) => downgrade_find(&mut found.answer),
                    AskReply::Inspect(inspect) => downgrade_inspect(
                        &mut inspect.focus,
                        inspect.outline.as_mut(),
                        inspect.refs.as_mut(),
                        inspect.impact.as_mut(),
                        inspect.changes.as_mut(),
                    ),
                    AskReply::Trace(trace) => downgrade_index(&mut trace.answer.index),
                    AskReply::Files(_) | AskReply::Refused(_) => {}
                }
            }
        }
        AnyOutput::ProjectStatus(v) => {
            if let Some(summary) = &mut v.value.atlas.summary {
                downgrade_index(summary);
            }
        }
        AnyOutput::RemoteAtlas(v) => match &mut v.value {
            RemoteAtlasBody::Find(f) => downgrade_find(&mut f.answer),
            RemoteAtlasBody::Outline(o) => downgrade_outline(&mut o.answer),
            RemoteAtlasBody::Refs(r) => downgrade_refs(&mut r.answer),
            RemoteAtlasBody::Impact(i) => downgrade_impact(&mut i.answer, i.diff.as_mut()),
            RemoteAtlasBody::Changes(c) => downgrade_index(&mut c.answer.index),
            RemoteAtlasBody::Map(m) => downgrade_index(&mut m.answer.index),
            RemoteAtlasBody::Inspect(i) => downgrade_inspect(
                &mut i.focus,
                i.outline.as_mut(),
                i.refs.as_mut(),
                i.impact.as_mut(),
                i.changes.as_mut(),
            ),
            RemoteAtlasBody::Trace(t) => downgrade_index(&mut t.answer.index),
            RemoteAtlasBody::Coverage(c) => downgrade_index(&mut c.answer.index),
        },
        _ => {}
    }
}

#[cfg(feature = "listener")]
pub(crate) fn downgrade_legacy_atlas_error(
    mut error: se_types::SeError,
    supports_atlas_ask: bool,
) -> se_types::SeError {
    if supports_atlas_ask {
        return error;
    }
    if let se_types::Detail::AtlasNoSuchFolder(detail) = error.body.detail() {
        let path = detail.path.clone();
        error.body = error.body.with_detail(se_types::Detail::AtlasPathUnknown(
            se_types::details::AtlasPathUnknown { path },
        ));
    }
    error
}

#[cfg(feature = "listener")]
fn downgrade_index(index: &mut se_types::code::IndexSummary) {
    index
        .coverage
        .reasons
        .retain(|reason| *reason != se_types::code::CoverageReason::OtherFolder);
    index.coverage.untied_lines = None;
    index.coverage.said_lines = None;
    index.coverage.type_read = None;
}

#[cfg(feature = "listener")]
fn downgrade_candidate(candidate: &mut se_types::code::InspectCandidate) {
    candidate.container = None;
    candidate.uses = None;
    candidate.blocks.clear();
    candidate.more_blocks = 0;
    candidate.apart = false;
}

#[cfg(feature = "listener")]
fn downgrade_outline(answer: &mut se_types::code::Answer<se_types::Read<se_types::code::Outline>>) {
    downgrade_index(&mut answer.index);
    if let se_types::Read::Present { value } = &mut answer.data {
        value.link = false;
        if matches!(value.language, Some(se_types::code::Language::Named(_))) {
            value.language = None;
        }
        for symbol in &mut value.symbols {
            symbol.members = None;
        }
    }
}

#[cfg(feature = "listener")]
fn downgrade_find(
    answer: &mut se_types::code::Answer<se_types::Read<se_types::code::SearchResults>>,
) {
    downgrade_index(&mut answer.index);
    if let se_types::Read::Present { value } = &mut answer.data {
        for hit in value.page.items_mut() {
            if let se_types::code::HitTarget::Code(code) = &mut hit.target {
                code.enclosing_name = None;
            }
            hit.reason.matched.clear();
        }
        if let Some(stats) = &mut value.text {
            stats.matches = 0;
            stats.matches_at_least = false;
            stats.guesses = 0;
            stats.lower_ranked_files = 0;
        }
    }
}

#[cfg(feature = "listener")]
fn downgrade_refs(
    answer: &mut se_types::code::Answer<
        se_types::Read<se_types::Page<se_types::code::ReferenceHit>>,
    >,
) {
    downgrade_index(&mut answer.index);
    if let se_types::Read::Present { value } = &mut answer.data {
        for hit in value.items_mut() {
            if let se_types::code::ReferenceHit::Code(site) = hit {
                site.in_test = None;
            }
        }
    }
}

#[cfg(feature = "listener")]
fn downgrade_impact(
    answer: &mut se_types::code::Answer<se_types::Read<se_types::code::Impact>>,
    diff: Option<&mut se_types::code::DiffScope>,
) {
    downgrade_index(&mut answer.index);
    if let Some(scope) = diff {
        for symbol in &mut scope.symbols {
            downgrade_candidate(symbol);
        }
        scope.names.clear();
        scope.more_names = false;
    }
}

#[cfg(feature = "listener")]
fn downgrade_inspect(
    focus: &mut Option<se_types::code::InspectFocus>,
    outline: Option<&mut se_types::code::Answer<se_types::Read<se_types::code::Outline>>>,
    refs: Option<
        &mut se_types::code::Answer<se_types::Read<se_types::Page<se_types::code::ReferenceHit>>>,
    >,
    impact: Option<&mut se_types::code::Answer<se_types::Read<se_types::code::Impact>>>,
    changes: Option<
        &mut se_types::code::Answer<se_types::Read<se_types::Page<se_types::code::CodeChange>>>,
    >,
) {
    if let Some(focus) = focus {
        match focus {
            se_types::code::InspectFocus::Definition(def) => {
                downgrade_candidate(&mut def.candidate);
                def.also.clear();
                def.also_total = 0;
            }
            se_types::code::InspectFocus::Candidates { items, members, .. } => {
                for item in items {
                    downgrade_candidate(item);
                }
                *members = 0;
            }
        }
    }
    if let Some(outline) = outline {
        downgrade_outline(outline);
    }
    if let Some(refs) = refs {
        downgrade_refs(refs);
    }
    if let Some(impact) = impact {
        downgrade_impact(impact, None);
    }
    if let Some(changes) = changes {
        downgrade_index(&mut changes.index);
    }
}

#[cfg(all(test, feature = "listener"))]
mod legacy_compat_tests {
    use super::*;
    use se_core::ops::{AnyOutput, AtlasFindOutput, AtlasOutlineOutput};
    use se_types::{Page, Read, Result, code::*};

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyTextSearchStats {
        scanned_files: u32,
        matching_files: u32,
        binary_files: u32,
        non_utf8_files: u32,
        oversized_files: u32,
        changed_files: u32,
        unavailable_files: u32,
        time_limited_files: u32,
        line_limited_files: u32,
        omitted_matches: u64,
    }

    #[test]
    fn downgrade_legacy_languages_strips_named_only() -> Result<()> {
        assert!(crate::HOST_CAPABILITIES.contains(&crate::CAPABILITY_ATLAS_ASK));
        assert!(crate::HOST_CAPABILITIES.contains(&crate::CAPABILITY_AGENT_STOP_IF_IDLE));
        assert!(crate::HOST_CAPABILITIES.len() <= 32);

        let project = se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let root = RootId::from_parts(1_700_000_000_000, [2; 10])?;
        let make = |lang: Language| -> Result<AnyOutput> {
            Ok(AtlasOutlineOutput {
                answer: Answer {
                    index: IndexSummary {
                        project: project.clone(),
                        root: root.clone(),
                        epoch: None,
                        generation: None,
                        state: IndexState::Current,
                        coverage: Coverage::default(),
                        memory: None,
                        worktree: None,
                    },
                    epoch_retired: false,
                    snapshot_advanced: false,
                    data: Read::Present {
                        value: Outline {
                            file: CodePointer {
                                file: FileId([3; 16]),
                                path: RelativePath::new("a.rb")?,
                                span: None,
                                content_hash: None,
                                freshness: SnapshotFreshness::Current,
                            },
                            link: false,
                            language: Some(lang),
                            symbols: Vec::new(),
                            records: Vec::new(),
                            coverage: FileCoverage::Indexed,
                            complete: true,
                            next: None,
                        },
                    },
                },
            }
            .into())
        };

        let mut ruby = make(Language::parse("ruby")?)?;
        downgrade_legacy_atlas_output(&mut ruby);
        match ruby {
            AnyOutput::AtlasOutline(v) => match v.value.answer.data {
                Read::Present { value } => assert_eq!(value.language, None),
                _ => panic!("expected present outline"),
            },
            _ => panic!("expected AtlasOutline"),
        }

        let mut rust = make(Language::Rust)?;
        downgrade_legacy_atlas_output(&mut rust);
        match rust {
            AnyOutput::AtlasOutline(v) => match v.value.answer.data {
                Read::Present { value } => assert_eq!(value.language, Some(Language::Rust)),
                _ => panic!("expected present outline"),
            },
            _ => panic!("expected AtlasOutline"),
        }
        Ok(())
    }

    fn sample_find_output() -> Result<AnyOutput> {
        let project = se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
        let root = RootId::from_parts(1_700_000_000_000, [2; 10])?;
        let hit = SearchHit {
            target: HitTarget::Code(CodeHit {
                pointer: CodePointer {
                    file: FileId([4; 16]),
                    path: RelativePath::new("src/lib.rs")?,
                    span: None,
                    content_hash: None,
                    freshness: SnapshotFreshness::Current,
                },
                symbol: None,
                name: "demo".into(),
                kind: Some(SymbolKind::Function),
                method: FindMethod::Text,
                accuracy: Some(Accuracy::LexicalBinding),
                enclosing_name: Some("outer".into()),
            }),
            reason: HitReason {
                mode: SearchMode::Literal,
                match_tier: 1,
                last_touch_unix_ms: None,
                edited_by: None,
                cited_messages: 0,
                text_only: true,
                related: true,
                matched: vec!["demo".into()],
            },
            rank_version: 1,
            body: None,
        };
        let page = Page::new(
            vec![hit],
            serde_json::from_value(serde_json::json!({
                "limit": 20,
                "complete": true,
                "omitted": {"count": 0, "reason": null}
            }))
            .map_err(|e| se_types::SeError::invalid("window", &e.to_string()))?,
            None,
        )?;
        let mut coverage = Coverage::default();
        coverage.reasons.push(CoverageReason::OtherFolder);
        coverage.untied_lines = Some(3);
        coverage.said_lines = Some((4, true));
        coverage.type_read = Some(("Foo".into(), 1));
        Ok(AtlasFindOutput {
            answer: Answer {
                index: IndexSummary {
                    project,
                    root,
                    epoch: None,
                    generation: None,
                    state: IndexState::Current,
                    coverage,
                    memory: None,
                    worktree: None,
                },
                epoch_retired: false,
                snapshot_advanced: false,
                data: Read::Present {
                    value: SearchResults {
                        mode: SearchMode::Literal,
                        fallback_from: None,
                        page,
                        truncated_candidates: Some(0),
                        full: false,
                        bodies_omitted: 0,
                        text: Some(TextSearchStats {
                            scanned_files: 5,
                            matching_files: 1,
                            binary_files: 0,
                            non_utf8_files: 0,
                            oversized_files: 0,
                            changed_files: 0,
                            unavailable_files: 0,
                            time_limited_files: 0,
                            line_limited_files: 0,
                            omitted_matches: 0,
                            matches: 7,
                            matches_at_least: true,
                            guesses: 2,
                            lower_ranked_files: 3,
                        }),
                    },
                },
            },
        }
        .into())
    }

    #[test]
    fn downgrade_legacy_atlas_find_matches_base_text_search_stats_schema() -> Result<()> {
        let mut output = sample_find_output()?;
        downgrade_legacy_atlas_output(&mut output);
        let AnyOutput::AtlasFind(found) = output else {
            panic!("expected AtlasFind");
        };
        let wire = serde_json::to_value(&found.value)
            .map_err(|e| se_types::SeError::invalid("find wire", &e.to_string()))?;
        let text_stats = wire["data"]["value"]["text"].clone();
        let legacy: LegacyTextSearchStats = serde_json::from_value(text_stats)
            .map_err(|e| se_types::SeError::invalid("legacy stats", &e.to_string()))?;
        assert_eq!(legacy.scanned_files, 5);
        assert_eq!(legacy.matching_files, 1);
        assert_eq!(
            (
                legacy.binary_files,
                legacy.non_utf8_files,
                legacy.oversized_files,
                legacy.changed_files,
                legacy.unavailable_files,
                legacy.time_limited_files,
                legacy.line_limited_files,
                legacy.omitted_matches,
            ),
            (0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert!(
            wire["data"]["value"]["page"]["items"][0]["target"]["Code"]
                .get("enclosing_name")
                .is_none()
        );
        assert!(
            wire["data"]["value"]["page"]["items"][0]["reason"]
                .get("matched")
                .is_none()
        );
        let cov = &wire["index"]["coverage"];
        assert!(cov.get("untied_lines").is_none());
        assert!(cov.get("said_lines").is_none());
        assert!(cov.get("type_read").is_none());
        assert!(
            cov["reasons"]
                .as_array()
                .is_some_and(|reasons| !reasons.iter().any(|r| r == "OtherFolder"))
        );
        Ok(())
    }

    #[test]
    fn downgrade_legacy_atlas_error_maps_no_such_folder_for_legacy_clients_only() -> Result<()> {
        let make_err = || {
            se_types::SeError::new(se_types::Detail::AtlasNoSuchFolder(
                se_types::details::AtlasNoSuchFolder {
                    path: "missing/dir".into(),
                },
            ))
            .with_committed(se_types::ErrorCommitted::Unknown)
            .with_cause(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing dir",
            ))
        };

        let modern = downgrade_legacy_atlas_error(make_err(), true);
        assert!(matches!(
            modern.body.detail(),
            se_types::Detail::AtlasNoSuchFolder(d) if d.path == "missing/dir"
        ));
        assert_eq!(modern.body.committed(), se_types::ErrorCommitted::Unknown);
        assert!(modern.cause.is_some());

        let legacy = downgrade_legacy_atlas_error(make_err(), false);
        assert!(matches!(
            legacy.body.detail(),
            se_types::Detail::AtlasPathUnknown(d) if d.path == "missing/dir"
        ));
        assert_eq!(legacy.body.committed(), se_types::ErrorCommitted::Unknown);
        assert!(legacy.cause.is_some());
        Ok(())
    }
}
