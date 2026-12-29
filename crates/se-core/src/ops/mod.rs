//! The operation list for the executable wave-one surface. Later waves add their
//! production operations here; no placeholder handlers or phantom tools are exposed.
pub mod administration;
pub mod atlas;
pub mod atlas_coverage;
pub mod atlas_hook;
pub use atlas::*;
pub use atlas_coverage::{AtlasCoverage, AtlasCoverageOutput};
pub use atlas_hook::{AtlasAugment, AtlasHookOutput, AtlasHookTarget};
pub mod assignment;
pub use assignment::{
    AssignmentAction, AssignmentFilter, AssignmentList, AssignmentPage, AssignmentWrite,
    AssignmentWriteOutput,
};
pub mod captain;
pub mod captain_nudge;
pub use crate::chief::{
    ChiefAttach, ChiefAttachOutput, ChiefInit, ChiefInitOutput, ChiefLaunch, ChiefLaunchOutput,
    ChiefResume, ChiefResumeOutput, ChiefRevoke, ChiefRevokeOutput, ChiefShow, ChiefShowOutput,
    ChiefStatus, ChiefStatusOutput, ChiefStop, ChiefStopOutput,
    directive::{ChiefAssign, ChiefDismiss, ChiefEscalate, ChiefRead, ChiefSend, ChiefWake},
    inbox::{ChiefInbox, ChiefInboxOutput},
};
pub use captain::{
    CaptainClear, CaptainClearOutput, CaptainSet, CaptainSetOutput, CaptainShow, CaptainShowOutput,
};
pub mod client;
pub use client::ClientWatchCall;
pub mod remote;
pub use remote::{
    RemoteAtlasCall, RemoteAtlasOutput, RemoteDelegateCall, RemoteDelegateOutput, RemoteLaunchCall,
    RemoteLaunchOutput, RemoteListCall, RemoteListOutput, RemotePrepareSendCall, RemoteSendCall,
    RemoteSendOutput, RemoteSendPreparation, RemoteStopCall, RemoteStopOutput, RemoteWatchCall,
    RemoteWatchOutput,
};
pub mod continuity;
pub mod credential_recover;
pub use continuity::{
    HandoffExport, HandoffOutput, Resume, ResumeOutput, SessionContextOutput, SessionContextRequest,
};
pub use credential_recover::{CredentialRecover, CredentialRecoverOutput};
pub mod adoption;
pub mod agent;
pub mod agent_launch;
pub mod agent_stop;
pub mod agent_transfer;
pub mod agent_wake;
pub mod delegate;
pub mod process_commit;
pub mod process_plan;
pub mod project_remove;
pub mod remove_commit;
pub mod session_commit;
pub mod session_reference;
pub mod stop_plan;
pub mod store_forget;
pub mod store_restore;
pub use agent_launch::{AgentLaunch, LaunchPending, LaunchPendingState, LaunchReply, LaunchResult};
pub use agent_stop::{AgentStop, StopResult};
pub use agent_transfer::{
    AgentExport, AgentExportOutput, AgentImport, AgentImportOutput, AgentMove, AgentMoveOutput,
};
pub use agent_wake::{AgentWake, WakeResult};
pub use delegate::{
    DelegateCancel, DelegateCancelOutput, DelegateHandoff, DelegateStart, DelegateStartOutput,
};
pub use project_remove::{ProjectRemove, RemoveResult};
pub use store_forget::{ErasureReceipt, StoreForget};
pub use store_restore::{RestoreResult, StoreRestore};
pub mod agent_config;
pub mod agent_config_receipt;
mod agent_session;
pub mod agent_state;
pub mod last_reply;
pub use agent_session::{
    HARNESS_CHANGED_REASON, advises_harness_changed, process_from_record, unobserved_session,
};
mod agent_command;
pub mod agent_status;
mod cli_selections;
pub mod config_listing;
pub mod diagnostic_bundle;
mod reopen;
pub(crate) mod tenure;
pub use diagnostic_bundle::{DiagnosticBundle, DiagnosticBundleOutput};
pub mod doctor;
pub use doctor::{Diagnosis, DoctorInspect, DoctorRepair, RepairOutput};
pub mod event;
mod guide;
pub mod history;
pub use guide::{GuideOutput, GuideTopicSummary, MetaGuide};
pub use history::{HistoryList, HistoryPage, HistorySearch, SearchHit, SearchPage};
pub mod identity;
pub use identity::{
    IdentityWhoami, PrincipalAgent, PrincipalBinding, PrincipalOutput, PrincipalProject,
    PrincipalSession,
};
pub mod hook;
pub mod inbox;
pub mod inputs;
pub mod queued_input;
pub mod transcript;
pub use inbox::MessageInbox;
pub mod installation;
#[cfg(feature = "import")]
pub mod store_import;
#[cfg(feature = "import")]
pub use store_import::{ImportNode, ImportReceipt};
pub mod listing;
pub mod mail;
pub mod message_mark;
pub(crate) mod message_send_plan;
pub use message_mark::{
    DispositionReceipt, MessageAck, MessageDismiss, MessageRead, MessageReadOutput,
};
pub mod message;
pub use listing::{AgentList, AgentPage};
pub use message::{
    DEFAULT_MESSAGE_WAIT_SECONDS, MAX_MESSAGE_WAIT_SECONDS, MessageWait, MessageWaitOutput,
};
pub mod mcp_identity;
mod mcp_schema;
mod meta;
pub mod outputs;
pub mod project;
pub mod publish_turn;
pub use publish_turn::{SessionPublishTurn, SessionPublishTurnOutput};
pub mod receipt;
pub mod status;
pub use crate::commit::{MessageSend, WorkingStateSet};
use crate::registry::*;
pub use agent_command::AgentCommand;
pub use cli_selections::{
    CliSelections, MailSelection, command_name, diagnostic_word, unknown_flag,
};
pub use event::{EventOutput, EventRead, HistoryEvent};
pub use hook::{HookClaude, HookEvent, HookResult};
pub use inputs::*;
pub use message::remote_reply_from;
pub use meta::{
    McpTool, decode_operation, decode_tool, mcp_tools, metadata_output, schema_catalogue,
};
pub use outputs::*;
mod output_sum;
pub use administration::*;
pub use output_sum::AnyOutput;
use schemars::JsonSchema;
use se_types::{API_VERSION, IdempotencyKey, Result};
use serde::Serialize;

#[derive(Clone, Debug, Serialize, serde::Deserialize, JsonSchema)]
pub struct Envelope<T> {
    schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<OutputDiagnostics>,
    /// Failed maintenance after a known commit; healthy scheduled work is omitted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub maintenance_pending: bool,
    /// The question came from a folder this answer is not about; says which.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elsewhere: Option<String>,
    #[serde(flatten)]
    pub value: T,
}
impl<T> Envelope<T> {
    fn new(family: Family, value: T) -> Self {
        Self {
            schema: family.schema(),
            diagnostics: None,
            maintenance_pending: false,
            elsewhere: None,
            value,
        }
    }
}

/// Reads the idempotency key path an `ops!` row declares; `key[]` marks a read.
macro_rules! op_key {
    (bind $value:ident) => { _ };
    (bind $value:ident $($path:tt)+) => { $value };
    (read $value:ident) => { None };
    (read $value:ident $($path:tt)+) => { Some(&$value.$($path)+) };
}
macro_rules! ops {
    ($( $( #[$cfg:meta] )* $variant:ident => $input:ty, $output:ty, key[$($key:tt)*],
        ($name:literal, $cli:expr, $mcp:expr, $auth:ident, $anonymous:literal, $human:ident, $effect:ident, $scope:ident, $runtime:ident, $family:literal, $render:ident, $journeys:expr); )+) => {
        #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
        #[serde(tag="op",content="input",deny_unknown_fields)]
        pub enum AnyOp { $( $( #[$cfg] )* #[serde(rename=$name)] $variant($input), )+ }
        $( $( #[$cfg] )* impl $input { pub const META: OpMeta = OpMeta {
            name:$name, cli:$cli, mcp:$mcp, auth:Auth::$auth, anonymous:$anonymous,
            human_only:HumanPolicy::$human, effect:Effect::$effect, variants:&[],
            scope:Scope::$scope, runtime:RuntimeNeed::$runtime, feature:operation_feature($name),
            family:Family { name:$family, major:1 }, human:HumanKind::$render,
            since:API_VERSION, journeys:$journeys,
        };
        fn advertised_schema() -> serde_json::Value { advertised_input_schema(schemars::schema_for!(Self).to_value()) } })+
        pub static CATALOGUE: &[&OpMeta] = &[ $( $( #[$cfg] )* &<$input>::META, )+ ];
        impl AnyOp {
            pub fn meta(&self) -> &'static OpMeta { match self { $( $( #[$cfg] )* Self::$variant(_)=><$input>::META_REF(), )+ } }
            pub fn validate(&self) -> Result<()> { match self { $( $( #[$cfg] )* Self::$variant(value)=>value.validate(), )+ } }
            pub fn input_schema(&self) -> serde_json::Value { match self { $( $( #[$cfg] )* Self::$variant(_)=><$input>::advertised_schema(), )+ } }
            /// The original request identity each mutation declares at registration.
            pub fn idempotency_key(&self) -> Option<&IdempotencyKey> { match self { $( $( #[$cfg] )* Self::$variant(op_key!(bind value $($key)*))=>op_key!(read value $($key)*), )+ } }
        }
        $( $( #[$cfg] )* impl $input { #[allow(non_snake_case)] fn META_REF() -> &'static OpMeta { &Self::META } })+
        pub(crate) fn input_schema(name:&str) -> Option<serde_json::Value> {
            match name { $( $( #[$cfg] )* $name=>Some(<$input>::advertised_schema()), )+ _=>None }
        }
        pub fn schemas(name:&str) -> Option<(serde_json::Value,serde_json::Value)> {
            match name { $( $( #[$cfg] )* $name=>{
                let mut output=schemars::schema_for!(Envelope<$output>).to_value();
                if let Some(properties)=output.get_mut("properties").and_then(serde_json::Value::as_object_mut) {
                    properties.insert("schema".into(),serde_json::json!({"const":<$input>::META.family.schema()}));
                }
                Some((input_schema(name)?,output))
            }, )+ _=>None }
        }
    }
}
const fn operation_feature(name: &str) -> Feature {
    let bytes = name.as_bytes();
    if bytes.len() > 6
        && bytes[0] == b'a'
        && bytes[1] == b't'
        && bytes[2] == b'l'
        && bytes[3] == b'a'
        && bytes[4] == b's'
        && bytes[5] == b'.'
    {
        Feature::Atlas
    } else {
        Feature::Core
    }
}
const fn leaf(path: &'static [&'static str]) -> CliExposure {
    CliExposure::Leaf {
        path,
        hidden: false,
        select: Selector::Always,
    }
}
const fn no_mcp(reason: &'static str) -> McpExposure {
    McpExposure::None { reason }
}
const fn tool(name: &'static str, title: &'static str, description: &'static str) -> McpExposure {
    McpExposure::Tool {
        name,
        title,
        description,
    }
}
/// Unit-struct inputs have no fields, so schemars emits a root `type: "null"`
/// that no MCP client can register as tool arguments. Advertise the object
/// schema instead; `mcp_identity::describe` supplies the ordinary optional
/// caller properties on the MCP surface.
fn advertised_input_schema(mut schema: serde_json::Value) -> serde_json::Value {
    if let serde_json::Value::Object(root) = &mut schema
        && root.get("type") == Some(&serde_json::Value::String("null".into()))
    {
        root.insert("type".into(), serde_json::Value::String("object".into()));
    }
    schema
}
ops! {
    AtlasAugment => AtlasAugment, AtlasHookOutput, key[], ("atlas.augment",CliExposure::None {reason:"Private native provider augmentation only."},no_mcp("The provider hook uses authenticated native IPC, never a model tool."),Session,false,Never,Read,Project,Host,"se.atlas-hook",Hook,&["J3"]);
    AtlasAsk => AtlasAsk, AtlasAskOutput, key[], ("atlas.ask",leaf(&["atlas","ask"]),tool("stateengine_atlas","Atlas","Find and explain code. Use it before grep, glob or reading files. query is anything: a name, a path, path:line, \"exact text\", a regex, a description, or \"how does A reach B\"; an array asks up to 8 at once. \"impact --diff\" reports what your edits leave to do: old names still used, callers to check, tests to run. A name returns its source, every line that uses it, and covering tests; anything else returns the matching lines or functions. Each part is complete unless that part says more, partial, cut or not read: do not repeat it with grep."),Either,false,Never,Read,Project,HostAutoStart,"se.atlas-ask",AtlasAsk,&["J3"]);
    AtlasFind => AtlasFind, AtlasFindOutput, key[], ("atlas.find",leaf(&["atlas","find"]),no_mcp("Agents ask stateengine_atlas; this command adds filters by kind, path and language, and pages."),Either,false,Never,Read,Project,HostAutoStart,"se.code-hits",CodeHits,&["J3"]);
    AtlasInspect => AtlasInspect, AtlasInspectOutput, key[], ("atlas.inspect",leaf(&["atlas","inspect"]),no_mcp("Agents ask stateengine_atlas, which returns the same for a name, path or path:line."),Either,false,Never,Read,Project,HostAutoStart,"se.inspect",Inspect,&["J3"]);
    AtlasRefs => AtlasRefs, AtlasRefsOutput, key[], ("atlas.refs",leaf(&["atlas","refs"]),no_mcp("Agents ask stateengine_atlas with section refs; this command pages them by kind."),Either,false,Never,Read,Project,HostAutoStart,"se.code-refs",CodeRefs,&["J3"]);
    AtlasImpact => AtlasImpact, AtlasImpactOutput, key[], ("atlas.impact",leaf(&["atlas","impact"]),no_mcp("Agents ask stateengine_atlas: impact --diff for this report, section impact for one target."),Either,false,Never,Read,Project,HostAutoStart,"se.impact",Impact,&["J3"]);
    AtlasChanges => AtlasChanges, AtlasChangesOutput, key[], ("atlas.changes",leaf(&["atlas","changes"]),no_mcp("Agents ask stateengine_atlas with section changes for one target; this command reads the project's."),Either,false,Never,Read,Project,HostAutoStart,"se.code-changes",CodeChanges,&["J3"]);
    AtlasMap => AtlasMap, AtlasMapOutput, key[], ("atlas.map",leaf(&["atlas","map"]),no_mcp("An agent's resume context carries a map; this command prints it alone."),Either,false,Never,Read,Project,HostAutoStart,"se.repo-map",RepoMap,&["J3"]);
    AtlasCoverage => AtlasCoverage, AtlasCoverageOutput, key[], ("atlas.coverage",leaf(&["atlas","coverage"]),no_mcp("An owner's check that nothing was missed; every agent answer already says when the index is incomplete."),Either,false,Never,Read,Project,HostAutoStart,"se.repo-coverage",RepoCoverage,&["J3"]);
    AtlasOutline => AtlasOutline, AtlasOutlineOutput, key[], ("atlas.outline",leaf(&["atlas","outline"]),no_mcp("Agents ask stateengine_atlas with section outline; this command prints it alone."),Either,false,Never,Read,Project,HostAutoStart,"se.outline",Outline,&["J3"]);
    AtlasTrace => AtlasTrace, AtlasTraceOutput, key[], ("atlas.trace",leaf(&["atlas","trace"]),no_mcp("Agents ask stateengine_atlas how one function reaches another; this command sets the depth."),Either,false,Never,Read,Project,HostAutoStart,"se.call-trace",CallTrace,&["J3"]);
    AtlasCallers => AtlasCallers, AtlasTraceOutput, key[], ("atlas.callers",leaf(&["atlas","callers"]),no_mcp("Agents ask stateengine_atlas who calls a function; this command sets the depth."),Either,false,Never,Read,Project,HostAutoStart,"se.call-trace",CallTrace,&["J3"]);
    AtlasCalls => AtlasCalls, AtlasTraceOutput, key[], ("atlas.calls",leaf(&["atlas","calls"]),no_mcp("Agents ask stateengine_atlas what a function calls; this command sets the depth."),Either,false,Never,Read,Project,HostAutoStart,"se.call-trace",CallTrace,&["J3"]);
    ClientWatch => ClientWatchCall, RemoteWatchOutput, key[], ("client.watch",leaf(&["watch"]),no_mcp("Native human inspection; agents keep their admitted local or remote read tools."),Owner,false,Never,Read,Home,Host,"stateengine.remote-watch",RemoteWatch,&[]);
    RemotePrepareSend => RemotePrepareSendCall, RemoteSendPreparation, key[], ("remote.prepare_send",CliExposure::None{reason:"Internal protected source IPC prepares CLI pending output; no remote capability or public tool."},no_mcp("MCP has only a final send result, never early pending output."),Either,false,Never,Read,Home,Host,"stateengine.remote-send-preparation",RemoteSend,&[]);
    RemoteList => RemoteListCall, RemoteListOutput, key[], ("remote.list",leaf(&["remote","list"]),tool("stateengine_remote_list","List remote agents","List allowed remote agents; empty request.targets discovers all."),Either,false,Never,Read,Home,Host,"stateengine.remote-list",RemoteList,&[]);
    RemoteAtlas => RemoteAtlasCall, RemoteAtlasOutput, key[], ("remote.atlas",leaf(&["remote","atlas"]),tool("stateengine_remote_atlas","Query remote Atlas","Read-only Atlas query (find, inspect, refs, impact, outline, map, changes, trace, coverage) against one exact destination project ID on a paired remote machine; never writes or triggers hooks."),Either,false,Never,Read,Home,Host,"stateengine.remote-atlas",RemoteAtlas,&[]);
    RemoteWatch => RemoteWatchCall, RemoteWatchOutput, key[], ("remote.watch",leaf(&["remote","watch"]),tool("stateengine_remote_watch","Watch remote agents","Read a retained subscription; continue with returned cursors. Live items are provisional; wait_ms <= 30000."),Either,false,Never,Read,Home,Host,"stateengine.remote-watch",RemoteWatch,&[]);
    RemoteLaunch => RemoteLaunchCall, RemoteLaunchOutput, key[request.idempotency_key], ("remote.launch",leaf(&["remote","launch"]),tool("stateengine_remote_launch","Launch a remote agent","Start an existing destination agent with its saved profile and explicit Owner consent. Agents need a create grant and may start only a remote_allow pair below full access and no broader than their own. Send work through remote send after it runs. Retry pending or uncertain launches with the original key."),Either,false,Never,Write,Home,Host,"stateengine.remote-launch",RemoteLaunch,&[]);
    RemoteStop => RemoteStopCall, RemoteStopOutput, key[request.idempotency_key], ("remote.stop",leaf(&["remote","stop"]),tool("stateengine_remote_stop","Stop a remote agent","Stop one remote session your own remote launch started. Other work is refused; its Owner stops it on that machine. Retry an uncertain stop with the original key."),Either,false,Never,Write,Home,Host,"stateengine.remote-stop",RemoteStop,&[]);
    RemoteDelegate => RemoteDelegateCall, RemoteDelegateOutput, key[request.idempotency_key], ("remote.delegate",leaf(&["remote","delegate"]),tool("stateengine_remote_delegate","Delegate remote worker","Start one bounded temporary worker beside an Owner-approved remote agent. Agents name an allowlisted provider and profile; temporary agents cannot delegate. Retry uncertainty with the original key."),Either,false,Never,Write,Home,Host,"stateengine.remote-delegate",RemoteDelegate,&[]);
    RemoteSend => RemoteSendCall, RemoteSendOutput, key[request.idempotency_key], ("remote.send",leaf(&["remote","send"]),tool("stateengine_remote_send","Send remote direct mail","Send exact target/session mail. Retry uncertainty with identical key/body/target/session; commit is not delivery."),Either,false,Never,Write,Home,Host,"stateengine.remote-send",RemoteSend,&[]);
    MetaVersion => MetaVersion, VersionOutput, key[], ("meta.version",CliExposure::RootFlag { flag:"version" },no_mcp("Installed CLI metadata is not an agent task."),Either,true,Never,Read,None,None,"se.version",Version,&["J1"]);
    MetaHelp => MetaHelp, HelpOutput, key[], ("meta.help",leaf(&["help"]),no_mcp("MCP descriptions derive from the same catalogue."),Either,true,Never,Read,None,None,"se.help",Help,&["J1"]);
    MetaGuide => MetaGuide, GuideOutput, key[], ("meta.guide",leaf(&["guide"]),tool("stateengine_help","Help guide","List short guide topics, or read one exact topic by name. Omit topic for the index."),Either,true,Never,Read,None,None,"se.guide",Guide,&["J1","J2","J3","J4","J5"]);
    MetaSchema => MetaSchema, SchemaCatalogue, key[], ("meta.schema",leaf(&["schema"]),no_mcp("MCP tools/list exposes the generated schemas."),Either,true,Never,Read,None,None,"se.schema-catalogue",Schema,&["J1"]);
    IdentityWhoami => IdentityWhoami, PrincipalOutput, key[], ("identity.whoami",leaf(&["whoami"]),tool("stateengine_whoami","Identity","Read bound identity, session and grants. Copy returned IDs; do not invent IDs."),Session,false,Never,Read,Session,None,"se.principal",Principal,&["J2","J3","J4"]);
    #[cfg(feature = "import")]
    ImportNode => ImportNode, ImportReceipt, key[idempotency_key], ("store.import_node",leaf(&["import"]),no_mcp("Explicit owner migration preserves the original Node history."),Owner,false,Never,Custody,Home,HostAutoStart,"se.import",Import,&["J2","J3","J4"]);
    ProjectInit => ProjectInit, InitOutput, key[idempotency_key], ("project.init",leaf(&["init"]),no_mcp("Owner setup registers the managed workspace."),Owner,false,Never,Write,Home,None,"se.init",Init,&["J2"]);
    CaptainSet => CaptainSet, CaptainSetOutput, key[idempotency_key], ("captain.set",leaf(&["captain","set"]),no_mcp("Only the owner can change the project captain; use se captain set from an owner terminal."),Owner,false,Never,Write,Project,HostForWrites,"se.captain-set",Captain,&["J3"]);
    CaptainClear => CaptainClear, CaptainClearOutput, key[idempotency_key], ("captain.clear",leaf(&["captain","clear"]),no_mcp("Only the owner can clear the project captain; use se captain clear from an owner terminal."),Owner,false,Never,Write,Project,HostForWrites,"se.captain-clear",Captain,&["J3"]);
    AssignmentWrite => AssignmentWrite, AssignmentWriteOutput, key[idempotency_key], ("assignment.write",leaf(&["assignment","write"]),tool("stateengine_assignment_write","Change an assignment","Open or transition an assignment and record the floor message."),Either,false,Never,Write,Project,HostForWrites,"se.assignment-write",Assignment,&["J3"]);
    AssignmentList => AssignmentList, AssignmentPage, key[], ("assignment.list",leaf(&["assignment","list"]),tool("stateengine_assignment_list","List project assignments","List project assignments (open by default; set status to closed or all to include finished work)."),Either,false,Never,Read,Project,None,"se.assignment-page",Assignment,&["J3"]);
    ChiefInit => ChiefInit, ChiefInitOutput, key[idempotency_key], ("chief.init",leaf(&["chief","init"]),no_mcp("Only the owner sets up the Chief of Staff; use se chief init from an owner terminal."),Owner,false,Never,Write,Home,HostForWrites,"se.chief-init",Chief,&["J3"]);
    ChiefShow => ChiefShow, ChiefShowOutput, key[], ("chief.show",leaf(&["chief","show"]),no_mcp("Only the owner inspects the Chief of Staff and its attached projects; use se chief show."),Owner,false,Never,Read,Home,None,"se.chief-show",Chief,&["J3"]);
    ChiefAttach => ChiefAttach, ChiefAttachOutput, key[idempotency_key], ("chief.attach",leaf(&["chief","attach"]),no_mcp("Only the project owner attaches a project to the Chief of Staff; use se chief attach from an owner terminal."),Owner,false,Never,Write,Project,HostForWrites,"se.chief-attach",Chief,&["J3"]);
    ChiefRevoke => ChiefRevoke, ChiefRevokeOutput, key[idempotency_key], ("chief.revoke",leaf(&["chief","revoke"]),no_mcp("Only the project owner revokes a Chief of Staff attachment; use se chief revoke from an owner terminal."),Owner,false,Never,Write,Project,HostForWrites,"se.chief-revoke",Chief,&["J3"]);
    ChiefStatus => ChiefStatus, ChiefStatusOutput, key[], ("chief.status",leaf(&["chief","status"]),tool("stateengine_chief_status","Chief of Staff status","Read every attached project's captain, open and blocked assignments, your unread mail there and alerts. Owner or the Chief of Staff only."),Either,false,Never,Read,Home,HostAutoStart,"se.chief-status",Chief,&["J3"]);
    ChiefLaunch => ChiefLaunch, ChiefLaunchOutput, key[0.idempotency_key], ("chief.launch",leaf(&["chief","launch"]),no_mcp("Only the owner launches the Chief of Staff; use se chief launch from an owner terminal."),Owner,false,Never,Custody,Home,HostAutoStart,"se.launch",Launch,&["J3"]);
    ChiefResume => ChiefResume, ChiefResumeOutput, key[0.idempotency_key], ("chief.resume",leaf(&["chief","resume"]),no_mcp("Only the owner resumes the Chief of Staff; use se chief resume from an owner terminal."),Owner,false,Never,Custody,Home,HostAutoStart,"se.launch",Launch,&["J3"]);
    ChiefStop => ChiefStop, ChiefStopOutput, key[0.idempotency_key], ("chief.stop",leaf(&["chief","stop"]),no_mcp("Only the owner stops the Chief of Staff; use se chief stop from an owner terminal."),Owner,false,Never,Custody,Home,HostAutoStart,"se.stop",Stop,&["J3"]);
    ChiefSend => ChiefSend, MessageOutput, key[idempotency_key], ("chief.send",leaf(&["chief","send"]),tool("stateengine_chief_send","Message a project captain","Send mail to an attached project's active captain and wake it unless quiet. Chief of Staff or Owner only."),Either,false,Never,Write,Home,HostAutoStart,"se.message-receipt",MessageReceipt,&["J3"]);
    ChiefAssign => ChiefAssign, AssignmentWriteOutput, key[idempotency_key], ("chief.assign",leaf(&["chief","assign"]),tool("stateengine_chief_assign","Assign work to a project captain","Open an assignment for an attached project's active captain; it never skips the captain to reach crew. Chief of Staff or Owner only."),Either,false,Never,Write,Home,HostAutoStart,"se.assignment-write",Assignment,&["J3"]);
    ChiefWake => ChiefWake, WakeResult, key[], ("chief.wake",leaf(&["chief","wake"]),tool("stateengine_chief_wake","Wake a project captain","Offer pending mail to an attached project's running captain; never launches it. Chief of Staff or Owner only."),Either,false,Never,Custody,Home,HostAutoStart,"se.wake",Wake,&["J3"]);
    ChiefInbox => ChiefInbox, ChiefInboxOutput, key[], ("chief.inbox",leaf(&["chief","inbox"]),tool("stateengine_chief_inbox","Chief of Staff inbox","List mail addressed to you in one or every attached project, with complete bodies; never marks read. Chief of Staff or Owner only."),Either,false,Never,Read,Home,HostAutoStart,"se.chief-inbox",Chief,&["J3"]);
    ChiefRead => ChiefRead, MessageReadOutput, key[], ("chief.read",leaf(&["chief","read"]),tool("stateengine_chief_read","Read Chief of Staff mail","Read one complete message in an attached project; mail addressed to you is marked read. msg_id aliases message_id."),Either,false,Never,Write,Home,HostAutoStart,"se.message-read",MessagePage,&["J3"]);
    ChiefDismiss => ChiefDismiss, DispositionReceipt, key[], ("chief.dismiss",leaf(&["chief","dismiss"]),tool("stateengine_chief_dismiss","Dismiss Chief of Staff mail","Dismiss one message addressed to you in an attached project without marking it read. msg_id aliases message_id."),Either,false,Never,Write,Home,HostAutoStart,"se.disposition-receipt",MessageReceipt,&["J3"]);
    ChiefEscalate => ChiefEscalate, MessageOutput, key[idempotency_key], ("chief.escalate",leaf(&["chief","escalate"]),tool("stateengine_chief_escalate","Escalate to the Chief of Staff","As the active captain of a project attached to a Chief of Staff, send it mail (kind blocker by default) and wake it unless quiet."),Session,false,Never,Write,Project,HostAutoStart,"se.message-receipt",MessageReceipt,&["J3"]);
    CaptainShow => CaptainShow, CaptainShowOutput, key[], ("captain.show",leaf(&["captain","show"]),tool("stateengine_captain_show","Show project captain","Read the project's captain."),Either,false,Never,Read,Project,None,"se.captain-show",Captain,&["J3"]);
    ProjectMove => ProjectMove, MoveOutput, key[idempotency_key], ("project.move",leaf(&["project","move"]),no_mcp("Owner terminal operation: re-attach the project to a moved repository folder after verifying its recorded git identity."),Owner,false,Never,Write,Project,None,"se.project-move",ProjectMove,&["J3"]);
    WorktreeRemove => WorktreeRemove, WorktreeRemoveOutput, key[], ("worktree.remove",leaf(&["worktree","remove"]),no_mcp("Worktree removal deletes local filesystem directories; run `se worktree remove <PATH>` directly from the CLI."),Either,false,Never,Custody,Home,None,"se.worktree-remove",WorktreeRemove,&["J5"]);
    DiagnosticBundle => DiagnosticBundle, DiagnosticBundleOutput, key[], ("diagnostic.bundle",leaf(&["diagnostic-bundle"]),no_mcp("Home-wide owner diagnostics must not leak into a project session; ask the user to run the installed CLI and share the file."),Owner,false,Never,Read,Home,None,"se.diagnostic-bundle",Bundle,&["J5"]);
    DoctorInspect => DoctorInspect, Diagnosis, key[], ("doctor.inspect",leaf(&["doctor"]),no_mcp("Owner installation diagnosis uses the installed CLI."),Owner,false,Never,Read,Home,None,"se.diagnosis",Diagnosis,&["J5"]);
    DoctorRepair => DoctorRepair, RepairOutput, key[], ("doctor.repair",CliExposure::Leaf {path:&["doctor"],hidden:false,select:Selector::Flag("fix")},no_mcp("One-check repair requires an owner terminal."),Owner,false,Always,Write,Home,None,"se.repair",Repair,&["J5"]);
    ProjectStatus => ProjectStatus, StatusOutput, key[], ("project.status",leaf(&["status"]),tool("stateengine_status","Project status","Read project setup, agents and runtime facts."),Either,false,Never,Read,ProjectOrAll,None,"se.status",Status,&["J1","J2"]);
    EventRead => EventRead, EventOutput, key[], ("history.event_read",CliExposure::Leaf {path:&["history"],hidden:false,select:Selector::Flag("event")},tool("stateengine_event_read","Read a committed event","Read one committed project event and its provenance."),Either,false,Never,Read,Project,None,"se.event",Event,&["E3","J3","J4"]);
    HistoryList => HistoryList, HistoryPage, key[], ("history.list",leaf(&["history"]),no_mcp("Sessions use event_read for exact public records; owner CLI history is read-only inspection."),Either,false,Never,Read,Project,None,"se.history-page",HistoryPage,&["J3"]);
    HistorySearch => HistorySearch, SearchPage, key[], ("history.search",leaf(&["search"]),tool("stateengine_search","Search history","Search authorized project history case-insensitively with bounded candidate scanning and erasure awareness."),Either,false,Never,Read,Project,None,"se.search-page",SearchPage,&["J3","J4"]);
    MessageSend => MessageSend, MessageOutput, key[idempotency_key], ("message.send",leaf(&["msg","send"]),tool("stateengine_msg_send","Send a message","Send direct or floor mail. Crew questions, blockers and done reports can omit to for the captain. Floor requires work.action/addressees. quiet suppresses notification, not unread state."),Either,false,Never,Write,Project,HostForWrites,"se.message-receipt",MessageReceipt,&["J4"]);
    MessageRead => MessageRead, MessageReadOutput, key[], ("message.read",leaf(&["msg","read"]),tool("stateengine_msg_read","Read one complete message","Read a complete message and mark it read as recipient. msg_id aliases message_id. If a reply is needed, use stateengine_msg_send to the verified from.id with reply_to the original message ID; follow channel_reply or remote_reply when present. Final conversation text alone does not reach the sender."),Either,false,Never,Write,Project,HostForWrites,"se.message-read",MessagePage,&["J4"]);
    MessageAck => MessageAck, DispositionReceipt, key[], ("message.ack",leaf(&["msg","ack"]),tool("stateengine_msg_ack","Acknowledge a message","Mark your message read without its body. msg_id aliases message_id."),Either,false,Never,Write,Project,HostForWrites,"se.disposition-receipt",MessageReceipt,&["J4"]);
    MessageDismiss => MessageDismiss, DispositionReceipt, key[], ("message.dismiss",leaf(&["msg","dismiss"]),tool("stateengine_msg_dismiss","Dismiss a message","Dismiss your message without marking read. msg_id aliases message_id."),Either,false,Never,Write,Project,HostForWrites,"se.disposition-receipt",MessageReceipt,&["J4"]);
    MessageList => MessageList, MessagePage, key[], ("message.list",leaf(&["msg","list"]),tool("stateengine_msg_list","List your messages","List authorized mail with completeness; never marks read. full returns bodies."),Either,false,Never,Read,Project,None,"se.message-page",MessagePage,&["J4"]);
    MessageWait => MessageWait, MessageWaitOutput, key[], ("message.wait",CliExposure::None{reason:"Use `se msg wait` on the CLI; MCP sessions use stateengine_msg_wait."},tool("stateengine_msg_wait","Wait for unread messages","Wait up to 60s (default 30s) for unread mail addressed to your agent without polling. Returns unread message IDs immediately if present, on arrival, or after timeout. Never marks messages read."),Session,false,Never,Read,Session,Host,"se.message-wait",MessageWait,&["J3"]);
    MessageInbox => MessageInbox, MessagePage, key[], ("message.inbox",leaf(&["msg","inbox"]),no_mcp("Bound agents use stateengine_msg_list with its unread inbox view."),Either,false,Never,Read,Project,None,"se.message-page",MessagePage,&["J3","J4"]);
    WorkingStateGet => WorkingStateGet, WorkingStateOutput, key[], ("working_state.get",leaf(&["working-state"]),tool("stateengine_working_state_get","Read working state","Read your note and revision."),Either,false,Never,Read,Session,None,"se.working-state",WorkingState,&["J3"]);
    SessionPublishTurn => SessionPublishTurn, SessionPublishTurnOutput, key[idempotency_key], ("session.publish_turn",leaf(&["session","publish-turn"]),tool("stateengine_session_publish_turn","Publish a completed turn","Record one completed turn of your session: summary, token usage, diff counts and decision. Prose is erasable with se forget. Retry uncertainty with the original key."),Either,false,Never,Write,Project,HostForWrites,"se.publish-turn-receipt",PublishTurn,&["J3"]);
    WorkingStateSet => WorkingStateSet, WorkingStateReceipt, key[idempotency_key], ("working_state.set",leaf(&["working-state","set"]),tool("stateengine_working_state_set","Replace working state","Replace your note; expect is its read revision, or absent for first write."),Either,false,Never,Write,Session,HostForWrites,"se.working-state-receipt",WorkingStateReceipt,&["J3"]);
    HookClaude => HookClaude, HookResult, key[], ("hook.claude",CliExposure::Leaf {path:&["hook","claude"],hidden:true,select:Selector::Always},no_mcp("Provider hooks use authenticated native stdin and pinned-source capture."),Session,false,Never,Custody,Session,HostAutoStart,"se.hook-result",Hook,&["E3","J3"]);
    RuntimeUp => RuntimeUp, RuntimeStart, key[idempotency_key], ("runtime.up",leaf(&["up"]),no_mcp("Runtime custody is an owner operation."),Owner,false,Never,Custody,Home,HostAutoStart,"se.runtime-start",RuntimeStart,&["J3"]);
    RuntimeDown => RuntimeDown, RuntimeStop, key[idempotency_key], ("runtime.down",leaf(&["down"]),no_mcp("Runtime custody is an owner operation."),Owner,false,Never,Custody,Home,None,"se.runtime-stop",RuntimeStop,&["J3"]);
    Uninstall => Uninstall, UninstallOutput, key[idempotency_key], ("installation.uninstall",leaf(&["uninstall"]),no_mcp("Installation removal uses the local owner CLI."),Owner,false,Always,Custody,Home,None,"se.uninstall",Uninstall,&["J5"]);
    AgentCreate => AgentCreate, AgentReceipt, key[idempotency_key], ("agent.create",leaf(&["agent","add"]),tool("stateengine_agent_create","Create an agent","Save an agent/profile without launching. Requires your current create grant."),Either,false,Never,Write,Project,HostForWrites,"se.agent-receipt",AgentReceipt,&["E3","J2","J4"]);
    AgentRename => AgentRename, AgentReceipt, key[idempotency_key], ("agent.rename",leaf(&["agent","rename"]),no_mcp("owner controls identity labels"),Owner,false,Never,Write,Project,HostForWrites,"se.agent-receipt",AgentReceipt,&["J2","J3","J4"]);
    AgentConfigure => AgentConfigure, AgentReceipt, key[idempotency_key], ("agent.configure",leaf(&["agent","configure"]),no_mcp("Only the owner configures saved agents; use se agent configure from an owner terminal."),Owner,false,Never,Write,Project,HostForWrites,"se.agent-receipt",AgentReceipt,&["J2","J3","J4"]);
    AgentExport => AgentExport, AgentExportOutput, key[], ("agent.export",leaf(&["agent","export"]),no_mcp("Only the owner carries an agent's settings and history out of a data home."),Owner,false,Never,Read,Project,None,"se.agent-export",AgentExport,&["J3"]);
    AgentMove => AgentMove, AgentMoveOutput, key[idempotency_key], ("agent.move",CliExposure::Leaf {path:&["agent","export"],hidden:false,select:Selector::Flag("move-to")},no_mcp("Only the owner moves an agent to another data home; use se agent export --move-to."),Owner,false,Never,Write,Project,HostForWrites,"se.agent-move",AgentMove,&["J3"]);
    AgentImport => AgentImport, AgentImportOutput, key[idempotency_key], ("agent.import",leaf(&["agent","import"]),no_mcp("Only the owner brings an agent into a data home; use se agent import."),Owner,false,Never,Write,Project,HostForWrites,"se.agent-import",AgentImport,&["J3"]);
    Resume => Resume, ResumeOutput, key[], ("continuity.resume",leaf(&["resume"]),tool("stateengine_resume","Restore your context","Restore your context; omitted detail names full reads. Does not acknowledge mail."),Either,false,Never,Read,Project,None,"se.resume",Resume,&["J3","J4"]);
    HandoffExport => HandoffExport, HandoffOutput, key[], ("handoff.export",leaf(&["handoff","export"]),tool("stateengine_handoff_export","Export context handoff","Export a bounded, model-agnostic context handoff from committed turns, working state and active decisions."),Either,false,Never,Read,Project,None,"se.handoff",Handoff,&["J3","J4"]);
    SessionContext => SessionContextRequest, SessionContextOutput, key[], ("session.context",CliExposure::Leaf{path:&["session","context"],hidden:true,select:Selector::Always},no_mcp("Harness/Grapt context uses the verified bound session; model tools use stateengine_resume."),Session,false,Never,Read,Session,None,"secode.session-context",SessionContext,&["J2","J3"]);
    AgentList => AgentList, AgentPage, key[], ("agent.list",leaf(&["agent","list"]),no_mcp("Owner overview; bound agents use status for their own saved identity."),Owner,false,Never,Read,Project,None,"se.agent-page",AgentPage,&["J2","J3"]);
    AgentLaunch => AgentLaunch, LaunchReply, key[idempotency_key], ("agent.launch",leaf(&["launch"]),tool("stateengine_agent_launch","Launch an agent","Start self, your controlled child, or (as project captain) a saved project agent fresh with StateEngine context; resume:true or resume:session-ID reopens a saved conversation: your own, or (as project captain) a saved project agent's; a create grant never resumes another agent. Same-key retry for pending; force consents to stop existing jobs."),Either,false,Never,Custody,Project,HostAutoStart,"se.launch",Launch,&["J2","J3"]);
    AgentStop => AgentStop, StopResult, key[idempotency_key], ("agent.stop",leaf(&["stop"]),tool("stateengine_agent_stop","Stop an agent","Stop self, your controlled child, or (as project captain) a saved project agent; returns original-conversation resume command."),Either,false,Never,Custody,ProjectOrAll,HostAutoStart,"se.stop",Stop,&["J3","J5"]);
    AgentWake => AgentWake, WakeResult, key[], ("agent.wake",leaf(&["agent","wake"]),tool("stateengine_agent_wake","Wake an agent","Arm pending mail delivery for self, your controlled child, or (as project captain) a saved project agent that is running, and report the committed offer; never launches a process."),Either,false,Never,Custody,Project,Host,"se.wake",Wake,&["J4"]);
    DelegateStart => DelegateStart, DelegateStartOutput, key[idempotency_key], ("delegate.start",leaf(&["delegate"]),tool("stateengine_delegate","Delegate temporary agent","Create and launch a one-shot temporary child agent with optional context handoff. Requires owner authority or an active create grant and an allowlisted (provider, profile); temporary agents may nest helpers up to [delegation].max_depth. Set worktree for file changes that must not touch the project folder."),Either,false,Never,Custody,Project,HostAutoStart,"se.delegate-start",DelegateStart,&["J2","J3","J4"]);
    DelegateCancel => DelegateCancel, DelegateCancelOutput, key[idempotency_key], ("delegate.cancel",leaf(&["delegate","cancel"]),tool("stateengine_delegate_cancel","Cancel temporary agent","Stop a running temporary agent and terminally retire it."),Either,false,Never,Custody,Project,HostAutoStart,"se.delegate-cancel",DelegateCancel,&["J3","J4"]);
    StoreRestore => StoreRestore, RestoreResult, key[idempotency_key], ("store.restore",leaf(&["restore"]),no_mcp("Restoring history replaces the store; it needs the verified owner at a human terminal."),Owner,false,Always,Custody,Home,None,"se.restore-result",Restore,&["J3","J5"]);
    CredentialRecover => CredentialRecover, CredentialRecoverOutput, key[], ("credential.recover",leaf(&["credential","recover"]),no_mcp("Machine credential recovery requires an offline local owner CLI; no agent or MCP session may recover credentials."),Owner,false,Never,Custody,Home,None,"se.credential-recover",CredentialRecovery,&["J3","J5"]);
    StoreForget => StoreForget, ErasureReceipt, key[idempotency_key], ("store.forget",leaf(&["forget"]),no_mcp("Forgetting is irreversible; it needs the verified owner at a human terminal."),Owner,false,Always,Custody,Home,HostAutoStart,"se.erasure-receipt",Erasure,&["J3","J5"]);
    ProjectRemove => ProjectRemove, RemoveResult, key[idempotency_key], ("project.remove",leaf(&["remove"]),no_mcp("Project removal requires the verified owner at a human terminal."),Owner,false,Always,Custody,ProjectOrAll,HostAutoStart,"se.remove",Remove,&["J5"]);
    AgentShow => AgentShow, AgentStatusOutput, key[], ("agent.show",leaf(&["agent","show"]),no_mcp("This owner CLI read inspects saved agent metadata."),Owner,false,Never,Read,Project,None,"se.agent-status",AgentStatus,&["E3","J2"]);
    ConfigGet => ConfigGet, ConfigValueOutput, key[], ("config.get",leaf(&["config","get"]),no_mcp("Saved agent settings are inspected by the owner CLI."),Owner,false,Never,Read,Project,None,"se.config-value",ConfigValue,&["E3"]);
    ConfigSet => ConfigSet, AgentConfigReceipt, key[idempotency_key], ("config.set",leaf(&["config","set"]),no_mcp("Saved agent metadata changes are CLI operations; each key names the authority it needs."),Either,false,ConfigKey,Write,Project,HostForWrites,"se.config-receipt",ConfigReceipt,&["E3"]);
    HarnessAdd => HarnessAdd, HarnessAddOutput, key[], ("harness.add",leaf(&["harness","add"]),no_mcp("A harness descriptor chooses the program agents run; it is an owner CLI operation."),Owner,false,Never,Write,Home,None,"se.harness-add",HarnessReceipt,&["E3"]);
    DelegationSet => DelegationSet, DelegationSetOutput, key[], ("config.delegation_set",CliExposure::None{reason:"Run `se config set delegation.allow`, `delegation.remote_allow`, or `delegation.max_preset`; the owner CLI edits config.toml."},no_mcp("Delegation policy decides which agents others may start; only the owner changes it."),Owner,false,Never,Write,Home,None,"se.delegation-receipt",ConfigReceipt,&["E3"]);
    HarnessList => HarnessList, HarnessListOutput, key[], ("harness.list",leaf(&["harness","list"]),no_mcp("Harness availability is a local owner CLI inspection."),Owner,false,Never,Read,Home,None,"se.harness-list",HarnessList,&["E3"]);
    ConfigList => ConfigList, ConfigPageOutput, key[], ("config.list",leaf(&["config","list"]),no_mcp("Configuration is owner administration."),Owner,false,Never,Read,Home,None,"se.config-page",ConfigPage,&["J2","J3","J4","J5"]);
}
impl AnyOp {
    pub fn is_remote(&self) -> bool {
        matches!(
            self,
            Self::RemotePrepareSend(_)
                | Self::RemoteList(_)
                | Self::RemoteWatch(_)
                | Self::RemoteSend(_)
                | Self::RemoteLaunch(_)
                | Self::RemoteStop(_)
                | Self::RemoteDelegate(_)
                | Self::RemoteAtlas(_)
        )
    }
    /// Operations the host runs outside its single-snapshot planner: remote
    /// exchanges, the client watch and the Chief of Staff's operations,
    /// which the host reads or re-admits project by project.
    pub fn runs_outside_planner(&self) -> bool {
        self.is_remote()
            || self.is_chief_routed()
            || matches!(
                self,
                Self::ClientWatch(_)
                    | Self::HarnessAdd(_)
                    | Self::HarnessList(_)
                    | Self::DelegationSet(_)
                    | Self::ConfigList(_)
                    | Self::MessageWait(_)
            )
            || matches!(self, Self::ConfigGet(input) if input.key.starts_with("delegation."))
    }
    /// Reads that can keep a host job for most of a second: questions about
    /// calls, which are worked out from source when asked.
    pub fn is_long_read(&self) -> bool {
        matches!(
            self,
            Self::AtlasTrace(_) | Self::AtlasCallers(_) | Self::AtlasCalls(_)
        ) || matches!(self, Self::AtlasAsk(input) if input.follows_calls())
    }
    /// The Chief of Staff's operations the host runs on attached projects.
    pub fn is_chief_routed(&self) -> bool {
        self.chief_route().is_some()
    }
    pub fn is_client(&self) -> bool {
        self.is_remote() || matches!(self, Self::ClientWatch(_))
    }
    /// Shared per-operation/per-key classification for CLI and host admission.
    pub fn requires_human_terminal(&self) -> Result<bool> {
        if let Self::Uninstall(input) = self {
            return Ok(!input.yes);
        }
        // A preview prints its plan and changes nothing; only --yes acts.
        if let Self::StoreRestore(StoreRestore { yes, .. })
        | Self::StoreForget(StoreForget { yes, .. }) = self
        {
            return Ok(*yes);
        }
        if matches!(self, Self::AgentStop(input) if input.release) {
            return Ok(true);
        }
        match self.meta().human_only {
            HumanPolicy::Always => Ok(true),
            HumanPolicy::Never => Ok(false),
            HumanPolicy::ConfigKey => match self {
                Self::ConfigSet(input) => {
                    Ok(se_config::config_policy::key_metadata(&input.key)?.human_only())
                }
                _ => Err(crate::scope::unreadable(
                    "human-presence policy",
                    "config-key policy has no registered key selector",
                )),
            },
        }
    }
    /// [`Self::requires_human_terminal`], or saving a profile that bypasses
    /// the sandbox, which only the configuration can tell.
    pub fn requires_human_terminal_with(
        &self,
        configuration: Option<&se_config::config_policy::ConfigFile>,
    ) -> Result<bool> {
        let bypasses = |profile: Option<&str>| {
            profile.is_some_and(|name| agent_config::profile_is_custom_bypass(name, configuration))
        };
        if let Self::AgentImport(input) = self {
            return Ok(bypasses(Some(&input.saved_profile()?)));
        }
        Ok(self.requires_human_terminal()?
            || matches!(self, Self::ConfigSet(input)
                if agent_config::selects_bypass(input, configuration))
            || matches!(self, Self::ProjectInit(input) if bypasses(input.profile.as_deref()))
            || matches!(self, Self::AgentCreate(input) if bypasses(input.profile.as_deref()))
            || matches!(self, Self::AgentConfigure(input) if bypasses(input.profile.as_deref())))
    }
    /// Whether only the verified owner outside every StateEngine agent tree
    /// may make this call: a person or the owner's own standalone agent.
    pub fn requires_owner(&self) -> Result<bool> {
        if let Self::ConfigSet(input) = self {
            return Ok(
                se_config::config_policy::key_metadata(&input.key)?.authority
                    != se_config::config_policy::ConfigKeyAuthority::AnyCaller,
            );
        }
        if let Self::AgentCreate(input) = self
            && (input.temporary || input.can_create)
        {
            return Ok(true);
        }
        Ok(self.meta().auth == Auth::Owner)
    }
    /// Whether this call may be admitted while launch custody is pending:
    /// its operation never requires presence, and neither does this call once
    /// its CLI selections are applied.
    pub fn tolerates_live_pending_custody(&self, selections: Option<&CliSelections>) -> bool {
        crate::admission::allows_live_pending_custody(self.meta())
            && !selections.is_some_and(CliSelections::requires_human_terminal)
            && matches!(self.requires_human_terminal(), Ok(false))
    }
    pub fn resolve_stdin(
        &mut self,
        read: &mut dyn FnMut(String, &str, usize) -> Result<String>,
    ) -> Result<()> {
        match self {
            Self::RemoteSend(v) => {
                v.request.body = se_types::Body::new(read(
                    v.request.body.as_str().to_owned(),
                    "body",
                    se_types::MESSAGE_BODY_MAX_BYTES,
                )?)?;
            }
            Self::MessageSend(v) => {
                v.body = read(v.body.clone(), "body", se_types::MESSAGE_BODY_MAX_BYTES)?
            }
            Self::AssignmentWrite(v) => {
                v.body = read(v.body.clone(), "body", se_types::MESSAGE_BODY_MAX_BYTES)?
            }
            Self::ChiefSend(v) => {
                v.body = read(v.body.clone(), "body", se_types::MESSAGE_BODY_MAX_BYTES)?
            }
            Self::ChiefAssign(v) => {
                v.body = read(v.body.clone(), "body", se_types::MESSAGE_BODY_MAX_BYTES)?
            }
            Self::ChiefEscalate(v) => {
                v.body = read(v.body.clone(), "body", se_types::MESSAGE_BODY_MAX_BYTES)?
            }
            Self::WorkingStateSet(v) => {
                v.text = read(v.text.clone(), "text", se_types::WORKING_STATE_MAX_BYTES)?
            }
            Self::SessionPublishTurn(v) => {
                if let Some(body) = v.body_text.take() {
                    v.body_text = Some(read(body, "body_text", 1024 * 1024)?);
                }
            }
            _ => (),
        }
        self.validate()
    }
}
impl AnyOutput {
    pub fn exit_code(&self) -> u8 {
        if let Some(code) = self.atlas_exit(false) {
            return code;
        }
        match self {
            Self::RemoteLaunch(v) => {
                if matches!(
                    v.value.outcome,
                    se_types::remote::RemoteLaunchOutcome::Pending { .. }
                ) {
                    2
                } else {
                    0
                }
            }
            Self::RemoteStop(v) if !v.value.complete => 2,
            Self::RemoteSend(v) => match v.value.receipt {
                se_types::Receipt::Committed { .. } | se_types::Receipt::Replayed { .. } => 0,
                se_types::Receipt::Refused { .. } => 1,
                se_types::Receipt::Pending { .. } => 2,
            },
            Self::AssignmentList(v) => v.value.page.window().exit_code(false),
            Self::RemoteList(v) if !v.value.agents.window().complete() => 2,
            Self::RemoteWatch(v) if !v.value.complete || v.value.reset_required => 2,
            // Native Claude framing has its own availability exit. Explicit
            // JSON callers must still observe a failed or unconfirmed capture.
            Self::HookClaude(v) => v.value.failure.as_ref().map_or_else(
                || v.value.captured.exit_code(),
                |failure| failure.class().exit_code(),
            ),
            Self::DiagnosticBundle(v) if !v.value.complete => 2,
            Self::DoctorInspect(v) => v.value.exit_code(),
            Self::DoctorRepair(v) if !v.value.complete => 2,
            Self::Uninstall(v) if !v.value.complete => 2,
            #[cfg(feature = "import")]
            Self::ImportNode(v) if !v.value.complete => 2,
            Self::AgentStop(v) if !v.value.complete => 2,
            Self::AgentWake(v) => match &v.value.outcome {
                crate::ops::agent_wake::WakeOutcome::Offered => 0,
                crate::ops::agent_wake::WakeOutcome::Pending => 2,
                crate::ops::agent_wake::WakeOutcome::Refused
                | crate::ops::agent_wake::WakeOutcome::Delivered => 1,
            },
            Self::ProjectRemove(v) if !matches!(v.value.outcome.as_str(), "removed" | "absent") => {
                2
            }
            Self::RuntimeDown(v) if !v.value.complete => 2,
            Self::StoreForget(v) if v.value.outcome == "incomplete" => 2,
            Self::StoreRestore(v) if v.value.outcome == "refused" => 1,
            Self::RuntimeUp(v) if v.value.state == "pending" => 2,
            Self::EventRead(v) => match &v.value {
                EventOutput::Present(_) => 0,
                EventOutput::Other(value) => value.exit_code(),
            },
            Self::WorkingStateGet(v) => v.value.value.exit_code(),
            Self::ConfigGet(v) => v.value.value.exit_code(),
            Self::ConfigList(v) => v.value.page.window().exit_code(false),
            Self::AgentShow(v) => v.value.agent.exit_code(),
            Self::Resume(v) => v.value.exit_code(),
            Self::SessionContext(v) if v.value.truncated || !v.value.failures.is_empty() => 2,
            Self::AgentList(v) => v.value.page.window().exit_code(false),
            Self::HistoryList(v) => v.value.page.window().exit_code(false),
            Self::HistorySearch(v) => v.value.page.window().exit_code(false),
            Self::ProjectStatus(v) => {
                let project = v.value.project.exit_code();
                if project != 0 {
                    return project;
                }
                if matches!(v.value.setup.state, SetupState::Unreadable) {
                    return 3;
                }
                v.value
                    .agents
                    .as_ref()
                    .map(|page| page.window().exit_code(false))
                    .unwrap_or(0)
                    .max(
                        v.value
                            .projects
                            .as_ref()
                            .map(|page| page.window().exit_code(false))
                            .unwrap_or(0),
                    )
            }
            Self::MessageList(v) => message::exit_code(&v.value),
            Self::ChiefInbox(v) => crate::chief::inbox::exit_code(&v.value),
            _ => 0,
        }
    }
}

const fn equal(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}
const fn same_path(a: &[&str], b: &[&str]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if !equal(a[i], b[i]) {
            return false;
        }
        i += 1;
    }
    true
}
// These are source mirror invariants, not a separately maintained catalogue count.
const _: () = {
    let mut i = 0;
    while i < CATALOGUE.len() {
        let row = CATALOGUE[i];
        assert!(!row.name.is_empty(), "operation names are nonempty");
        if let CliExposure::None { reason } = row.cli {
            assert!(reason.len() >= 12, "omitted CLI exposure needs a reason");
        }
        match row.mcp {
            McpExposure::None { reason } => {
                assert!(reason.len() >= 12, "omitted MCP exposure needs a reason")
            }
            McpExposure::Tool {
                name,
                title,
                description,
            } => {
                assert!(name.len() > 12, "MCP tool names start with stateengine_");
                let prefix = b"stateengine_";
                let bytes = name.as_bytes();
                let mut p = 0;
                while p < prefix.len() {
                    assert!(
                        bytes[p] == prefix[p],
                        "MCP tool names start with stateengine_"
                    );
                    p += 1;
                }
                while p < bytes.len() {
                    assert!(
                        (bytes[p] >= b'a' && bytes[p] <= b'z')
                            || (bytes[p] >= b'0' && bytes[p] <= b'9')
                            || bytes[p] == b'_',
                        "MCP tool names use lowercase ASCII"
                    );
                    p += 1;
                }
                assert!(
                    !title.is_empty() && !description.is_empty(),
                    "exposed tools need readable descriptions"
                );
                assert!(
                    !matches!(row.auth, Auth::Owner),
                    "owner operations have no MCP tool"
                );
            }
        }
        if row.anonymous {
            assert!(
                equal(row.name, "meta.version")
                    || equal(row.name, "meta.help")
                    || equal(row.name, "meta.guide")
                    || equal(row.name, "meta.schema"),
                "only installed metadata is anonymous"
            );
        }
        if matches!(row.human_only, HumanPolicy::Always | HumanPolicy::ConfigKey) {
            assert!(
                !matches!(row.auth, Auth::Session) && matches!(row.mcp, McpExposure::None { .. }),
                "human operations are CLI only and admit the owner"
            );
            assert!(
                matches!(row.auth, Auth::Owner) || matches!(row.human_only, HumanPolicy::ConfigKey),
                "only per-key policy may admit agents"
            );
        }
        let mut j = 0;
        while j < i {
            let before = CATALOGUE[j];
            assert!(
                !equal(row.name, before.name),
                "operation names must be unique"
            );
            if let (McpExposure::Tool { name: a, .. }, McpExposure::Tool { name: b, .. }) =
                (row.mcp, before.mcp)
            {
                assert!(!equal(a, b), "MCP tool names must be unique");
            }
            if let (
                CliExposure::Leaf {
                    path: a,
                    select: a_select,
                    ..
                },
                CliExposure::Leaf {
                    path: b,
                    select: b_select,
                    ..
                },
            ) = (row.cli, before.cli)
                && same_path(a, b)
            {
                match (a_select, b_select) {
                    (Selector::Always, Selector::Always) => {
                        panic!("CLI leaf paths require distinct selectors")
                    }
                    (Selector::Flag(a), Selector::Flag(b)) => {
                        assert!(!equal(a, b), "CLI leaf paths require distinct selectors")
                    }
                    _ => (),
                }
            }
            j += 1;
        }
        i += 1;
    }
};

#[cfg(test)]
mod input_schema_tests {
    use super::{CATALOGUE, advertised_input_schema, input_schema, meta::mcp_tools};
    use serde_json::Value;

    #[test]
    fn every_op_input_schema_advertises_an_object() {
        for meta in CATALOGUE {
            let schema = input_schema(meta.name)
                .unwrap_or_else(|| panic!("{} has no input schema", meta.name));
            assert_eq!(
                schema.get("type"),
                Some(&Value::String("object".into())),
                "{} advertises a non-object input root",
                meta.name
            );
        }
    }

    #[test]
    fn whoami_discovery_advertises_object_arguments() {
        let tools = mcp_tools().unwrap_or_else(|error| panic!("mcp tool list: {error}"));
        let whoami = tools
            .iter()
            .find(|tool| tool.name == "stateengine_whoami")
            .unwrap_or_else(|| panic!("whoami tool registered"));
        assert_eq!(
            whoami.input_schema.get("type"),
            Some(&Value::String("object".into()))
        );
        let properties = whoami
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("whoami advertises properties"));
        assert!(properties.contains_key("agent_id"));
        assert!(properties.contains_key("project_id"));
    }

    #[test]
    fn unit_struct_schema_root_null_is_rewritten_to_object() {
        let schema = advertised_input_schema(serde_json::json!({
            "type": "null",
            "title": "IdentityWhoami"
        }));
        assert_eq!(
            schema,
            serde_json::json!({"type": "object", "title": "IdentityWhoami"})
        );
    }
}
