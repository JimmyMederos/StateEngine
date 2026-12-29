//! One variant per wire family; several operations share a receipt type.
//! Families and human kinds still come from the operation catalogue metadata.
use super::*;
use serde::{Serialize, Serializer};
macro_rules! output_types {
    ($( $( #[$cfg:meta] )* $variant:ident => $input:ty, $output:ty; )+) => {
        #[derive(Clone, Debug)]
        pub enum AnyOutput { $( $( #[$cfg] )* $variant(Box<Envelope<$output>>), )+ }
        impl AnyOutput {
            pub fn family(&self) -> Family { match self { $( $( #[$cfg] )* Self::$variant(_)=><$input>::META.family, )+ } }
            pub fn maintenance_pending(&self) -> bool { match self { $( $( #[$cfg] )* Self::$variant(value)=>value.maintenance_pending, )+ } }
            pub fn with_maintenance_pending(mut self, pending: bool) -> Self {
                match &mut self { $( $( #[$cfg] )* Self::$variant(value)=>value.maintenance_pending=pending, )+ }
                self
            }
            pub fn elsewhere(&self) -> Option<&str> { match self { $( $( #[$cfg] )* Self::$variant(value)=>value.elsewhere.as_deref(), )+ } }
            pub fn with_elsewhere(mut self, about: String) -> Self {
                match &mut self { $( $( #[$cfg] )* Self::$variant(value)=>value.elsewhere=Some(about), )+ }
                self
            }
            pub fn human_kind(&self) -> HumanKind { match self { $( $( #[$cfg] )* Self::$variant(_)=><$input>::META.human, )+ } }
            /// Called by the host with this request's store measurements. Direct
            /// output constructors leave diagnostics absent.
            pub fn with_write_timings(mut self, timings: ReceiptWriteTimings) -> Self {
                match &mut self { $( $( #[$cfg] )* Self::$variant(value)=>value.diagnostics=Some(OutputDiagnostics { write_timings: timings, host_phases: None, capture_commits: Vec::new() }), )+ }
                self
            }
        }
        impl AnyOutput {
            /// Attach only to an already measured hosted completion; ordinary
            /// reads/direct results never acquire synthetic write diagnostics.
            pub fn with_host_phases(mut self, phases: HostPhaseTimings) -> Self {
                match &mut self { $( $( #[$cfg] )* Self::$variant(value)=> {
                    if let Some(diagnostics) = &mut value.diagnostics {
                        diagnostics.host_phases = Some(phases);
                    }
                }, )+ }
                self
            }
            pub fn with_capture_commits(mut self, commits: Vec<CaptureCommitDiagnostics>) -> se_types::Result<Self> {
                if commits.len() > 128 {
                    return Err(se_types::SeError::invalid("capture diagnostics", "at most 128 commits per signal"));
                }
                if !commits.is_empty() {
                    let Self::HookClaude(value) = &mut self else {
                        return Err(se_types::SeError::invalid("capture diagnostics", "the hook output family only"));
                    };
                    for commit in &commits { commit.write_timings.validate()?; }
                    let diagnostics = value.diagnostics.as_mut().ok_or_else(||
                        se_types::SeError::invalid("capture diagnostics", "measured write diagnostics"))?;
                    diagnostics.capture_commits = commits;
                }
                Ok(self)
            }
        }
        impl Serialize for AnyOutput {
            fn serialize<S:Serializer>(&self,serializer:S)->std::result::Result<S::Ok,S::Error> { match self { $( $( #[$cfg] )* Self::$variant(value)=>value.serialize(serializer), )+ } }
        }
        impl<'de> serde::Deserialize<'de> for AnyOutput {
            fn deserialize<D:serde::Deserializer<'de>>(decoder:D)->std::result::Result<Self,D::Error> {
                let value=<serde_json::Value as serde::Deserialize>::deserialize(decoder)?;
                let family=value.get("schema").and_then(serde_json::Value::as_str).ok_or_else(||serde::de::Error::custom("missing output family schema"))?.to_owned();
                $( $( #[$cfg] )* if family==<$input>::META.family.schema() {
                    let envelope=serde_json::from_value::<Envelope<$output>>(value).map_err(serde::de::Error::custom)?;
                    if let Some(diagnostics)=&envelope.diagnostics {
                        diagnostics.write_timings.validate().map_err(serde::de::Error::custom)?;
                        if !diagnostics.capture_commits.is_empty() && family != "se.hook-result/v1" {
                            return Err(serde::de::Error::custom("capture diagnostics require the hook output family"));
                        }
                        if diagnostics.capture_commits.len() > 128 {
                            return Err(serde::de::Error::custom("capture diagnostics exceed the per-signal bound"));
                        }
                        for commit in &diagnostics.capture_commits {
                            commit.write_timings.validate().map_err(serde::de::Error::custom)?;
                        }
                    }
                    return Ok(Self::$variant(Box::new(envelope)));
                })+
                Err(serde::de::Error::custom("unknown output family schema"))
            }
        }
        $( $( #[$cfg] )* impl From<$output> for AnyOutput {
            fn from(value:$output)->Self { Self::$variant(Box::new(Envelope::new(<$input>::META.family,value))) }
        })+
    }
}
output_types! {
AtlasAugment => AtlasAugment, AtlasHookOutput;
AtlasAsk => AtlasAsk, AtlasAskOutput;
AtlasFind => AtlasFind, AtlasFindOutput;
AtlasInspect => AtlasInspect, AtlasInspectOutput;
AtlasRefs => AtlasRefs, AtlasRefsOutput;
AtlasImpact => AtlasImpact, AtlasImpactOutput;
AtlasChanges => AtlasChanges, AtlasChangesOutput;
AtlasOutline => AtlasOutline, AtlasOutlineOutput;
AtlasTrace => AtlasTrace, AtlasTraceOutput;
AtlasMap => AtlasMap, AtlasMapOutput;
AtlasCoverage => AtlasCoverage, AtlasCoverageOutput;
RemotePrepareSend => RemotePrepareSendCall, RemoteSendPreparation;
RemoteList => RemoteListCall, RemoteListOutput;
RemoteWatch => RemoteWatchCall, RemoteWatchOutput;
RemoteSend => RemoteSendCall, RemoteSendOutput;
RemoteLaunch => RemoteLaunchCall, RemoteLaunchOutput;
RemoteStop => RemoteStopCall, RemoteStopOutput;
RemoteDelegate => RemoteDelegateCall, RemoteDelegateOutput;
RemoteAtlas => RemoteAtlasCall, RemoteAtlasOutput;
Resume => Resume, ResumeOutput;
HandoffExport => HandoffExport, HandoffOutput;
SessionContext => SessionContextRequest, SessionContextOutput;
MetaVersion => MetaVersion, VersionOutput;
MetaHelp => MetaHelp, HelpOutput;
MetaGuide => MetaGuide, GuideOutput;
MetaSchema => MetaSchema, SchemaCatalogue;
IdentityWhoami => IdentityWhoami, PrincipalOutput;
ProjectInit => ProjectInit, InitOutput;
ProjectMove => ProjectMove, MoveOutput;
WorktreeRemove => WorktreeRemove, WorktreeRemoveOutput;
#[cfg(feature = "import")]
ImportNode => ImportNode, ImportReceipt;
ProjectStatus => ProjectStatus, StatusOutput;
DiagnosticBundle => DiagnosticBundle, DiagnosticBundleOutput;
DoctorInspect => DoctorInspect, Diagnosis;
DoctorRepair => DoctorRepair, RepairOutput;
EventRead => EventRead, EventOutput;
HistoryList => HistoryList, HistoryPage;
HistorySearch => HistorySearch, SearchPage;
MessageSend => MessageSend, MessageOutput;
MessageList => MessageList, MessagePage;
MessageWait => MessageWait, MessageWaitOutput;
MessageRead => MessageRead, MessageReadOutput;
MessageDisposition => MessageAck, DispositionReceipt;
WorkingStateGet => WorkingStateGet, WorkingStateOutput;
WorkingStateSet => WorkingStateSet, WorkingStateReceipt;
SessionPublishTurn => SessionPublishTurn, SessionPublishTurnOutput;
HookClaude => HookClaude, HookResult;
RuntimeUp => RuntimeUp, RuntimeStart;
RuntimeDown => RuntimeDown, RuntimeStop;
Uninstall => Uninstall, UninstallOutput;
AgentCreate => AgentCreate, AgentReceipt;
AgentExport => AgentExport, AgentExportOutput;
AgentMove => AgentMove, AgentMoveOutput;
AgentImport => AgentImport, AgentImportOutput;
AgentLaunch => AgentLaunch, LaunchReply;
AgentStop => AgentStop, StopResult;
AgentWake => AgentWake, WakeResult;
DelegateStart => DelegateStart, DelegateStartOutput;
DelegateCancel => DelegateCancel, DelegateCancelOutput;
ProjectRemove => ProjectRemove, RemoveResult;
StoreForget => StoreForget, ErasureReceipt;
StoreRestore => StoreRestore, RestoreResult;
CredentialRecover => CredentialRecover, CredentialRecoverOutput;
AgentShow => AgentShow, AgentStatusOutput;
AgentList => AgentList, AgentPage;
CaptainSet => CaptainSet, CaptainSetOutput;
CaptainClear => CaptainClear, CaptainClearOutput;
CaptainShow => CaptainShow, CaptainShowOutput;
ChiefInit => ChiefInit, ChiefInitOutput;
ChiefShow => ChiefShow, ChiefShowOutput;
ChiefAttach => ChiefAttach, ChiefAttachOutput;
ChiefRevoke => ChiefRevoke, ChiefRevokeOutput;
ChiefStatus => ChiefStatus, ChiefStatusOutput;
ChiefLaunch => ChiefLaunch, ChiefLaunchOutput;
ChiefResume => ChiefResume, ChiefResumeOutput;
ChiefStop => ChiefStop, ChiefStopOutput;
ChiefInbox => ChiefInbox, ChiefInboxOutput;
AssignmentList => AssignmentList, AssignmentPage;
AssignmentWrite => AssignmentWrite, AssignmentWriteOutput;
ConfigGet => ConfigGet, ConfigValueOutput;
ConfigSet => ConfigSet, AgentConfigReceipt;
ConfigList => ConfigList, ConfigPageOutput;
HarnessAdd => HarnessAdd, HarnessAddOutput;
DelegationSet => DelegationSet, DelegationSetOutput;
HarnessList => HarnessList, HarnessListOutput;
}

impl From<LaunchResult> for AnyOutput {
    fn from(value: LaunchResult) -> Self {
        Self::from(LaunchReply::from(value))
    }
}
