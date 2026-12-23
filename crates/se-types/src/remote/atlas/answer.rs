//! What a paired machine answers, one body for each query family.
use super::RemoteAtlasKind;
use crate::{
    Page, Read,
    code::{
        Answer, CoChanged, CodeChange, DiffScope, Impact, InspectFocus, Outline, ReferenceHit,
        RepoCoverage, RepoMap, SearchResults, Trace,
    },
    remote::RemoteResponse,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasFindOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<SearchResults>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasInspectOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus: Option<InspectFocus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outline: Option<Answer<Read<Outline>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refs: Option<Answer<Read<Page<ReferenceHit>>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<Answer<Read<Impact>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<Answer<Read<Page<CodeChange>>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasRefsOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Page<ReferenceHit>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasImpactOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Impact>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub co_changed: Option<CoChanged>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasOutlineOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Outline>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasMapOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<RepoMap>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasChangesOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Page<CodeChange>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasTraceOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Trace>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasCoverageOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<RepoCoverage>>,
}

/// Closed typed response body matching one `RemoteAtlasQuery` variant.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RemoteAtlasBody {
    Find(RemoteAtlasFindOutput),
    Inspect(Box<RemoteAtlasInspectOutput>),
    Refs(RemoteAtlasRefsOutput),
    Impact(Box<RemoteAtlasImpactOutput>),
    Outline(RemoteAtlasOutlineOutput),
    Map(RemoteAtlasMapOutput),
    Changes(RemoteAtlasChangesOutput),
    Trace(RemoteAtlasTraceOutput),
    Coverage(RemoteAtlasCoverageOutput),
}

impl RemoteAtlasBody {
    pub fn kind(&self) -> RemoteAtlasKind {
        match self {
            Self::Find(_) => RemoteAtlasKind::Find,
            Self::Inspect(_) => RemoteAtlasKind::Inspect,
            Self::Refs(_) => RemoteAtlasKind::Refs,
            Self::Impact(_) => RemoteAtlasKind::Impact,
            Self::Outline(_) => RemoteAtlasKind::Outline,
            Self::Map(_) => RemoteAtlasKind::Map,
            Self::Changes(_) => RemoteAtlasKind::Changes,
            Self::Trace(_) => RemoteAtlasKind::Trace,
            Self::Coverage(_) => RemoteAtlasKind::Coverage,
        }
    }
}

pub type RemoteAtlasResult = RemoteResponse<RemoteAtlasBody>;
impl RemoteAtlasResult {
    pub const SCHEMA: &str = "stateengine.remote-atlas/v1";
}
