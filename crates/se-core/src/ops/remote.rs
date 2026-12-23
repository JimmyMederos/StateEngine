//! Closed source-client commands. Remote targets never select a local project.
use super::inputs::{Validate, bounded};
use schemars::JsonSchema;
use se_types::{
    Result, SeError,
    code::{AtlasText as _, QueryText},
    remote::*,
};
use serde::{Deserialize, Serialize};

pub fn validate_alias(host: &str) -> Result<()> {
    bounded("remote host alias", host, 64, false)?;
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SeError::invalid(
            "remote host alias",
            "1..64 ASCII letters, digits, hyphens or underscores from an Owner-configured binding",
        ));
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteListCall {
    pub host: String,
    pub request: RemoteList,
}
impl Validate for RemoteListCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)?;
        self.request.validate()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteWatchCall {
    pub host: String,
    pub request: RemoteWatch,
    /// Non-authoritative source-side reader partition; absent keeps legacy reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reader_id: Option<[u8; 16]>,
    #[serde(default)]
    pub wait_ms: u32,
    #[serde(skip)]
    #[schemars(skip)]
    pub follow: bool,
}
impl Validate for RemoteWatchCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)?;
        self.request.validate()?;
        if self.wait_ms > 30_000 {
            return Err(SeError::invalid("remote wait_ms", "0..30000 milliseconds"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteLaunchCall {
    pub host: String,
    pub request: RemoteLaunch,
}
impl Validate for RemoteLaunchCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteStopCall {
    pub host: String,
    pub request: RemoteStop,
}
impl Validate for RemoteStopCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteDelegateCall {
    pub host: String,
    pub request: RemoteDelegate,
}
impl Validate for RemoteDelegateCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)?;
        self.request.validate()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteSendCall {
    pub host: String,
    pub request: RemoteSend,
    /// Optional replay precondition, never authority or a new key selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_binding: Option<Box<RemoteBindingSelection>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteBindingSelection {
    pub host: RemoteHostId,
    pub grant: se_types::RemoteGrantId,
}
impl Validate for RemoteSendCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)?;
        self.request.validate()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasCall {
    pub host: String,
    pub request: Box<RemoteAtlas>,
}
impl Validate for RemoteAtlasCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)?;
        self.request.validate()?;
        validate_remote_atlas_query(&self.request.query)
    }
}

impl From<&RemoteAtlasOptions> for super::AtlasOptions {
    fn from(o: &RemoteAtlasOptions) -> Self {
        Self {
            root: o.root.clone(),
            cursor: o.cursor.clone(),
            limit: o.limit,
            byte_budget: o.byte_budget,
            format: o.format,
            explain: o.explain,
            require_complete: o.require_complete,
        }
    }
}
impl From<&super::AtlasOptions> for RemoteAtlasOptions {
    fn from(o: &super::AtlasOptions) -> Self {
        Self {
            root: o.root.clone(),
            cursor: o.cursor.clone(),
            limit: o.limit,
            byte_budget: o.byte_budget,
            format: o.format,
            explain: o.explain,
            require_complete: o.require_complete,
        }
    }
}

/// Convert a validated `RemoteAtlasQuery` into the local `AtlasRead` plan.
pub fn remote_atlas_read(query: &RemoteAtlasQuery) -> Result<super::AtlasRead> {
    query.validate()?;
    let read = match query {
        RemoteAtlasQuery::Find {
            query,
            search_kind,
            paths,
            languages,
            mode,
            order,
            full,
            regex,
            options,
        } => super::AtlasRead::Find(super::AtlasFind {
            query: query.clone(),
            kind: *search_kind,
            paths: paths.clone(),
            languages: languages.clone(),
            mode: *mode,
            order: *order,
            full: *full,
            regex: *regex,
            options: super::AtlasOptions::from(options),
        }),
        RemoteAtlasQuery::Inspect {
            target,
            section,
            include_body,
            options,
        } => super::AtlasRead::Inspect(super::AtlasInspect {
            target: target.clone(),
            section: *section,
            include_body: *include_body,
            options: super::AtlasOptions::from(options),
        }),
        RemoteAtlasQuery::Refs {
            target,
            kinds,
            include_name_only,
            options,
        } => super::AtlasRead::Refs(super::AtlasRefs {
            target: target.clone(),
            kinds: kinds.clone(),
            include_name_only: *include_name_only,
            options: super::AtlasOptions::from(options),
        }),
        RemoteAtlasQuery::Impact {
            target,
            diff,
            depth,
            include_name_only,
            options,
        } => super::AtlasRead::Impact(super::AtlasImpact {
            target: target.clone(),
            diff: diff.clone(),
            depth: *depth,
            include_name_only: *include_name_only,
            options: super::AtlasOptions::from(options),
        }),
        RemoteAtlasQuery::Outline { path, options } => {
            super::AtlasRead::Outline(super::AtlasOutline {
                path: QueryText::new(path.as_str())?,
                options: super::AtlasOptions::from(options),
            })
        }
        RemoteAtlasQuery::Map { options } => super::AtlasRead::Map(super::AtlasMap {
            options: super::AtlasOptions::from(options),
        }),
        RemoteAtlasQuery::Changes {
            since,
            paths,
            languages,
            options,
        } => super::AtlasRead::Changes(super::AtlasChanges {
            since: since.clone(),
            paths: paths.clone(),
            languages: languages.clone(),
            options: super::AtlasOptions::from(options),
        }),
        RemoteAtlasQuery::Trace {
            from,
            to,
            depth,
            options,
        } => super::AtlasRead::Trace(super::AtlasTrace {
            from: from.clone().map(Box::new),
            to: to.clone().map(Box::new),
            depth: *depth,
            options: super::AtlasOptions::from(options),
        }),
        RemoteAtlasQuery::Coverage { options } => {
            super::AtlasRead::Coverage(super::AtlasCoverage {
                options: super::AtlasOptions::from(options),
            })
        }
    };
    validate_atlas_read(&read)?;
    Ok(read)
}

fn validate_remote_atlas_query(query: &RemoteAtlasQuery) -> Result<()> {
    remote_atlas_read(query).map(|_| ())
}

fn validate_atlas_read(read: &super::AtlasRead) -> Result<()> {
    match read {
        super::AtlasRead::Ask(v) => v.validate(),
        super::AtlasRead::Find(v) => v.validate(),
        super::AtlasRead::Inspect(v) => v.validate(),
        super::AtlasRead::Refs(v) => v.validate(),
        super::AtlasRead::Impact(v) => v.validate(),
        super::AtlasRead::Outline(v) => v.validate(),
        super::AtlasRead::Map(v) => v.validate(),
        super::AtlasRead::Coverage(v) => v.validate(),
        super::AtlasRead::Changes(v) => v.validate(),
        super::AtlasRead::Trace(v) => v.validate(),
    }
}

/// Convert a read-only `AnyOutput` from `se-atlas-host` into a typed `RemoteAtlasBody`.
pub fn remote_atlas_body(output: super::AnyOutput) -> Result<RemoteAtlasBody> {
    match output {
        super::AnyOutput::AtlasFind(v) => Ok(RemoteAtlasBody::Find(RemoteAtlasFindOutput {
            answer: v.value.answer,
        })),
        super::AnyOutput::AtlasInspect(v) => Ok(RemoteAtlasBody::Inspect(Box::new(
            RemoteAtlasInspectOutput {
                focus: v.value.focus,
                outline: v.value.outline,
                refs: v.value.refs,
                impact: v.value.impact,
                changes: v.value.changes,
            },
        ))),
        super::AnyOutput::AtlasRefs(v) => Ok(RemoteAtlasBody::Refs(RemoteAtlasRefsOutput {
            answer: v.value.answer,
        })),
        super::AnyOutput::AtlasImpact(v) => {
            Ok(RemoteAtlasBody::Impact(Box::new(RemoteAtlasImpactOutput {
                answer: v.value.answer,
                diff: v.value.diff,
                co_changed: v.value.co_changed,
            })))
        }
        super::AnyOutput::AtlasOutline(v) => {
            Ok(RemoteAtlasBody::Outline(RemoteAtlasOutlineOutput {
                answer: v.value.answer,
            }))
        }
        super::AnyOutput::AtlasMap(v) => Ok(RemoteAtlasBody::Map(RemoteAtlasMapOutput {
            answer: v.value.answer,
        })),
        super::AnyOutput::AtlasChanges(v) => {
            Ok(RemoteAtlasBody::Changes(RemoteAtlasChangesOutput {
                answer: v.value.answer,
            }))
        }
        super::AnyOutput::AtlasTrace(v) => Ok(RemoteAtlasBody::Trace(RemoteAtlasTraceOutput {
            answer: v.value.answer,
        })),
        super::AnyOutput::AtlasCoverage(v) => {
            Ok(RemoteAtlasBody::Coverage(RemoteAtlasCoverageOutput {
                answer: v.value.answer,
            }))
        }
        _ => Err(SeError::invalid(
            "remote Atlas output",
            "one of the read-only Atlas answer families",
        )),
    }
}

/// Convert a `RemoteAtlasBody` into its matching local Atlas `AnyOutput`
/// variant so exit-code checks and compact rendering share one code path.
pub fn remote_atlas_local_output(body: &RemoteAtlasBody) -> super::AnyOutput {
    match body {
        RemoteAtlasBody::Find(v) => super::AtlasFindOutput {
            answer: v.answer.clone(),
        }
        .into(),
        RemoteAtlasBody::Inspect(v) => super::AtlasInspectOutput {
            focus: v.focus.clone(),
            outline: v.outline.clone(),
            refs: v.refs.clone(),
            impact: v.impact.clone(),
            changes: v.changes.clone(),
        }
        .into(),
        RemoteAtlasBody::Refs(v) => super::AtlasRefsOutput {
            answer: v.answer.clone(),
        }
        .into(),
        RemoteAtlasBody::Impact(v) => super::AtlasImpactOutput {
            answer: v.answer.clone(),
            diff: v.diff.clone(),
            co_changed: v.co_changed.clone(),
        }
        .into(),
        RemoteAtlasBody::Outline(v) => super::AtlasOutlineOutput {
            answer: v.answer.clone(),
        }
        .into(),
        RemoteAtlasBody::Map(v) => super::AtlasMapOutput {
            answer: v.answer.clone(),
        }
        .into(),
        RemoteAtlasBody::Changes(v) => super::AtlasChangesOutput {
            answer: v.answer.clone(),
        }
        .into(),
        RemoteAtlasBody::Trace(v) => super::AtlasTraceOutput {
            answer: v.answer.clone(),
        }
        .into(),
        RemoteAtlasBody::Coverage(v) => super::AtlasCoverageOutput {
            answer: v.answer.clone(),
        }
        .into(),
    }
}

pub(super) fn remote_atlas_exit(body: &RemoteAtlasBody, require_complete: bool) -> u8 {
    remote_atlas_local_output(body)
        .atlas_exit(require_complete)
        .unwrap_or(2)
}

// The local envelope owns the schema; wire and local consumers share each body.
pub use se_types::remote::{
    RemoteAtlasBody as RemoteAtlasOutput, RemoteDelegateBody as RemoteDelegateOutput,
    RemoteLaunchBody as RemoteLaunchOutput, RemoteListBody as RemoteListOutput,
    RemoteSendBody as RemoteSendOutput, RemoteStopBody as RemoteStopOutput,
    RemoteWatchBody as RemoteWatchOutput,
};

/// Internal source IPC only: obtain the nonsecret binding facts after native
/// admission, before the CLI submits its send. No target request or mutation;
/// the earlier local pending echo carries only the submitted selectors.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemotePrepareSendCall {
    pub host: String,
    pub request: RemoteSend,
}
impl Validate for RemotePrepareSendCall {
    fn validate(&self) -> Result<()> {
        validate_alias(&self.host)?;
        self.request.validate()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct RemoteSendPreparation {
    pub host: RemoteHostId,
    pub grant: se_types::RemoteGrantId,
    pub target: RemoteTarget,
    pub session: se_types::SessionId,
    pub idempotency_key: se_types::IdempotencyKey,
    pub body_bytes: u32,
}
