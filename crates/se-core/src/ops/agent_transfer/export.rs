//! One saved agent as a bundle: its settings and note from their current
//! records, its conversations from history, all from one read.
use super::{
    AgentExport, AgentExportOutput, AgentMovedView, admit,
    bundle::{self, Bundle, Note, Settings, Source},
    gather::Gathered,
};
use crate::{commit::Cx, ops, ops::inputs::Validate, scope, store_error::store_error};
use se_store::{
    Actor, EventBody, GrantKey, PermissionProfile, PositionPurpose, Snapshot, StoredText,
};
use se_types::{AgentId, Read, Result, SeError};
use sha2::{Digest, Sha256};

const OP: &str = "agent.export";
/// Longest profile name an import accepts.
const MAX_PROFILE_BYTES: usize = 64;

/// The bundle and its description. The caller writes the file, or returns the
/// bundle itself.
pub fn read<R: Snapshot>(
    input: &AgentExport,
    now: se_types::UnixMicros,
    cx: &mut Cx<'_, R>,
) -> Result<AgentExportOutput> {
    input.validate()?;
    admit(OP, cx)?;
    let agent = saved_agent(cx, &input.agent)?;
    let newest = cx
        .read
        .agent_change(agent.clone())
        .map_err(|error| store_error(&error))?;
    let through = cx
        .read
        .position_cursor(&newest, PositionPurpose::Continuity(agent.clone()))
        .map_err(|error| store_error(&error))?;
    let mut redaction = Redaction::default();
    let mut warnings = Vec::new();
    let settings = settings(&agent, &mut redaction, &mut warnings, cx)?;
    let working_note = note(&agent, &mut redaction, &mut warnings, cx)?;
    let project = ops::receipt::named_project(cx)?;
    let now = i64::try_from(now.get())
        .map_err(|_| SeError::invalid("export clock", "representable Unix microseconds"))?;
    let mut document = Bundle {
        schema: bundle::BUNDLE_SCHEMA.into(),
        source: redaction.source(project, &agent, now)?,
        agent: settings,
        working_note,
        history: Default::default(),
    };
    let used = bundle::encode(&document)?.len();
    let gathered = Gathered::read(
        &agent,
        bundle::MAX_BUNDLE_BYTES.saturating_sub(used),
        &mut redaction,
        cx,
    )?;
    warnings.extend(gathered.warnings);
    warnings.extend(redaction.warning());
    document.history = gathered.history;
    // Encoded from the value the caller gets, so whoever writes it out holds
    // the very bytes described here.
    let value = serde_json::to_value(&document)
        .map_err(|error| scope::unreadable("agent bundle", &error.to_string()))?;
    let bytes = bundle::encode(&value)?;
    if bytes.len() > bundle::MAX_BUNDLE_BYTES {
        return Err(SeError::too_large(
            "agent bundle",
            bundle::MAX_BUNDLE_BYTES,
            bytes.len(),
        ));
    }
    let moved = moved(&agent, cx.read)?;
    Ok(AgentExportOutput {
        agent: se_types::Named {
            id: agent,
            name: document.agent.name.clone(),
        },
        bundle_schema: bundle::BUNDLE_SCHEMA.into(),
        bytes: bytes.len() as u64,
        sha256: se_types::hex_lower(&Sha256::digest(&bytes)),
        through,
        sessions: document.history.sessions.len() as u64,
        turns: document.history.turns.len() as u64,
        omitted: document.history.omitted,
        redacted: redaction.changed,
        working_note: document.working_note.is_some(),
        moved,
        warnings,
        path: None,
        bundle: Some(value),
    })
}

/// Where this agent was moved, if it was.
pub(crate) fn moved<R: Snapshot>(agent: &AgentId, read: &mut R) -> Result<Option<AgentMovedView>> {
    read.agent_move(agent.clone())
        .map_err(|error| store_error(&error))?
        .map(|moved| {
            Ok(AgentMovedView {
                to: moved.to,
                moved_at: ops::receipt::timestamp(moved.recorded_at_us)?,
            })
        })
        .transpose()
}

/// The saved agent `selector` names.
pub(super) fn saved_agent<R: Snapshot>(cx: &mut Cx<'_, R>, selector: &str) -> Result<AgentId> {
    match scope::selected_actor(cx, selector)? {
        Actor::Agent(agent) => Ok(agent),
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => Err(
            SeError::invalid("agent selector", "a saved agent, not the owner"),
        ),
    }
}

fn settings<R: Snapshot>(
    agent: &AgentId,
    redaction: &mut Redaction,
    warnings: &mut Vec<String>,
    cx: &mut Cx<'_, R>,
) -> Result<Settings> {
    const RECOVERY: &str = "Restore access to this agent's saved records, then export it again.";
    let principal = scope::require_present(
        cx.read
            .principal(Actor::Agent(agent.clone()))
            .map_err(|error| store_error(&error))?,
        "saved agent identity",
        RECOVERY,
    )?;
    let original = principal.original.as_deref().unwrap_or(&principal.current);
    if matches!(
        &original.body,
        EventBody::PrincipalRegistered {
            ephemeral: Some(_),
            ..
        }
    ) {
        return Err(super::conflict(
            OP,
            "temporary agents end with their work and cannot be carried to another home".into(),
            "Export its context with se handoff export --from <agent>, or add a saved agent with se agent add.".into(),
        ));
    }
    let (name, role) = ops::agent::principal_name_role(&principal)?;
    let saved = scope::require_present(
        cx.read
            .profile(agent.clone())
            .map_err(|error| store_error(&error))?,
        "saved agent profile",
        RECOVERY,
    )?;
    let EventBody::ProfileSaved { profile, .. } = saved.current.body else {
        return Err(scope::unreadable(
            "saved agent profile",
            "current event is not a saved profile",
        ));
    };
    let clean_name = redaction.clean(name.clone())?;
    let name = if clean_name == name {
        name
    } else {
        warnings.push("This agent's name held something shaped like a credential. Import it under a name of its own with --name <name>.".into());
        registrable(&clean_name)
    };
    let mut kept = |label: &str, value: Option<String>| redaction.setting(label, value, warnings);
    let saved = profile.provider_settings;
    let mut provider_settings = se_types::ProviderSettings {
        model_provider: kept("model provider", saved.model_provider)?,
        base_url: kept("base URL", saved.base_url)?,
        wire_api: kept("wire API", saved.wire_api)?,
        reasoning_effort: kept("reasoning effort", saved.reasoning_effort)?,
        context_window: saved.context_window,
    };
    if provider_settings.model_provider.is_none() {
        // Both belong to the provider that is named beside them.
        provider_settings.base_url = None;
        provider_settings.wire_api = None;
    }
    Ok(Settings {
        name,
        harness: kept("harness", profile.harness)?,
        model: kept("model", profile.model)?,
        effort: kept("effort", profile.effort)?,
        provider_settings: provider_settings.into(),
        role: role
            .map(|role| redaction.clean_within(role, ops::inputs::MAX_ROLE_BYTES))
            .transpose()?,
        provider: profile.provider.id().into(),
        profile: redaction.clean_within(profile.named_profile, MAX_PROFILE_BYTES)?,
        permission: permission(profile.permission).into(),
        external: profile.external,
        can_create: can_create(agent, cx)?,
    })
}

/// What is left of a redacted name, in characters a name may have.
fn registrable(name: &str) -> String {
    let kept: String = name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || " ._-".contains(*ch))
        .take(64)
        .collect();
    let kept = kept.trim_start_matches(|ch: char| !ch.is_ascii_alphanumeric());
    if kept.is_empty() {
        "agent".into()
    } else {
        kept.into()
    }
}

/// How a bundle spells what a permission profile allowed.
pub(super) fn permission(value: PermissionProfile) -> &'static str {
    match value {
        PermissionProfile::ReadOnly => "read-only",
        PermissionProfile::WorkspaceWrite => "workspace-write",
        PermissionProfile::NamedFullBypass => "bypass",
    }
}

fn can_create<R: Snapshot>(agent: &AgentId, cx: &mut Cx<'_, R>) -> Result<bool> {
    let grant = cx
        .read
        .grant(
            Actor::Agent(agent.clone()),
            GrantKey::AgentCanCreate(agent.clone()),
        )
        .map_err(|error| store_error(&error))?;
    if matches!(grant, Read::Absent { .. }) {
        return Ok(false);
    }
    let grant = scope::require_present(
        grant,
        "saved agent grant",
        "Restore access to this agent's create grant, then export it again.",
    )?;
    Ok(matches!(
        grant.current.body,
        EventBody::GrantRecorded { active: true, .. }
    ))
}

fn note<R: Snapshot>(
    agent: &AgentId,
    redaction: &mut Redaction,
    warnings: &mut Vec<String>,
    cx: &mut Cx<'_, R>,
) -> Result<Option<Note>> {
    let saved = cx
        .read
        .working_state(agent.clone())
        .map_err(|error| store_error(&error))?;
    if matches!(saved, Read::Absent { .. }) {
        return Ok(None);
    }
    let saved = scope::require_present(
        saved,
        "saved working note",
        "Restore access to this agent's working note, then export it again.",
    )?;
    let saved_at_us = ops::receipt::event_time(&saved.current);
    let EventBody::WorkingStateSet { text, .. } = saved.current.body else {
        return Err(scope::unreadable(
            "saved working note",
            "current event has another kind",
        ));
    };
    match text {
        StoredText::Present(text) => Ok(Some(Note {
            text: redaction.clean_within(text, se_types::WORKING_STATE_MAX_BYTES)?,
            saved_at_us,
        })),
        StoredText::Erased { .. } => {
            warnings.push(
                "The working note was erased with se forget, so it is not in this bundle.".into(),
            );
            Ok(None)
        }
    }
}

/// Removes anything shaped like a credential from text that leaves the home,
/// and counts the texts it had to change. The mark it leaves can be longer than
/// what it replaces, so a text at its limit is cut again to fit it.
#[derive(Clone, Copy, Default)]
pub(super) struct Redaction {
    pub changed: u64,
    shortened: u64,
}
impl Redaction {
    /// Historical IDs may be owner-supplied labels, just like the name.
    fn source(
        &mut self,
        project: se_types::Named<se_types::ProjectId>,
        agent: &AgentId,
        now: i64,
    ) -> Result<Source> {
        Ok(Source {
            project_id: self.clean_within(project.id.into(), 512)?,
            project: self.clean(project.name)?,
            agent_id: self.clean_within(agent.to_string(), 512)?,
            exported_at: ops::receipt::timestamp(now)?,
        })
    }

    pub fn clean(&mut self, text: String) -> Result<String> {
        let cleaned = se_types::redact::redact_credentials(&text)?;
        if cleaned == text {
            return Ok(text);
        }
        self.changed += 1;
        Ok(cleaned.into_owned())
    }

    /// [`Self::clean`], within the `limit` an import holds this text to.
    pub fn clean_within(&mut self, text: String, limit: usize) -> Result<String> {
        let mut text = self.clean(text)?;
        if text.len() > limit {
            text.truncate(text.floor_char_boundary(limit));
            self.shortened += 1;
        }
        Ok(text)
    }

    /// A saved setting, left out when it held a credential: what remained of
    /// it would no longer set anything.
    fn setting(
        &mut self,
        label: &str,
        value: Option<String>,
        warnings: &mut Vec<String>,
    ) -> Result<Option<String>> {
        let before = self.changed;
        let Some(value) = value.map(|value| self.clean(value)).transpose()? else {
            return Ok(None);
        };
        if self.changed == before {
            return Ok(Some(value));
        }
        warnings.push(format!(
            "The saved {label} held something shaped like a credential, so it is not in this bundle. Set it again after the import with `se agent configure`."
        ));
        Ok(None)
    }

    fn warning(&self) -> Option<String> {
        (self.shortened > 0).then(|| {
            format!(
                "{} cut to fit after a credential was removed from {}.",
                super::counted(self.shortened, "text was", "texts were"),
                if self.shortened == 1 { "it" } else { "them" }
            )
        })
    }
}

#[test]
fn legacy_source_ids_are_redacted_in_the_bundle() -> Result<()> {
    const SECRET: &str = "sk-syntheticNotReal0000";
    struct Registry;
    impl se_types::LegacyIdRegistry for Registry {
        fn contains(&self, kind: se_types::IdKind, text: &str) -> Result<bool> {
            Ok(kind == se_types::IdKind::AgentId && text == SECRET)
        }
    }
    let project = se_types::Named {
        id: se_types::ProjectId::from_legacy(SECRET)?,
        name: "sample".into(),
    };
    let agent = AgentId::from_registered_legacy(SECRET, &Registry)?;
    let mut redaction = Redaction::default();
    let source = redaction.source(project, &agent, 1)?;
    assert_eq!(source.project_id, "[redacted token]");
    assert_eq!(source.agent_id, "[redacted token]");
    assert_eq!(redaction.changed, 2);
    Ok(())
}
