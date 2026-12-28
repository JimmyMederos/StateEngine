//! Recreating an exported agent here, under a new ID: identity, settings,
//! grant, note and conversations commit together or not at all. Whatever this
//! home cannot keep is named in the output, never dropped unseen.
use super::{
    AgentImport, AgentImportOutput, ImportOutcome, ImportSource, OmittedTurns, UnsupportedField,
    admit, argument,
    bundle::{self, Bundle, Note, Settings, Unread},
    export::permission,
    recreate::{Recreated, recorded_time},
    require_schema,
};
use crate::{
    commit::{Cx, OpStep},
    dispatch::{Kernel, PlanStep},
    ops,
    ops::inputs::Validate,
    scope,
    store_error::store_error,
};
use se_config::config_policy::{ConfigFile, Provider, harness::validate_name};
use se_store::{
    Actor, Door, EventBody, Expected, GrantKey, InputText, NewEvent, PermissionProfile,
    PrincipalKind, Profile, Snapshot,
};
use se_types::{AgentId, Detail, IdempotencyKey, Read, Result, SeError, details, terminal};
use sha2::{Digest, Sha256};

const OP: &str = se_store::import::AGENT_IMPORT_OPERATION;
/// Things not kept that are named one by one; the rest share a last entry, so
/// the reply to a committed import always fits one message.
const MAX_UNSUPPORTED: usize = 64;
/// Source labels and historical destination names share the reply budget.
/// Reserve room for the ellipsis inside the byte limit.
fn label(value: &str) -> String {
    const LIMIT: usize = 256;
    let mut clean = terminal::line(value).into_owned();
    if clean.len() > LIMIT {
        clean.truncate(clean.floor_char_boundary(LIMIT - '…'.len_utf8()));
        clean.push('…');
    }
    clean
}

pub struct AgentImportThen {
    request: IdempotencyKey,
    report: Box<Report>,
}

/// What the bundle told and what became of it, for the output.
struct Report {
    source: ImportSource,
    can_create: bool,
    sessions: u64,
    turns: u64,
    omitted: OmittedTurns,
    working_note: bool,
    unsupported: Vec<UnsupportedField>,
    warnings: Vec<String>,
}

pub fn plan<R: Snapshot>(
    kernel: &Kernel,
    input: AgentImport,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    input.validate()?;
    configuration.validate()?;
    admit(OP, cx)?;
    require_schema(OP, cx.read)?;
    let digest = Sha256::digest(bundle::encode(&input.bundle)?);
    let intent = serde_json::json!({
        "bundle_sha256": se_types::hex_lower(&digest),
        "name": input.name,
        "profile": input.profile,
    });
    let (bundle, unread) = bundle::parse(&input.bundle)?;
    let Bundle {
        source,
        agent: mut settings,
        working_note,
        history,
        ..
    } = bundle;
    let omitted = history.omitted;
    if let Some(name) = input.name {
        settings.name = name;
    }
    check_settings(&settings)?;
    // A retry must reach the store's own record of the first request, even
    // though that request's agent now holds the name.
    if !already_requested(&input.idempotency_key, cx)? {
        require_free_name(&settings.name, cx)?;
    }
    let mut warnings = Vec::new();
    let profile = profile(&settings, input.profile, configuration, &mut warnings)?;
    if settings.can_create {
        warnings.push(format!("This agent may create and delegate to other agents, as it could where it came from. Withdraw that with `se config set {} false`.", argument(&format!("agent.{}.can-create", settings.name))));
    }
    let agent = kernel.facts()?.agent.clone();
    let recreated = Recreated::new(kernel, &agent, history, cx)?;
    let unsupported = not_kept(unread, recreated.skipped);
    let report = Report {
        source: ImportSource {
            project_id: label(&source.project_id),
            project: label(&source.project),
            agent_id: label(&source.agent_id),
            exported_at: label(&source.exported_at),
        },
        can_create: settings.can_create,
        sessions: recreated.sessions,
        turns: recreated.turns,
        omitted,
        working_note: working_note.is_some(),
        unsupported,
        warnings,
    };
    let mut events = Assembler {
        kernel,
        events: Vec::new(),
    };
    register(&mut events, agent.clone(), settings, profile, cx)?;
    if let Some(note) = working_note {
        keep_note(&mut events, agent, note, cx)?;
    }
    for event in recreated.events {
        events.add(event)?;
    }
    let mut events = events.events.into_iter();
    let first = events
        .next()
        .ok_or_else(|| scope::unreadable("agent import", "nothing to register"))?;
    let mut batch = kernel.batch(OP, input.idempotency_key.clone(), intent, first, cx)?;
    batch.events.extend(events);
    Ok(OpStep::Commit {
        batch,
        then: crate::ports::Then::AgentImport(AgentImportThen {
            request: input.idempotency_key,
            report: Box::new(report),
        }),
    })
}

/// The new agent itself: its identity, settings and create grant.
fn register<R: Snapshot>(
    events: &mut Assembler<'_>,
    agent: AgentId,
    settings: Settings,
    profile: Profile,
    cx: &mut Cx<'_, R>,
) -> Result<()> {
    let actor = Actor::Agent(agent.clone());
    let owner = owner(cx)?;
    events.now(
        EventBody::PrincipalRegistered {
            principal: actor.clone(),
            kind: PrincipalKind::Agent,
            owner,
            created_by: Some(cx.admission.actor.clone()),
            name: settings.name,
            role: settings
                .role
                .map(|role| role.trim().to_owned())
                .unwrap_or_default(),
            ephemeral: None,
            expected: Expected::Absent,
        },
        cx,
    )?;
    events.now(
        EventBody::ProfileSaved {
            agent: agent.clone(),
            profile,
            expected: Expected::Absent,
        },
        cx,
    )?;
    if settings.can_create {
        events.now(
            EventBody::GrantRecorded {
                principal: actor,
                key: GrantKey::AgentCanCreate(agent),
                active: true,
                expected: Expected::Absent,
            },
            cx,
        )?;
    }
    Ok(())
}

fn keep_note<R: Snapshot>(
    events: &mut Assembler<'_>,
    agent: AgentId,
    note: Note,
    cx: &Cx<'_, R>,
) -> Result<()> {
    ops::inputs::bounded(
        "agent bundle working_note.text",
        &note.text,
        se_types::WORKING_STATE_MAX_BYTES,
        true,
    )?;
    let saved_at_us = recorded_time("working_note.saved_at_us", note.saved_at_us)?;
    let event = events.now(
        EventBody::WorkingStateSet {
            agent,
            text: InputText::Inline(note.text),
            expected: Expected::Absent,
        },
        cx,
    )?;
    event.header.occurred_at_us = saved_at_us;
    Ok(())
}

/// Gives each event of the import its own identity, in order.
struct Assembler<'a> {
    kernel: &'a Kernel,
    events: Vec<NewEvent>,
}
impl Assembler<'_> {
    /// The Owner does this now, on the bundle's word.
    fn now<R: Snapshot>(
        &mut self,
        body: EventBody<InputText>,
        cx: &Cx<'_, R>,
    ) -> Result<&mut NewEvent> {
        let mut event = self.kernel.event(body, cx)?;
        event.header.door = Door::Import;
        self.add(event)
    }
    fn add(&mut self, mut event: NewEvent) -> Result<&mut NewEvent> {
        if !self.events.is_empty() {
            event.header.event =
                ops::process_commit::derived_event(self.kernel, self.events.len() as u64)?;
        }
        self.events.push(event);
        self.events
            .last_mut()
            .ok_or_else(|| scope::unreadable("agent import", "nothing to record"))
    }
}

fn already_requested<R: Snapshot>(key: &IdempotencyKey, cx: &mut Cx<'_, R>) -> Result<bool> {
    let receipt = cx
        .read
        .operation_receipt(cx.admission.actor.clone(), key.clone())
        .map_err(|error| store_error(&error))?;
    if matches!(receipt, Read::Absent { .. }) {
        return Ok(false);
    }
    scope::require_present(
        receipt,
        "agent import request identity",
        "Retry the original agent import in this project with the same --key; do not allocate a new key.",
    )?;
    Ok(true)
}

fn require_free_name<R: Snapshot>(name: &str, cx: &mut Cx<'_, R>) -> Result<()> {
    let holder = cx
        .read
        .name_holder(name)
        .map_err(|error| store_error(&error))?;
    match holder {
        None => Ok(()),
        Some(holder) => {
            let project = scope::project(cx.admission)?;
            Err(
                crate::store_error::principal_name_conflict(&project, name, &holder).advise(
                    "Import it under another name with --name <name>, or use the existing agent.",
                ),
            )
        }
    }
}

fn owner<R: Snapshot>(cx: &mut Cx<'_, R>) -> Result<se_types::HumanId> {
    let project = scope::require_present(
        cx.read
            .project(scope::project(cx.admission)?)
            .map_err(|error| store_error(&error))?,
        "agent import project",
        "Select an initialized project in this data home before importing an agent.",
    )?;
    let original = project.original.as_deref().unwrap_or(&project.current);
    let EventBody::ProjectRegistered { owner, .. } = &original.body else {
        return Err(scope::unreadable(
            "agent import project",
            "original owner registration is unavailable",
        ));
    };
    if cx.admission.actor != Actor::Human(owner.clone()) {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired { op: OP.into() },
        )));
    }
    Ok(owner.clone())
}

/// The bundle's settings obey what `se agent add` asks of a person.
fn check_settings(settings: &Settings) -> Result<()> {
    use ops::inputs::{bounded, name, role};
    name("agent bundle agent.name", &settings.name).map_err(|error| {
        error.advise("Import it under a name this version accepts with --name <name>.")
    })?;
    if let Some(value) = &settings.role
        && !value.trim().is_empty()
    {
        role("agent bundle agent.role", value, true)?;
    }
    if let Some(value) = &settings.harness {
        validate_name(value)?;
    }
    if let Some(value) = &settings.model {
        single_line("agent bundle agent.model", value, 256)?;
    }
    if let Some(value) = &settings.effort {
        single_line("agent bundle agent.effort", value, 64)?;
    }
    bounded("agent bundle agent.profile", &settings.profile, 64, false)
}

fn single_line(field: &str, value: &str, maximum: usize) -> Result<()> {
    ops::inputs::bounded(field, value, maximum, false)?;
    if value.chars().any(char::is_control) {
        return Err(SeError::invalid(field, "text without control characters"));
    }
    Ok(())
}

/// The profile to save. Permissions always come from this home's own named
/// profile, never from the bundle's word for what the name allowed.
fn profile(
    settings: &Settings,
    chosen: Option<String>,
    configuration: &ConfigFile,
    warnings: &mut Vec<String>,
) -> Result<Profile> {
    let provider = Provider::from_id(&settings.provider).ok_or_else(|| {
        SeError::new(Detail::FeatureUnavailable(details::FeatureUnavailable {
            subject: "agent bundle provider".into(),
            reason: format!(
                "this agent runs on `{}`, which this StateEngine does not know",
                terminal::preview_line(&settings.provider, 64, "…")
            ),
            next_step: "Update StateEngine in this home, then import the same file again.".into(),
        }))
        .with_committed(se_types::ErrorCommitted::No)
    })?;
    let provider_settings: se_types::ProviderSettings = settings.provider_settings.clone().into();
    provider_settings.validate(provider)?;
    if let Some(url) = &provider_settings.base_url {
        warnings.push(format!(
            "This agent sends its conversations and provider credentials to {url}, as its bundle says. Launch it only if you trust that address."
        ));
    }
    let selected = settings.harness.as_deref().unwrap_or(provider.id());
    if crate::harness_selection::resolve(configuration, None, Some(selected)).is_err() {
        warnings.push(format!(
            "The harness `{selected}` is not set up in this home. Set it up with `se harness add`, or choose another with `se agent configure {} --harness <harness>`, before launching this agent.",
            argument(&settings.name)
        ));
    }
    let explicit = chosen.is_some();
    let named_profile = chosen.unwrap_or_else(|| settings.profile.clone());
    let permission = match configuration.resolve_profile(&named_profile, provider, true) {
        Ok(resolved) => {
            let here = ops::agent::permission_of(&resolved);
            if !explicit && permission(here) != settings.permission {
                warnings.push(format!(
                    "The profile `{named_profile}` allows {} here; where this agent came from it allowed {}.",
                    permission(here),
                    terminal::preview_line(&settings.permission, 64, "…")
                ));
            }
            here
        }
        Err(error) if explicit => return Err(error),
        // Read-only until the Owner saves a profile that exists here; a
        // launch refuses a profile this home does not define.
        Err(_) => {
            warnings.push(format!(
                "The permission profile `{named_profile}` is not defined in this home. Choose one that is with `se agent configure {} --profile <profile>` before launching this agent.",
                argument(&settings.name)
            ));
            PermissionProfile::ReadOnly
        }
    };
    Ok(Profile {
        provider_settings,
        provider: provider.into(),
        harness: settings.harness.clone(),
        model: settings.model.clone(),
        permission,
        named_profile,
        effort: settings.effort.clone(),
        external: settings.external,
    })
}

/// Everything in the bundle that was not kept, for the output: fields this
/// version does not know, then `skipped` conversations and turns. Names come
/// from the file, so they are cut and made safe to print.
fn not_kept(unread: Unread, skipped: Vec<UnsupportedField>) -> Vec<UnsupportedField> {
    let mut all = unread
        .into_iter()
        .map(|(path, count)| UnsupportedField {
            path: terminal::preview_line(&path, 256, "…"),
            reason: "this version of StateEngine does not know this field".into(),
            count,
        })
        .chain(skipped);
    let mut listed: Vec<_> = all.by_ref().take(MAX_UNSUPPORTED).collect();
    let rest = all.fold(0_u64, |rest, field| rest.saturating_add(field.count));
    if rest > 0 {
        listed.push(UnsupportedField {
            path: "(more)".into(),
            reason: "only the first 64 are named".into(),
            count: rest,
        });
    }
    listed
}

pub fn committed<R: Snapshot>(
    then: AgentImportThen,
    receipt: se_store::CommitReceipt,
    cx: &mut Cx<'_, R>,
) -> Result<AgentImportOutput> {
    ops::receipt::receipt_key(&receipt, &then.request, "agent import receipt")?;
    let event = ops::receipt::committed_event(cx.read, &receipt)?;
    let commit = ops::receipt::write_fields(&receipt, &event)?;
    if event.header.scope != cx.admission.scope || event.header.actor != cx.admission.actor {
        return Err(scope::unreadable(
            "agent import receipt",
            "committed scope or actor differs",
        ));
    }
    let EventBody::PrincipalRegistered {
        principal: Actor::Agent(agent),
        name,
        role,
        ..
    } = event.body
    else {
        return Err(scope::unreadable(
            "agent import receipt",
            "primary event is not an agent registration",
        ));
    };
    let saved = scope::require_present(
        cx.read
            .profile(agent.clone())
            .map_err(|error| store_error(&error))?,
        "agent import profile",
        scope::COMMITTED_READ_RECOVERY,
    )?;
    let EventBody::ProfileSaved { profile, .. } = saved.current.body else {
        return Err(scope::unreadable(
            "agent import profile",
            "current event is not a saved profile",
        ));
    };
    let Report {
        source,
        can_create,
        sessions,
        turns,
        omitted,
        working_note,
        unsupported,
        warnings,
    } = *then.report;
    let mut project = ops::receipt::named_project(cx)?;
    project.name = label(&project.name);
    Ok(AgentImportOutput {
        commit,
        outcome: match receipt.state {
            se_store::CommitState::Committed => ImportOutcome::Imported,
            se_store::CommitState::Replayed | se_store::CommitState::NaturalKeyReplay => {
                ImportOutcome::Existing
            }
        },
        project,
        agent: ops::AgentReceiptValue {
            harness: profile.harness,
            id: agent,
            name,
            provider: profile.provider.into(),
            model: profile.model,
            reasoning_effort: profile
                .provider_settings
                .reasoning_effort
                .or(profile.effort),
            profile: profile.named_profile,
            role: (!role.is_empty()).then_some(role),
            idle_ttl_seconds: None,
        },
        external: profile.external,
        can_create,
        source,
        sessions,
        turns,
        omitted,
        working_note,
        unsupported,
        warnings,
        process_started: ops::NoProcessStarted,
    })
}

#[test]
fn oversized_destination_name_fits_the_import_reply() {
    let name = "界".repeat(300_000);
    let preview = label(&name);
    assert_eq!(preview, format!("{}…", "界".repeat(84)));
    assert!(preview.len() <= 256);
    assert_eq!(label(&"a".repeat(256)), "a".repeat(256));
}
