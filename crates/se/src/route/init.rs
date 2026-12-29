//! Explicit setup owns absent-store creation and finishes missing durable facts
//! on retry. Detected harnesses receive the shared project MCP configuration.
use super::{
    execute,
    files::{DirectLease, Files},
    first_init, owner, setup,
};
use crate::bootstrap::Bootstrap;
use se_config::config_policy::ConfigFile;
use se_core::{
    commit::Cx,
    dispatch::Kernel,
    ops::*,
    scope,
    store_error::{store_error, write_error},
};
use se_store::{
    Actor, Admission, DirectStore, LeaseIdentity, LeaseMode, ReadStore, Scope, Snapshot,
    SqliteDirect, SqliteFactory, StoreFactory, StoreInfo, StoreOptions,
};
use se_types::{AgentId, HumanId, NativePath, ProjectId, Read, Result, SeError, StoreId};
use std::time::Duration;
#[path = "init/repository.rs"]
mod repository;

fn mcp_setup_error(mut error: SeError, committed: bool) -> SeError {
    if committed {
        error.body = error.body.with_committed(se_types::ErrorCommitted::Yes);
    }
    error.body = error.body.with_remedy(se_types::Remedy {
        text: if committed {
            "Project registration was saved. Resolve the reported MCP configuration issue, then retry se init.".into()
        } else {
            "Resolve the reported MCP configuration issue, then retry se init.".into()
        },
        command: None,
    });
    error
}
fn present<R: ReadStore>(store: &R, admission: &Admission, actor: Actor) -> Result<bool> {
    let mut snap = super::select::open_snapshot(store, admission)?;
    let found = snap.principal(actor).map_err(|e| store_error(&e));
    let closed = snap.close().map_err(|e| store_error(&e));
    let found = found?;
    closed?;
    match found {
        Read::Present { .. } => Ok(true),
        Read::Absent { .. } => Ok(false),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("setup principal", &what)),
    }
}
fn append(
    store: &mut SqliteDirect,
    lease: &DirectLease,
    batch: se_store::AtomicBatch,
    changed: &mut Vec<String>,
) -> Result<se_store::CommitReceipt> {
    let key = batch.request.as_ref().map(|r| r.key.clone());
    let receipt = store
        .append(batch, lease)
        .map_err(|e| write_error(&e, "project.init", key.as_ref(), &[]))?;
    if receipt.durability != se_store::CommitDurability::Full {
        return Err(scope::unreadable(
            "setup publication",
            "identity registration did not return FULL durability",
        ));
    }
    if receipt.maintenance_failed {
        changed
            .push("committed setup facts; storage checkpoint maintenance remains pending".into());
    }
    Ok(receipt)
}
fn prepare_input(
    cx: &Bootstrap,
    input: &mut ProjectInit,
    fresh_home: bool,
) -> Result<(
    ConfigFile,
    repository::Repository,
    Option<super::adoption::Plan>,
)> {
    if cx.session.is_some() {
        return Err(SeError::new(se_types::Detail::OwnerRequired(
            se_types::details::OwnerRequired {
                op: "project.init".into(),
            },
        )));
    }
    let mut configuration = super::harness_setup::prepare(cx, input)?;
    if input.harness.is_some() {
        let binding = se_core::harness_selection::resolve(
            &configuration,
            input.provider,
            input.harness.as_deref(),
        )?;
        input.provider = Some(binding.provider);
        input.harness = binding.harness;
    }
    preset_profile(&mut configuration, input, fresh_home)?;
    if let Some(profile_name) = input.profile.as_deref() {
        let provider = input.provider.unwrap_or(configuration.launch.provider);
        configuration.resolve_profile(profile_name, provider, true)?;
    }
    if input.provider == Some(se_types::Provider::Acp)
        && (input.preset.is_some() || input.profile.is_some() || input.harness.is_some())
    {
        let profile = input
            .requested_profile()
            .unwrap_or(configuration.providers.acp.profile.as_str());
        let harness = input
            .harness
            .as_deref()
            .or(configuration.acp.harness.as_deref());
        configuration.acp_settings(harness, profile)?;
    }
    if input.adopt && input.harness.is_some() {
        return Err(SeError::invalid(
            "harness adoption",
            "named protocol descriptors launch managed sessions; choose Claude Code or Codex for adoption",
        ));
    }
    let repository = repository::observe(cx, input)?;
    if input.launch {
        return Err(SeError::new(se_types::Detail::FeatureUnavailable(
            se_types::details::FeatureUnavailable {
                subject: "init --launch".into(),
                reason: "combined registration and launch is not supported in this build".into(),
                next_step:
                    "Run se init without --launch, then run its printed first-launch command."
                        .into(),
            },
        )));
    }
    let adoption = input
        .adopt
        .then(|| super::adoption::prepare(cx, input))
        .transpose()?;
    Ok((configuration, repository, adoption))
}
/// Ensure built-in preset profiles exist. When `--preset` is given, also
/// verify and select it as the home default. On a fresh home, persist an
/// explicit built-in `--provider` as `[launch].provider`.
fn preset_profile(
    configuration: &mut ConfigFile,
    input: &ProjectInit,
    fresh_home: bool,
) -> Result<()> {
    if input.no_config_write.is_skip() {
        return Ok(());
    }
    if let Some(preset) = input.preset {
        project::ensure_preset_profile(configuration, input.provider, preset)?;
    } else {
        project::ensure_builtin_profiles(configuration);
    }
    if fresh_home {
        se_core::harness_selection::ensure_launch_provider(
            configuration,
            input.provider,
            input.harness.as_deref(),
        );
    }
    Ok(())
}
enum SetupLease {
    Direct(DirectLease),
    LiveHost {
        files: Files,
        endpoint: Box<se_host::EndpointRecord>,
        observed: owner::FileOwner,
    },
}
fn acquire_setup_lease(cx: &Bootstrap, human_only: bool) -> Result<SetupLease> {
    // Ordinary setup changes only this state home. Its no-replace publication
    // and direct writer lease coordinate setup without blocking other homes
    // behind an unrelated account-wide install or PATH edit.
    let (before, observed) = setup::uncommitted((|| {
        let before =
            setup::inspect_for_init(&cx.home, receipt::timestamp(execute::now_us()?)?, false)?;
        let observed = match &before {
            setup::Setup::Absent(_) => owner::without_store(&cx.home)?,
            setup::Setup::Present(reader) => {
                let files = Files::open(&cx.home).map_err(|e| store_error(&e))?;
                owner::from_inventory(&owner::inventory(reader, &files)?)?
            }
        };
        observed.authorize("project.init", observed.os_owner(), false, human_only)?;
        Ok((before, observed))
    })())?;
    let files = Files::create_or_adopt_empty(&cx.home).map_err(|e| store_error(&e))?;
    drop(before);
    if let Some(lease) = DirectLease::acquire_setup(
        files,
        LeaseIdentity {
            store: None,
            generation: 1,
            mode: LeaseMode::DirectClient,
        },
    )
    .map_err(|e| store_error(&e))?
    {
        return Ok(SetupLease::Direct(lease));
    }
    let files = Files::open(&cx.home).map_err(|e| store_error(&e))?;
    if let Read::Present { value: endpoint } = execute::endpoint(&files)? {
        return Ok(SetupLease::LiveHost {
            files,
            endpoint: Box::new(endpoint),
            observed,
        });
    }
    Err(SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "setup writer".into(),
            reason: "another setup, removal, uninstall or runtime holds this home's lease".into(),
            next_step:
                "Wait for that operation, or run se down with the same --home, then retry se init"
                    .into(),
            stop_conflict: None,
        },
    )))
}
fn reobserve_after_exclusion(
    cx: &Bootstrap,
    lease: &mut DirectLease,
    quarantined: bool,
    human_only: bool,
) -> Result<(owner::FileOwner, setup::Setup)> {
    let before = setup::inspect_for_init(
        &cx.home,
        receipt::timestamp(execute::now_us()?)?,
        quarantined,
    )?;
    let files = &lease.files;
    first_init::resumable(files)?;
    let observed = match &before {
        setup::Setup::Absent(_) => owner::without_store(&cx.home)?,
        setup::Setup::Present(reader) => owner::from_inventory(&owner::inventory(reader, files)?)?,
    };
    observed.authorize("project.init", observed.os_owner(), false, human_only)?;
    lease.identity.store = match &before {
        setup::Setup::Present(reader) => Some(reader.info().map_err(|e| store_error(&e))?.id),
        setup::Setup::Absent(_) => None,
    };
    Ok((observed, before))
}
fn establish_identity_and_credentials(files: &Files, before: &setup::Setup) -> Result<()> {
    match before {
        setup::Setup::Present(reader) => {
            super::identity::require_machine(files)?;
            match super::credential::read(files)? {
                Read::Absent { .. } => {
                    let inventory = owner::inventory(reader, files)?;
                    let [human] = inventory.owners.as_slice() else {
                        return Err(scope::unreadable(
                            "explicit setup credential",
                            "one retained protected owner is required",
                        ));
                    };
                    let admitted = Admission {
                        actor: Actor::Human(human.clone()),
                        scope: Scope::Registry,
                        session: None,
                        generation: 1,
                    };
                    // Explicit init can establish a fresh key after Remove --all,
                    // only with no projects, host or direct writer. Automatic
                    // startup still requires the original key and never repairs it.
                    super::empty_home::verify(files, reader, &admitted, Duration::from_secs(5))?;
                    super::credential::initialize(files)?;
                }
                Read::Present { .. } => (),
                other => {
                    scope::require_present(
                        other,
                        "explicit setup credential",
                        "Restore access to the original credential; unreadable state cannot become a new key.",
                    )?;
                }
            }
        }
        setup::Setup::Absent(_) => {
            super::identity::initialize_machine(files)?;
            super::credential::initialize_before_publish(files, |secret| {
                first_init::prepare(files, secret)
            })?;
        }
    }
    Ok(())
}
fn open_setup_store(cx: &Bootstrap, lease: &mut DirectLease) -> Result<(SqliteDirect, StoreInfo)> {
    let options = StoreOptions {
        state_directory: cx.home.clone(),
        busy_timeout: Duration::from_millis(250),
    };
    let store =
        match SqliteFactory::open_direct(&options, lease).map_err(|e| store_error(&e))? {
            Read::Present { value } => value,
            Read::Absent { .. } => {
                let id =
                    StoreId::from_bytes(execute::facts()?.message.canonical_bytes()?.ok_or_else(
                        || SeError::invalid("store identity", "fresh canonical UUID"),
                    )?)?;
                SqliteFactory::create_direct(&options, lease, id).map_err(|e| store_error(&e))?
            }
            Read::Unreadable { source, reason, .. } => {
                return Err(scope::unreadable(&source, &reason));
            }
            Read::Unknown { what } => return Err(scope::unreadable("setup store", &what)),
        };
    let info = store.info().map_err(|e| store_error(&e))?;
    lease.identity.store = Some(info.id.clone());
    Ok((store, info))
}
fn configure_provider_mcp(
    cx: &Bootstrap,
    repository: &repository::Repository,
    configuration: &ConfigFile,
    value: &mut AnyOutput,
    committed: bool,
) -> Result<()> {
    let AnyOutput::ProjectInit(output) = value else {
        return Err(SeError::invalid(
            "setup result",
            "the committed project setup output",
        ));
    };
    let alternate_home = (crate::bootstrap::default_home().ok().as_ref() != Some(&cx.home))
        .then_some(cx.home.as_path());
    let provider = output.value.agent.provider;
    output.value.changed.extend(
        se_host::provider_mcp::configure(&repository.path, configuration, provider, alternate_home)
            .map_err(|error| mcp_setup_error(error, committed))?,
    );
    Ok(())
}
struct LiveInit<'a> {
    files: Files,
    endpoint: Box<se_host::EndpointRecord>,
    observed: owner::FileOwner,
    repository: &'a repository::Repository,
    configuration: &'a ConfigFile,
    adoption: Option<super::adoption::Plan>,
}
fn execute_live(cx: &Bootstrap, mut input: ProjectInit, live: LiveInit<'_>) -> Result<AnyOutput> {
    let LiveInit {
        files,
        endpoint,
        observed,
        repository,
        configuration,
        adoption,
    } = live;
    // If `input.harness`, `input.preset`, or missing built-in profiles need
    // config entries not yet in the running host's snapshot, the live host
    // persists and reloads them in-place inside `project.init` without
    // interrupting running agents.
    let no_provider_mcp = input.no_provider_mcp;
    input.native_root = Some(NativePath::from_local(repository.path.clone())?);
    input.resolved_name = Some(repository.name.clone());
    let credential = execute::credential(cx, &files)?;
    let options = execute::forwarding_options(cx, &files, &endpoint)?;
    let mut value = crate::ipc::forward(
        &endpoint,
        credential,
        AnyOp::ProjectInit(input),
        &CliSelections::default(),
        Some(observed.native_observation()),
        &options,
    )?;
    let live_committed = matches!(
        &value,
        AnyOutput::ProjectInit(output)
            if !matches!(output.value.outcome, InitOutcome::AlreadyPresent)
                || matches!(output.value.agent.outcome, IdentityOutcome::Created)
                || output.value.changed.iter().any(|entry| {
                    entry == "registered the project owner"
                        || (entry.starts_with("updated ")
                            && entry.contains(" permission profile to "))
                })
    );
    let mark_committed = |e: SeError| {
        if live_committed {
            e.with_committed(se_types::ErrorCommitted::Yes)
        } else {
            e
        }
    };
    if let AnyOutput::ProjectInit(output) = &mut value {
        let created = !matches!(output.value.outcome, InitOutcome::AlreadyPresent);
        if created && (repository.nonempty || repository.git.is_some()) {
            output.value.outcome = InitOutcome::Adopted;
        }
        output.value.repo.git = repository.git.clone();
        output.value.owner.os_user = observed.os_owner().into();
        output.value.import_hint = registration::import_hint(repository);
        output.value.profile.native_server_port = endpoint
            .listener_port
            .or(configuration.runtime.listen_port)
            .unwrap_or(0);
        registration::record_git_identity(
            repository,
            &output.value.project.id,
            created,
            &mut output.value.changed,
        );
        let command = AgentCommand::launch_in_home(
            &output.value.agent.id,
            &cx.home,
            &output.value.project.id,
            true,
        )
        .ok_or_else(|| {
            mark_committed(scope::unreadable(
                "first launch command",
                AgentCommand::HOME_UNAVAILABLE,
            ))
        })?;
        output.value.next = super::command_hint::next(command, "Launch your first agent");
    }
    if let Some(plan) = adoption {
        super::adoption::install(cx, &repository.path, plan, &mut value).map_err(mark_committed)?;
    }
    if no_provider_mcp.is_configure() {
        configure_provider_mcp(cx, repository, configuration, &mut value, live_committed)?;
    }
    Ok(value)
}
pub fn execute(cx: &Bootstrap, mut input: ProjectInit) -> Result<AnyOutput> {
    use se_core::ops::inputs::Validate;
    setup::uncommitted(input.validate())?;
    // Fresh home initialization defaults to the `full` preset unless the owner
    // explicitly picks a stricter level (`--preset default|locked`) or skips
    // config writes (`--no-config-write`). Re-init on an existing home
    // preserves its configured preset unless `--preset` is passed.
    let store_absent = matches!(
        setup::inspect_for_init(
            &cx.home,
            setup::uncommitted(receipt::timestamp(setup::uncommitted(execute::now_us())?))?,
            false,
        ),
        Ok(setup::Setup::Absent(_))
    );
    #[cfg(windows)]
    if store_absent {
        setup::uncommitted(se_config::check_windows_home_path_length(&cx.home))?;
    }
    let fresh_home = matches!(cx.config.origin, crate::config::Origin::BuiltIn) && store_absent;
    if input.no_config_write.is_write()
        && input.preset.is_none()
        && input.profile.is_none()
        && fresh_home
    {
        input.preset = Some(se_config::config_policy::Preset::Full);
    }
    let (configuration, repository, adoption) =
        setup::uncommitted(prepare_input(cx, &mut input, fresh_home))?;
    let human_only = input.profile.as_deref().is_some_and(|profile| {
        se_core::ops::agent_config::profile_is_custom_bypass(profile, Some(&configuration))
    });
    let mut lease = match acquire_setup_lease(cx, human_only)? {
        SetupLease::Direct(lease) => lease,
        SetupLease::LiveHost {
            files,
            endpoint,
            observed,
        } => {
            return execute_live(
                cx,
                input,
                LiveInit {
                    files,
                    endpoint,
                    observed,
                    repository: &repository,
                    configuration: &configuration,
                    adoption,
                },
            );
        }
    };
    // Preserve strict no-follow staging names under exclusive home custody.
    let recovered_changes = setup::quarantine(&lease.files)?;
    // Re-read after exclusion: another setup or removal may have completed
    // between the preliminary owner check and acquisition of this home.
    let (observed, before) =
        reobserve_after_exclusion(cx, &mut lease, !recovered_changes.is_empty(), human_only)?;
    establish_identity_and_credentials(&lease.files, &before)?;
    let (mut store, info) = open_setup_store(cx, &mut lease)?;
    let files = &lease.files;
    let result = first_init::complete(files, &info).and_then(|()| {
        registration::finish(
            cx,
            registration::Plan {
                input: &input,
                repository: &repository,
                configuration: &configuration,
                human_only,
            },
            &observed,
            &mut store,
            &lease,
            recovered_changes,
        )
    });
    let closed = store.close().map_err(|e| store_error(&e));
    match result {
        Ok((mut value, committed)) => {
            let mark_committed = |e: SeError| {
                if committed {
                    e.with_committed(se_types::ErrorCommitted::Yes)
                } else {
                    e
                }
            };
            closed.map_err(mark_committed)?;
            if let Some(plan) = adoption {
                super::adoption::install(cx, &repository.path, plan, &mut value)
                    .map_err(mark_committed)?;
            }
            // Harness health checks may start the host; release setup custody first.
            drop(lease);
            if input.no_provider_mcp.is_configure() {
                configure_provider_mcp(cx, &repository, &configuration, &mut value, committed)?;
            }
            trigger_background_atlas_index(cx, &repository, &configuration, &value);
            Ok(value)
        }
        Err(error) => Err(match closed {
            Ok(()) => error,
            Err(close) => error.with_cause(close),
        }),
    }
}

#[path = "init/agent.rs"]
mod agent_setup;
#[path = "init/registration.rs"]
mod registration;

/// Kick off one-shot background Atlas indexing without blocking `se init` or
/// leaving a long-lived runtime daemon behind.
fn trigger_background_atlas_index(
    cx: &Bootstrap,
    repository: &repository::Repository,
    configuration: &ConfigFile,
    value: &AnyOutput,
) {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        if !configuration.atlas.enabled || !repository.nonempty {
            return;
        }
        let AnyOutput::ProjectInit(output) = value else {
            return;
        };
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let mut command = std::process::Command::new(exe);
        command
            .arg("__atlas-warm")
            .arg(&cx.home)
            .arg(output.value.project.id.as_str())
            .arg(&repository.path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
        }
        let _ = command.spawn();
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (cx, repository, configuration, value);
    }
}
