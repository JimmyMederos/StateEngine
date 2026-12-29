//! Human presence is observed before stdin secrets, startup, keys or networking.
use super::*;
use crate::{bootstrap::Bootstrap, remote_owner::Input};
use se_core::{scope, store_error::store_error};
use se_host::client::{ClientOptions, lease::Deadline};
use se_store::ReadPhase;
use se_types::{Result, SeError};
pub(crate) fn execute_bounded(
    cx: &Bootstrap,
    input: Input,
    bound: &Deadline,
) -> Result<se_host::remote::OwnerOutput> {
    let mut setup = setup::uncommitted((|| {
        bound.remaining()?;
        if cx.session.is_some() {
            return Err(SeError::invalid(
                "remote authority control",
                "native human presence; session authority cannot pair or expose a listener",
            ));
        }
        let setup = setup::inspect_phase(&cx.home, Some(bound))?;
        bound.remaining()?;
        Ok(setup)
    })())?;
    let mut bootstrapped = false;
    if matches!(setup, setup::Setup::Absent(_)) && input.is_bootstrap() {
        bootstrap_default_workspace(cx)?;
        bootstrapped = true;
        setup = setup::inspect_phase(&cx.home, Some(bound)).map_err(setup::after_prior_write)?;
    }
    let pre_bootstrap = |result: Result<_>| {
        if bootstrapped {
            result.map_err(setup::after_prior_write)
        } else {
            setup::uncommitted(result)
        }
    };
    let (files, owner, bootstrap, input) = pre_bootstrap((|| {
        bound.remaining()?;
        let setup::Setup::Present((files, (reader, phase))) = setup else {
            return Err(setup::required(cx));
        };
        let caller = admit_caller(cx, phase, &files, bound)?;
        bound.remaining()?;
        if input.requires_terminal() {
            se_core::admission::require_human_terminal(
                "remote authority control",
                &caller.admission,
                &caller.terminal,
            )?;
        }
        let owner = caller.owner.ok_or_else(|| {
            SeError::invalid(
                "remote authority control",
                "an independently observed native human Owner",
            )
        })?;
        let bootstrap = input.is_bootstrap();
        let input = input.resolve();
        input.validate()?;
        drop(reader);
        bound.remaining()?;
        Ok((files, owner, bootstrap, input))
    })())?;
    let (endpoint, started_host) =
        resolve_owner_endpoint(cx, &files, bound).map_err(|e| guard_prior(bootstrapped, e))?;
    let prior_write = bootstrapped || started_host;
    restore_image_caches(cx, &endpoint, bound).map_err(|e| guard_prior(prior_write, e))?;
    let output = crate::ipc::forward_owner(
        &endpoint,
        execute::credential(cx, &files).map_err(|e| guard_prior(prior_write, e))?,
        input,
        owner.native_observation(),
        &ClientOptions {
            expected_generation: Some(endpoint.generation),
            timeout: bound.remaining().map_err(|e| guard_prior(prior_write, e))?,
            cancelled: bound.cancelled(),
        },
        crate::ipc::PreReplyPolicy::from_autostart(started_host),
    )
    .map_err(|e| guard_prior(bootstrapped, e))?;
    if bootstrap
        && let Err(error) = se_proc::native_ipc::publish_remote_image_cache(
            &cx.home,
            endpoint.image_sha256,
            &bound.native_bound(),
        )
    {
        diagnostic!(
            "Remote setup completed; the optional executable proof cache could not be saved: {error}"
        );
    }
    Ok(output)
}
fn guard_prior(prior: bool, error: SeError) -> SeError {
    if prior {
        setup::after_prior_write(error)
    } else {
        error
    }
}
fn resolve_owner_endpoint(
    cx: &Bootstrap,
    files: &files::Files,
    bound: &Deadline,
) -> Result<(se_host::EndpointRecord, bool)> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let mut diagnostic = |_: &str| Ok(());
        let host = autostart::endpoint_status(cx, files, bound, &mut diagnostic)?;
        Ok((host.endpoint, host.started))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (cx, bound);
        let endpoint = scope::require_present(
            execute::endpoint(files)?,
            "remote control host",
            "Start the existing native host before remote setup on this platform.",
        )?;
        Ok((endpoint, false))
    }
}
fn bootstrap_default_workspace(cx: &Bootstrap) -> Result<()> {
    let workspace = cx.home.join("workspaces/default");
    let observed = owner::without_store(&cx.home)?;
    observed.authorize("SSH initial setup", observed.os_owner(), false, false)?;
    let files = files::Files::create(&cx.home).map_err(|e| store_error(&e))?;
    let workspace_root = cx.home.join("workspaces");
    files
        .0
        .prepare_directory(&workspace_root)
        .map_err(|e| scope::unreadable("remote workspace", &e.to_string()))?;
    se_proc::NativeStateFiles::open(&workspace_root)
        .and_then(|native| native.prepare_directory(&workspace))
        .map_err(|e| scope::unreadable("remote workspace", &e.to_string()))?;
    init::execute(
        cx,
        se_core::ops::ProjectInit {
            harness: None,
            repo: Some(
                workspace
                    .to_str()
                    .ok_or_else(|| SeError::invalid("remote workspace", "a native UTF-8 path"))?
                    .to_owned(),
            ),
            native_root: None,
            name: Some("default".into()),
            resolved_name: None,
            agent: "main".into(),
            provider: None,
            model: None,
            preset: None,
            profile: None,
            external: false,
            no_provider_mcp: se_core::ops::ProviderMcpSetup::Configure,
            no_config_write: se_core::ops::HomeConfigWrite::Write,
            launch: false,
            adopt: false,
            idempotency_key: se_types::IdempotencyKey::new("remote-initial-setup")?,
        },
    )?;
    Ok(())
}
fn admit_caller(
    cx: &Bootstrap,
    mut phase: ReadPhase,
    files: &files::Files,
    bound: &Deadline,
) -> Result<admit::Caller> {
    let mode = se_host::OwnerInventoryMode::Strict;
    let caller = admit::observe_with_mode(cx, &mut phase, files, mode, Some(bound));
    super::execute::finish_read(caller, phase.close().map_err(|error| store_error(&error)))
}
fn restore_image_caches(
    cx: &Bootstrap,
    endpoint: &se_host::EndpointRecord,
    bound: &Deadline,
) -> Result<()> {
    crate::ipc::restore_host_image(&cx.home, endpoint, bound).map_err(|error| {
        scope::unreadable("protected executable cache", &error.to_string()).with_cause(error)
    })?;
    se_proc::native_ipc::restore_remote_image_cache(
        &cx.home,
        endpoint.image_sha256,
        &bound.native_bound(),
    )
    .map_err(|error| {
        scope::unreadable("protected remote executable cache", &error.to_string()).with_cause(error)
    })?;
    Ok(())
}
