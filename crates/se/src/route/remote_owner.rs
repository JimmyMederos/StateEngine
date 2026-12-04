//! Human presence is observed before stdin secrets, startup, keys or networking.
use super::*;
use crate::{bootstrap::Bootstrap, remote_owner::Input};
use se_core::{scope, store_error::store_error};
use se_host::client::{ClientOptions, lease::Deadline};
use se_store::ReadPhase;
use se_types::{Result, SeError};
use std::sync::Arc;
pub(crate) fn execute(cx: &Bootstrap, input: Input) -> Result<se_host::OperationOutput> {
    execute_with_cancel(
        cx,
        input,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    )
}

pub(crate) fn execute_with_cancel(
    cx: &Bootstrap,
    input: Input,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
) -> Result<se_host::OperationOutput> {
    if cx.session.is_some() {
        return Err(SeError::invalid(
            "remote authority control",
            "native human presence; session authority cannot pair or expose a listener",
        ));
    }
    let mut setup = setup::inspect_phase(
        &cx.home,
        se_core::ops::receipt::timestamp(execute::now_us()?)?,
    )?;
    if matches!(setup, setup::Setup::Absent(_)) && input.is_bootstrap() {
        bootstrap_default_workspace(cx)?;
        setup = setup::inspect_phase(
            &cx.home,
            se_core::ops::receipt::timestamp(execute::now_us()?)?,
        )?;
    }
    let setup::Setup::Present((files, (reader, phase))) = setup else {
        return Err(setup::required(cx));
    };
    let caller = admit_caller(cx, phase, &files)?;
    if input.requires_terminal() {
        se_core::admission::require_human_terminal(
            "remote authority control",
            &caller.admission,
            &caller.terminal,
        )?;
    }
    let owner = caller.owner.as_ref().ok_or_else(|| {
        SeError::invalid(
            "remote authority control",
            "an independently observed native human Owner",
        )
    })?;
    let bootstrap = input.is_bootstrap();
    let input = input.resolve();
    input.validate()?;
    drop(reader);
    let mut options = execute::options();
    options.cancelled = cancelled;
    let bound = Deadline::from_options(&options)?;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let mut diagnostic = |_: &str| Ok(());
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let endpoint = autostart::endpoint(cx, &files, &bound, &mut diagnostic)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let endpoint = scope::require_present(
        execute::endpoint(&files)?,
        "remote control host",
        "Start the existing native host before remote setup on this platform.",
    )?;
    restore_image_caches(cx, &endpoint, &bound)?;
    let output = crate::ipc::forward_owner(
        &endpoint,
        execute::credential(cx, &files)?,
        input,
        owner.native_observation(),
        &ClientOptions {
            expected_generation: Some(endpoint.generation),
            timeout: bound.remaining()?,
            cancelled: Arc::clone(&bound.native_bound().cancelled),
        },
    )?;
    if bootstrap
        && let Err(error) = se_proc::native_ipc::publish_remote_image_cache(
            &cx.home,
            endpoint.image_sha256,
            &bound.native_bound(),
        )
    {
        eprintln!(
            "Remote setup completed; the optional executable proof cache could not be saved: {error}"
        );
    }
    Ok(output)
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
) -> Result<admit::Caller> {
    let caller = admit::observe(cx, &mut phase, files);
    super::execute::finish_read(caller, phase.close().map_err(|error| store_error(&error)))
}
fn restore_image_caches(
    cx: &Bootstrap,
    endpoint: &se_host::EndpointRecord,
    bound: &Deadline,
) -> Result<()> {
    se_proc::native_ipc::restore_image_cache(
        &cx.home,
        endpoint.image_sha256,
        &bound.native_bound(),
    )
    .map_err(|error| {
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
