//! One authorized write: under the direct writer lease when this command can
//! take it, through the host when that holds it.
use super::{
    direct,
    execute::{RouteContext, credential, endpoint, facts, forwarding_options},
    files::{DirectLease, Files},
    setup,
};
use se_core::{
    dispatch::Kernel,
    ops::{AnyOp, AnyOutput},
    scope,
    store_error::store_error,
};
use se_store::{DirectStore, SqliteFactory, StoreFactory, StoreOptions};
use se_types::Result;
use std::time::Duration;

/// Take the direct writer lease, or forward to the host that holds it.
pub(super) fn direct_or_forward(
    ctx: RouteContext<'_>,
    op: AnyOp,
    identity: se_store::LeaseIdentity,
    diagnostic: &mut dyn FnMut(&str) -> std::io::Result<()>,
) -> Result<AnyOutput> {
    let RouteContext {
        cx,
        files,
        reader,
        caller,
        selections,
        ..
    } = ctx;
    reader
        .validate_identity()
        .map_err(|e| setup::uncommitted_store(&e))?;
    let lease = DirectLease::acquire(files, &cx.home.join("runtime.lock"), identity)
        .map_err(|e| setup::uncommitted_store(&e))?;
    let retry = super::startup_retry::Retry::capture(cx, &caller.admission, &op);
    if let AnyOp::RuntimeUp(input) = op {
        // Activation requires the host's exclusive lease, so the direct shared
        // lease must be gone before spawning or rendezvousing with it.
        drop(lease);
        return super::runtime_control::up(cx, files, caller, input, diagnostic)
            .map_err(|error| retry.attach(error));
    }
    let Some(lease) = lease else {
        let target = setup::uncommitted(scope::require_present(
            setup::uncommitted(endpoint(files))?,
            "live runtime endpoint while the writer lease is busy",
            "Wait for the current runtime to publish its endpoint, then retry with the original --key; do not remove runtime.lock or bypass its holder.",
        ))?;
        let forwarding = setup::uncommitted(forwarding_options(cx, files, &target))?;
        return crate::ipc::forward(
            &target,
            setup::uncommitted(credential(cx, files))?,
            op,
            selections,
            caller
                .owner
                .as_ref()
                .map(|owner| owner.native_observation()),
            &forwarding,
        );
    };
    execute_direct(ctx, op, lease)
}

/// Execute under the direct writer lease, naming a committed operation when
/// the store close fails after COMMIT.
fn execute_direct(
    ctx: RouteContext<'_>,
    op: AnyOp,
    lease: DirectLease<&Files>,
) -> Result<AnyOutput> {
    let RouteContext {
        cx,
        caller,
        selections,
        ..
    } = ctx;
    let store_options = StoreOptions {
        state_directory: cx.home.clone(),
        busy_timeout: Duration::from_millis(250),
    };
    let mut store = setup::uncommitted(scope::require_present(
        SqliteFactory::open_direct(&store_options, &lease)
            .map_err(|e| setup::uncommitted_store(&e))?,
        "initialized direct store",
        "Restore access to the initialized store in this same data home before retrying with the original --key; do not recreate or replace the store.",
    ))?;
    let base_facts = setup::uncommitted(facts())?;
    let (configuration, config_published) = if let Some((harness, provider)) = op.selected_harness()
        && matches!(caller.admission.actor, se_store::Actor::Human(_))
        && caller.admission.session.is_none()
    {
        super::harness_setup::prepare_direct_agent_harness(cx, ctx.files, harness, provider)?
    } else {
        (cx.config.value.clone(), false)
    };
    // The same data home the host binds for its own writes.
    let kernel_result = Kernel::new(base_facts).and_then(|k| k.with_configuration(configuration));
    let kernel = (if config_published {
        kernel_result.map_err(setup::after_prior_write)
    } else {
        setup::uncommitted(kernel_result)
    })?
    .with_config_origin(cx.config.origin.label())
    .with_command_home(&cx.home);
    let operation_name = op.meta().name;
    let result = direct::execute(
        &mut store,
        &lease,
        direct::DirectCall {
            admission: &caller.admission,
            terminal: &caller.terminal,
            kernel: &kernel,
            op,
            selections,
            prior_write: config_published,
        },
    );
    let closed = store.close().map_err(|e| store_error(&e));
    match result {
        Ok(outcome) => {
            if let Err(error) = closed {
                return Err(match &outcome {
                    direct::Outcome::Committed {
                        key,
                        natural_events,
                        events,
                        ..
                    } => direct::committed_failure(
                        operation_name,
                        key.as_ref(),
                        natural_events,
                        events,
                        error,
                    ),
                    _ => error,
                });
            }
            outcome.into_output()
        }
        Err(error) => Err(match closed {
            Ok(()) => error,
            Err(close) => error.with_cause(close),
        }),
    }
}
