//! Owner edits of the state home's `config.toml` through the shared native
//! file adapter: the initial listener choice, `se harness add` and
//! `se config set delegation.*`. A competing edit refuses its original digest
//! rather than replacing new data. An owner edit needs the verified owner
//! outside every StateEngine agent tree and the home's exclusive lease; while
//! a live host holds that lease, the call is forwarded so the host edits under
//! its own configuration lock and reloads what it wrote.
use super::{
    execute,
    files::{DirectLease, Files},
    owner, setup,
};
use crate::{bootstrap::Bootstrap, config::Origin};
use se_config::config_policy::ConfigFile;
use se_core::{
    ops::{AnyOp, AnyOutput, CliSelections, DelegationSet, inputs::Validate, receipt},
    scope,
    store_error::store_error,
};
use se_store::{LeaseIdentity, LeaseMode, StateFiles};
use se_types::{Detail, Read, Result, SeError};
use sha2::{Digest, Sha256};

/// The largest configuration setup reads back. A replacement is refused at this
/// size before publication, so a failed readback never follows a changed file.
const LIMIT: usize = 1024 * 1024;

pub fn listener_port(
    cx: &Bootstrap,
    files: &Files,
    owner: &str,
    desired: &ConfigFile,
) -> Result<(u16, bool)> {
    let path = match &cx.config.origin {
        Origin::File(path) => path.clone(),
        Origin::BuiltIn => cx.home.join("config.toml"),
    };
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("setup configuration", &e.to_string()))?;
    let (observed, prior) = load_observed_config(&mut pin)?;
    observed_matches_bootstrap(&observed, cx)?;
    let mut updated = desired.clone();
    let (port, _reservation) = match observed.runtime.listen_port {
        Some(port) => (port, None),
        None => {
            let (port, reservation) = pick_free_port(cx, owner)?;
            (port, Some(reservation))
        }
    };
    updated.runtime.listen_port = Some(port);
    updated.validate()?;
    if serde_json::to_value(&updated)
        .map_err(|e| scope::unreadable("configuration identity", &e.to_string()))?
        == serde_json::to_value(&observed)
            .map_err(|e| scope::unreadable("configuration identity", &e.to_string()))?
    {
        return Ok((port, false));
    }
    publish_and_verify(&path, pin, files, prior.as_deref(), &updated)?;
    Ok((port, true))
}
pub(super) fn load_observed_config(
    pin: &mut Option<se_proc::OwnedFile>,
) -> Result<(ConfigFile, Option<Vec<u8>>)> {
    let prior = pin
        .as_mut()
        .map(|p| p.read(LIMIT))
        .transpose()
        .map_err(|e| scope::unreadable("setup configuration", &e.to_string()))?;
    let observed = match &prior {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| SeError::invalid("configuration", "UTF-8 TOML"))?;
            toml::from_str::<ConfigFile>(text)
                .map_err(|e| scope::unreadable("setup configuration", &e.to_string()))?
        }
        None => ConfigFile::default(),
    };
    observed.validate()?;
    Ok((observed, prior))
}
pub(super) fn observed_matches_bootstrap(observed: &ConfigFile, cx: &Bootstrap) -> Result<()> {
    if serde_json::to_value(observed)
        .map_err(|e| scope::unreadable("configuration identity", &e.to_string()))?
        != serde_json::to_value(&cx.config.value)
            .map_err(|e| scope::unreadable("configuration identity", &e.to_string()))?
    {
        return Err(scope::unreadable(
            "setup configuration",
            "selected configuration changed after bootstrap; retry without overwriting it",
        ));
    }
    Ok(())
}
fn pick_free_port(cx: &Bootstrap, owner: &str) -> Result<(u16, std::net::TcpListener)> {
    // Dormant homes owned by the same OS user must not all start their search
    // at the same port. A later external collision still refuses at bind time.
    let mut seed = Sha256::new();
    seed.update(owner.as_bytes());
    seed.update([0]);
    seed.update(cx.home.as_os_str().as_encoded_bytes());
    let hash = seed.finalize();
    let first = u16::from_le_bytes([hash[0], hash[1]]) % 10000;
    let mut selected = None;
    for step in 0..10000u16 {
        let port = 20000 + (first + step) % 10000;
        match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
            Ok(listener) => {
                selected = Some((port, listener));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => (),
            Err(error) => {
                return Err(scope::unreadable(
                    "initial loopback listener port",
                    &error.to_string(),
                ));
            }
        }
    }
    let (port, reservation) = selected.ok_or_else(|| {
        scope::unreadable(
            "initial loopback listener port",
            "all ports in 20000–29999 are already in use",
        )
    })?;
    Ok((port, reservation))
}
fn publish_and_verify(
    path: &std::path::Path,
    pin: Option<se_proc::OwnedFile>,
    files: &Files,
    prior: Option<&[u8]>,
    updated: &ConfigFile,
) -> Result<()> {
    let bytes = toml::to_string_pretty(updated)
        .map_err(|e| scope::unreadable("setup configuration encoding", &e.to_string()))?
        .into_bytes();
    publish_bytes(path, pin, files, prior, &bytes)
}
/// Replaces the file only if it still holds `prior`, then rereads it independently.
pub(super) fn publish_bytes(
    path: &std::path::Path,
    pin: Option<se_proc::OwnedFile>,
    files: &Files,
    prior: Option<&[u8]>,
    bytes: &[u8],
) -> Result<()> {
    if bytes.len() > LIMIT {
        return Err(SeError::invalid(
            "configuration size",
            &format!(
                "at most {LIMIT} bytes; the edited file would be {} bytes, so {} was not changed. Remove unused entries from it, then retry",
                bytes.len(),
                path.display()
            ),
        ));
    }
    match pin {
        Some(pin) => pin
            .replace(
                Sha256::digest(prior.ok_or_else(|| {
                    SeError::invalid("configuration identity", "the retained prior bytes")
                })?)
                .into(),
                bytes,
            )
            .map_err(|e| scope::unreadable("setup configuration publication", &e.to_string()))?,
        None => files
            .replace_owned(path, None, bytes)
            .map_err(|e| store_error(&e))?,
    }
    let mut readback = se_proc::OwnedFile::open(path)
        .map_err(|e| scope::unreadable("setup configuration readback", &e.to_string()))?
        .ok_or_else(|| {
            scope::unreadable(
                "setup configuration readback",
                "published configuration is absent",
            )
        })?;
    if readback
        .read(LIMIT)
        .map_err(|e| scope::unreadable("setup configuration readback", &e.to_string()))?
        != bytes
    {
        return Err(scope::unreadable(
            "setup configuration readback",
            "the independently reopened bytes differ",
        ));
    }
    Ok(())
}

/// `se config set delegation.KEY VALUE`: validate the whole edited file, then
/// publish it under the home lease, or forward to the live host.
pub(super) fn set_delegation(cx: &Bootstrap, input: DelegationSet) -> Result<AnyOutput> {
    if cx.selections.act_as.is_some() {
        se_core::external_seat::check_operation("config.delegation_set")?;
    }
    input.validate()?;
    let path = home_bound_config_path(cx)?;
    // Who agents may start is changed only by the verified owner outside every
    // StateEngine-managed agent tree.
    let observed_owner = authorize(cx, None, "config.set")?;
    let Some(lease) = try_exclusive_home(cx)? else {
        return forward_live(
            cx,
            AnyOp::DelegationSet(input),
            &observed_owner,
            "delegation setting",
            "se config set",
        );
    };
    let (pin, prior, edited) = setup::uncommitted((|| {
        authorize(cx, Some(&lease.files), "config.set")?;
        let mut pin = se_proc::OwnedFile::open(&path)
            .map_err(|e| scope::unreadable("delegation configuration", &e.to_string()))?;
        let (observed, prior) = load_observed_config(&mut pin)?;
        observed_matches_bootstrap(&observed, cx)?;
        let edited = se_host::delegation_config::edit(prior.as_deref(), &observed, &input, &path)?;
        Ok((pin, prior, edited))
    })())?;
    if edited.changed {
        publish_bytes(
            &path,
            pin,
            &lease.files,
            prior.as_deref(),
            edited.bytes.as_bytes(),
        )?;
    }
    Ok(edited.output(&input, &path).into())
}

/// The owner check every home configuration edit shares: OS owner, outside
/// every managed agent tree, and no `SE_SESSION`.
pub(super) fn authorize(
    cx: &Bootstrap,
    files: Option<&Files>,
    operation: &str,
) -> Result<owner::FileOwner> {
    setup::uncommitted((|| {
        let before = setup::inspect(&cx.home, receipt::timestamp(execute::now_us()?)?)?;
        let observed = match &before {
            setup::Setup::Absent(_) => owner::without_store(&cx.home)?,
            setup::Setup::Present(reader) => {
                let opened;
                let files = match files {
                    Some(files) => files,
                    None => {
                        opened = Files::open(&cx.home).map_err(|e| store_error(&e))?;
                        &opened
                    }
                };
                owner::from_inventory(&owner::inventory(reader, files)?)?
            }
        };
        observed.authorize(operation, observed.os_owner(), cx.session.is_some(), false)?;
        Ok(observed)
    })())
}

/// The live host holds the home lease: send it the call with this owner's
/// native observation, or refuse while setup or removal holds the lease.
pub(super) fn forward_live(
    cx: &Bootstrap,
    op: AnyOp,
    observed_owner: &owner::FileOwner,
    subject: &str,
    command: &str,
) -> Result<AnyOutput> {
    let prepared = setup::uncommitted((|| {
        let files = Files::open(&cx.home).map_err(|e| store_error(&e))?;
        let Read::Present { value: endpoint } = execute::endpoint(&files)? else {
            return Ok(None);
        };
        let credential = execute::credential(cx, &files)?;
        let options = execute::forwarding_options(cx, &files, &endpoint)?;
        Ok(Some((endpoint, credential, options)))
    })())?;
    if let Some((endpoint, credential, options)) = prepared {
        return crate::ipc::forward(
            &endpoint,
            credential,
            op,
            &CliSelections::default(),
            Some(observed_owner.native_observation()),
            &options,
        );
    }
    Err(
        SeError::new(Detail::StateConflict(se_types::details::StateConflict {
            subject: subject.into(),
            reason: "another setup or removal holds this home's lease".into(),
            next_step: format!("Wait for that operation to finish, then retry {command}"),
        }))
        .with_committed(se_types::ErrorCommitted::No),
    )
}

pub(super) fn try_exclusive_home(cx: &Bootstrap) -> Result<Option<DirectLease>> {
    setup::uncommitted((|| {
        let files = Files::create(&cx.home).map_err(|e| store_error(&e))?;
        let identity = LeaseIdentity {
            store: None,
            generation: 1,
            mode: LeaseMode::DirectClient,
        };
        DirectLease::acquire_setup(files, identity).map_err(|e| store_error(&e))
    })())
}

/// Bind delegation policy edits to the selected home's own `config.toml` so
/// owner inventory checks, lease ownership, live-host reload and file
/// publication never span two different state homes.
fn home_bound_config_path(cx: &Bootstrap) -> Result<std::path::PathBuf> {
    let home_config = cx.home.join("config.toml");
    let (selected, explicit) = crate::bootstrap::configuration_path(&cx.home)?;
    if explicit && selected != home_config {
        return Err(SeError::new(Detail::ConfigurationInvalid(
            se_types::details::ConfigurationInvalid {
                subject: "SE_CONFIG".into(),
                reason: format!(
                    "SE_CONFIG points to {}, outside state home {}",
                    selected.display(),
                    cx.home.display()
                ),
                next_step: "Unset SE_CONFIG or select that file's state home with --home so owner authorization and lease custody match; nothing was written.".into(),
            },
        )));
    }
    Ok(home_config)
}

/// Answer `se config get delegation.*` from the selected home's effective
/// policy: forward to the live host when one is running, otherwise read the
/// home-bound configuration after owner authorization.
pub(super) fn get_delegation(cx: &Bootstrap, input: se_core::ops::ConfigGet) -> Result<AnyOutput> {
    setup::uncommitted((|| {
        home_bound_config_path(cx)?;
        let observed_owner = authorize(cx, None, "config.get")?;
        if let Some(output) =
            try_forward_live_read(cx, AnyOp::ConfigGet(input.clone()), &observed_owner)?
        {
            return Ok(output);
        }
        se_core::ops::config_listing::get_delegation(
            &cx.config.value,
            Some(&cx.config.origin.label()),
            input,
        )
        .map(Into::into)
    })())
}

/// Answer `se config list` from the selected home's effective policy: forward
/// to the live host when one is running, otherwise read the home-bound
/// configuration after owner authorization.
pub(super) fn list_config(cx: &Bootstrap, input: se_core::ops::ConfigList) -> Result<AnyOutput> {
    setup::uncommitted((|| {
        home_bound_config_path(cx)?;
        let observed_owner = authorize(cx, None, "config.list")?;
        if let Some(output) =
            try_forward_live_read(cx, AnyOp::ConfigList(input.clone()), &observed_owner)?
        {
            return Ok(output);
        }
        se_core::ops::config_listing::list(&cx.config.value, Some(&cx.config.origin.label()), input)
            .map(Into::into)
    })())
}

fn try_forward_live_read(
    cx: &Bootstrap,
    op: AnyOp,
    observed_owner: &owner::FileOwner,
) -> Result<Option<AnyOutput>> {
    if matches!(
        setup::inspect(&cx.home, receipt::timestamp(execute::now_us()?)?)?,
        setup::Setup::Absent(_)
    ) {
        return Ok(None);
    }
    let files = Files::open(&cx.home).map_err(|e| store_error(&e))?;
    match execute::endpoint(&files)? {
        Read::Present { value: endpoint } => {
            let credential = execute::credential(cx, &files)?;
            let options = execute::forwarding_options(cx, &files, &endpoint)?;
            crate::ipc::forward(
                &endpoint,
                credential,
                op,
                &CliSelections::default(),
                Some(observed_owner.native_observation()),
                &options,
            )
            .map(Some)
        }
        Read::Absent { .. } => Ok(None),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("runtime endpoint", &what)),
    }
}
