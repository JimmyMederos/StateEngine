//! Shared atomic read-modify-publish helpers for live host `config.toml` updates.
use se_config::config_policy::ConfigFile;
use se_core::{scope, store_error::store_error};
use se_store::StateFiles;
use se_types::{Result, SeError};
use sha2::{Digest, Sha256};
use std::path::Path;

use super::config_reload::CONFIG_LIMIT;
use crate::state_files::Files;

pub(super) fn load_observed_config(
    pin: &mut Option<se_proc::OwnedFile>,
) -> Result<(ConfigFile, Option<Vec<u8>>)> {
    let prior = pin
        .as_mut()
        .map(|p| p.read(CONFIG_LIMIT))
        .transpose()
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    let observed = match &prior {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| SeError::invalid("configuration", "UTF-8 TOML"))?;
            toml::from_str::<ConfigFile>(text)
                .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?
        }
        None => ConfigFile::default(),
    };
    observed.validate()?;
    Ok((observed, prior))
}

pub(super) fn publish_bytes(
    state_dir: &Path,
    path: &Path,
    pin: Option<se_proc::OwnedFile>,
    prior: Option<&[u8]>,
    bytes: &[u8],
) -> Result<()> {
    if bytes.len() > CONFIG_LIMIT {
        return Err(SeError::invalid(
            "configuration size",
            &format!(
                "at most {CONFIG_LIMIT} bytes; the edited file would be {} bytes, so {} was not changed. Remove unused entries from it, then retry",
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
            .map_err(|e| scope::unreadable("harness configuration publication", &e.to_string()))?,
        None => {
            let files = Files::open(state_dir).map_err(|e| store_error(&e))?;
            files
                .replace_owned(path, None, bytes)
                .map_err(|e| store_error(&e))?;
        }
    }
    let mut readback = se_proc::OwnedFile::open(path)
        .map_err(|e| scope::unreadable("harness configuration readback", &e.to_string()))?
        .ok_or_else(|| {
            scope::unreadable(
                "harness configuration readback",
                "published configuration is absent",
            )
        })?;
    if readback
        .read(CONFIG_LIMIT)
        .map_err(|e| scope::unreadable("harness configuration readback", &e.to_string()))?
        != bytes
    {
        return Err(scope::unreadable(
            "harness configuration readback",
            "the independently reopened bytes differ",
        ));
    }
    Ok(())
}
