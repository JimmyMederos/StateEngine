//! Protected startup observations for a later status reader. This record
//! supplies no liveness or authority: the caller first verifies the live endpoint.
use se_core::{ops::HostDetachment, scope, store_error::store_error};
use se_host::{EndpointRecord, client::lease::Deadline};
use se_proc::WindowsJobClose;
use se_store::StateFiles;
use se_types::{Read, Result, Sha256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256 as Hasher};
use std::{io::Read as _, path::Path};

const NAME: &str = "runtime-info.json";
const MAX_BYTES: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachmentObservation {
    pub detachment: HostDetachment,
    /// Present only for a native SessionOnly observation, never inferred from OS.
    pub inherited_cgroup: Option<bool>,
    #[serde(default)]
    pub lifetime: se_proc::RuntimeLifetime,
}
impl DetachmentObservation {
    pub fn launch_notice(&self, home: &Path) -> Option<String> {
        match self.lifetime.windows_job_close {
            Some(WindowsJobClose::KillOnClose) => self
                .session_notice(home)
                .map(|notice| format!("Warning: {notice}")),
            Some(_) => None,
            None if cfg!(windows) => None,
            None => self.session_notice(home),
        }
    }

    pub fn session_notice(&self, home: &Path) -> Option<String> {
        if !matches!(self.detachment, HostDetachment::SessionOnly) {
            return None;
        }
        if let Some(limit) = self.lifetime.windows_job_close {
            return Some(match limit {
                WindowsJobClose::KillOnClose =>
                    "The launcher's immediate enclosing job has KILL_ON_JOB_CLOSE set. Closing the last handle to a containing job configured with KILL_ON_JOB_CLOSE can stop this runtime and its agents.".into(),
                WindowsJobClose::NoKillOnClose =>
                    "The immediate Windows job has no KILL_ON_JOB_CLOSE flag. Outer nested jobs were not inspected and may still stop this runtime and its agents.".into(),
                WindowsJobClose::QueryFailed(code) => format!(
                    "The immediate Windows job close limit could not be read (Windows error {code}). A containing job may stop this runtime and its agents."
                ),
            });
        }
        #[cfg(windows)]
        {
            let _ = home;
            Some(
                self.lifetime
                    .session_reason
                    .clone()
                    .unwrap_or_else(|| "This host stayed inside an enclosing Windows job.".into()),
            )
        }
        #[cfg(not(windows))]
        {
            Some(self.unix_session_notice(home))
        }
    }

    #[cfg(not(windows))]
    fn unix_session_notice(&self, home: &Path) -> String {
        let foreground = se_core::ops::AgentCommand::home_argument(home)
            .and_then(se_core::ops::AgentCommand::quoted_word)
            .map_or_else(
                || se_core::ops::AgentCommand::HOME_UNAVAILABLE.to_owned(),
                |home| format!("After stopping this host with `se --home {home} down`, keep it attached to your terminal with `se --home {home} up --foreground`."),
            );
        #[cfg(target_os = "linux")]
        {
            format!(
                "{}. Background work may stop when this login ends. Enable lingering for this account with `loginctl enable-linger`, then stop and restart this host under its owner. {foreground}",
                // Native reasons are bare clauses; end each one before the advice follows.
                self.lifetime
                    .session_reason
                    .as_deref()
                    .unwrap_or("No lasting user-manager scope was observed")
                    .trim_end_matches('.')
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            format!(
                "{} {foreground}",
                self.lifetime.session_reason.as_deref().unwrap_or(
                    "Background survival after logout is not guaranteed on this platform."
                )
            )
        }
    }
}
#[derive(Serialize, Deserialize)]
enum Schema {
    #[serde(rename = "se.runtime-info/v1")]
    V1,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: Schema,
    endpoint_sha256: Sha256,
    observation: DetachmentObservation,
}
fn endpoint_digest(endpoint: &EndpointRecord) -> Result<Sha256> {
    Ok(Sha256::from_bytes(
        Hasher::digest(se_host::client::endpoint::encode_endpoint(endpoint)?.as_bytes()).into(),
    ))
}
fn read_bytes(files: &crate::route::files::Files, bound: &Deadline) -> Result<Option<Vec<u8>>> {
    bound.remaining()?;
    let Some(file) = files
        .0
        .readback(&files.0.root().join(NAME))
        .map_err(|error| scope::unreadable("runtime detachment record", &error.to_string()))?
    else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| scope::unreadable("runtime detachment record", &error.to_string()))?;
    bound.remaining()?;
    if bytes.len() > MAX_BYTES {
        return Err(se_types::SeError::too_large(
            "runtime detachment record",
            MAX_BYTES,
            bytes.len(),
        ));
    }
    Ok(Some(bytes))
}
pub(super) fn publish(
    home: &Path,
    endpoint: &EndpointRecord,
    ready: &se_proc::RuntimeReady,
    bound: &Deadline,
) -> Result<DetachmentObservation> {
    let observation = match ready.detachment {
        se_proc::RuntimeDetachment::WindowsBroker => DetachmentObservation {
            detachment: HostDetachment::WindowsBroker,
            inherited_cgroup: None,
            lifetime: ready.lifetime.clone(),
        },
        se_proc::RuntimeDetachment::WindowsBreakaway => DetachmentObservation {
            detachment: HostDetachment::WindowsBreakaway,
            inherited_cgroup: None,
            lifetime: ready.lifetime.clone(),
        },
        se_proc::RuntimeDetachment::UserManagerUnit => DetachmentObservation {
            detachment: HostDetachment::UserManagerUnit,
            inherited_cgroup: None,
            lifetime: ready.lifetime.clone(),
        },
        se_proc::RuntimeDetachment::SessionOnly { inherited_cgroup } => DetachmentObservation {
            detachment: HostDetachment::SessionOnly,
            inherited_cgroup: Some(inherited_cgroup),
            lifetime: ready.lifetime.clone(),
        },
    };
    let files = crate::route::files::Files::open(home).map_err(|error| store_error(&error))?;
    let prior = read_bytes(&files, bound)?;
    let record = Record {
        schema: Schema::V1,
        endpoint_sha256: endpoint_digest(endpoint)?,
        observation: observation.clone(),
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|error| scope::unreadable("runtime detachment encoding", &error.to_string()))?;
    bound.remaining()?;
    files
        .replace_owned(
            &home.join(NAME),
            prior.as_ref().map(|bytes| Hasher::digest(bytes).into()),
            &bytes,
        )
        .map_err(|error| store_error(&error))?;
    if read_bytes(&files, bound)?.as_deref() != Some(bytes.as_slice()) {
        return Err(scope::unreadable(
            "runtime detachment publication",
            "record changed during independent protected readback",
        ));
    }
    Ok(observation)
}
/// Read only for an independently verified current endpoint. A missing record
/// is absent, and a stale/damaged record is unreadable; none supplies a mode.
/// Every read revalidates the caller's retained root's native name, identity
/// and protection before and after opening the record.
pub fn read_detachment(
    files: &crate::route::files::Files,
    endpoint: &EndpointRecord,
    bound: &Deadline,
) -> Result<Read<DetachmentObservation>> {
    let Some(bytes) = read_bytes(files, bound)? else {
        return Ok(Read::Absent {
            checked: "protected runtime-info.json is absent".into(),
        });
    };
    let record: Record = se_host::client::wire::decode_json(&bytes, MAX_BYTES)?;
    if record.endpoint_sha256 != endpoint_digest(endpoint)? {
        return Err(scope::unreadable(
            "runtime detachment record",
            "observation belongs to a different endpoint or host generation",
        ));
    }
    if matches!(record.observation.detachment, HostDetachment::SessionOnly)
        != record.observation.inherited_cgroup.is_some()
    {
        return Err(scope::unreadable(
            "runtime detachment record",
            "inherited cgroup fact disagrees with observed detachment mode",
        ));
    }
    if matches!(
        record.observation.detachment,
        HostDetachment::UserManagerUnit
    ) != record.observation.lifetime.user_scope.is_some()
    {
        return Err(scope::unreadable(
            "runtime detachment record",
            "user-manager lifetime lacks its exact native unit observation",
        ));
    }
    #[cfg(target_os = "linux")]
    if let Some(scope) = &record.observation.lifetime.user_scope {
        se_proc::verify_runtime_user_scope(
            scope,
            se_proc::ProcessId(endpoint.epoch.owner.fields().pid.get()),
            bound.at(),
        )
        .map_err(|e| scope::unreadable("runtime user scope observation", &format!("{e:?}")))?;
    }
    if read_bytes(files, bound)?.as_deref() != Some(bytes.as_slice()) {
        return Err(scope::unreadable(
            "runtime detachment record",
            "record changed during independent protected readback",
        ));
    }
    Ok(Read::Present {
        value: record.observation,
    })
}

/// The human cleanup adapter retains exclusive home custody and proves the
/// host exited before retiring this schema-checked observation. It is no
/// authority over any other file or over retained store/identity data.
pub fn retire_detachment(files: &crate::route::files::Files, bound: &Deadline) -> Result<bool> {
    let Some(bytes) = read_bytes(files, bound)? else {
        return Ok(false);
    };
    let record: Record = se_host::client::wire::decode_json(&bytes, MAX_BYTES)?;
    if matches!(
        record.observation.detachment,
        HostDetachment::UserManagerUnit
    ) != record.observation.lifetime.user_scope.is_some()
    {
        return Err(scope::unreadable(
            "runtime observation cleanup",
            "user-manager lifetime disagrees with the recorded native scope",
        ));
    }
    #[cfg(target_os = "linux")]
    if let Some(unit) = &record.observation.lifetime.user_scope
        && !se_proc::runtime_user_scope_empty(unit)
            .map_err(|e| scope::unreadable("runtime user scope cleanup", &format!("{e:?}")))?
    {
        return Err(scope::unreadable(
            "runtime user scope cleanup",
            "the exact runtime cgroup still contains processes",
        ));
    }
    let path = files.0.root().join(NAME);
    let pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("runtime observation cleanup", &e.to_string()))?
        .ok_or_else(|| {
            scope::unreadable(
                "runtime observation cleanup",
                "record disappeared before pinning",
            )
        })?;
    pin.remove(Hasher::digest(&bytes).into())
        .map_err(|e| scope::unreadable("runtime observation cleanup", &e.to_string()))?;
    bound.remaining()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_job_close_distinguishes_launch_warnings_from_status_notes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let home = Path::new("test-home");
        for (limit, detail, warns) in [
            (
                WindowsJobClose::KillOnClose,
                "has KILL_ON_JOB_CLOSE set",
                true,
            ),
            (
                WindowsJobClose::NoKillOnClose,
                "Outer nested jobs were not inspected",
                false,
            ),
            (
                WindowsJobClose::QueryFailed(5),
                "could not be read (Windows error 5)",
                false,
            ),
        ] {
            let observation = DetachmentObservation {
                detachment: HostDetachment::SessionOnly,
                inherited_cgroup: Some(true),
                lifetime: se_proc::RuntimeLifetime {
                    windows_job_close: Some(limit),
                    ..Default::default()
                },
            };
            let bytes = serde_json::to_vec(&observation)?;
            let observation: DetachmentObservation = serde_json::from_slice(&bytes)?;
            let status = observation
                .session_notice(home)
                .ok_or("missing Windows job status note")?;
            assert!(status.contains(detail), "{status}");
            assert!(!status.contains("--foreground"), "{status}");
            assert_eq!(
                observation.launch_notice(home),
                warns.then(|| format!("Warning: {status}"))
            );
        }
        Ok(())
    }
}
