//! Durable custody for the private service and its finite initializer. The
//! journal is product recovery state, independent of client launch cleanup.
use super::*;
use se_proc::{Checkpoint, CheckpointKind, CheckpointPrincipal, RootPublication};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{io::Write, result::Result as StdResult};

/// Whether initial input intent has been durably recorded before native launch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
pub enum InitialInputIntent {
    #[default]
    Unrecorded,
    Recorded,
}
impl From<bool> for InitialInputIntent {
    fn from(v: bool) -> Self {
        if v { Self::Recorded } else { Self::Unrecorded }
    }
}
impl From<InitialInputIntent> for bool {
    fn from(v: InitialInputIntent) -> Self {
        v == InitialInputIntent::Recorded
    }
}

/// Whether the qualified Grapt server supports input-free resume.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
pub enum ResumeSupport {
    #[default]
    Unavailable,
    Supported,
}
impl From<bool> for ResumeSupport {
    fn from(v: bool) -> Self {
        if v {
            Self::Supported
        } else {
            Self::Unavailable
        }
    }
}
impl From<ResumeSupport> for bool {
    fn from(v: ResumeSupport) -> Self {
        v == ResumeSupport::Supported
    }
}
/// Durable custody for a service superseded by a credential restart.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestartJournal {
    pub key: String,
    pub effect: Option<se_store::RecordId>,
    pub reply_sent: bool,
    pub settled: bool,
}
fn wire_bool<'de, D: Deserializer<'de>>(d: D) -> StdResult<Option<bool>, D::Error> {
    bool::deserialize(d).map(Some)
}
macro_rules! define_journal {
    (before { $($(#[$ba:meta])* $bf:ident: $bt:ty,)* } after { $($(#[$aa:meta])* $af:ident: $at:ty,)* }) => {
        #[derive(Clone, Serialize, Deserialize)]
        #[serde(try_from = "JournalWire", into = "JournalWire")]
        pub struct Journal { $(pub $bf: $bt,)* pub restart: Option<RestartJournal>, $(pub $af: $at,)* }
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct JournalWire {
            $($(#[$ba])* $bf: $bt,)*
            #[serde(default)] restart_key: Option<String>,
            #[serde(default)] restart_effect: Option<se_store::RecordId>,
            #[serde(default, deserialize_with = "wire_bool")] restart_settled: Option<bool>,
            #[serde(default, deserialize_with = "wire_bool")] restart_reply_sent: Option<bool>,
            #[serde(default, deserialize_with = "wire_bool")] superseded_by_restart: Option<bool>,
            $($(#[$aa])* $af: $at,)*
        }
        impl TryFrom<JournalWire> for Journal {
            type Error = &'static str;
            fn try_from(w: JournalWire) -> StdResult<Self, Self::Error> {
                let (settled, reply_sent, superseded) = (
                    w.restart_settled.unwrap_or(false),
                    w.restart_reply_sent.unwrap_or(false),
                    w.superseded_by_restart.unwrap_or(false),
                );
                let restart = match (w.restart_key, superseded) {
                    (None, false) if w.restart_effect.is_none() && !settled && !reply_sent => None,
                    (Some(key), true) => Some(RestartJournal { key, effect: w.restart_effect, reply_sent, settled }),
                    _ => return Err("inconsistent Grapt restart custody fields"),
                };
                Ok(Self { $($bf: w.$bf,)* restart, $($af: w.$af,)* })
            }
        }
        impl From<Journal> for JournalWire {
            fn from(j: Journal) -> Self {
                let (restart_key, restart_effect, s, r, sup) = match j.restart {
                    None => (None, None, false, false, false),
                    Some(v) => (Some(v.key), v.effect, v.settled, v.reply_sent, true),
                };
                Self {
                    $($bf: j.$bf,)*
                    restart_key, restart_effect,
                    restart_settled: Some(s), restart_reply_sent: Some(r), superseded_by_restart: Some(sup),
                    $($af: j.$af,)*
                }
            }
        }
    };
}

define_journal! {
    before {
        version: u16,
        #[serde(default)] retired: bool,
        #[serde(default)] lost: bool,
        #[serde(default)] stop_failure: Option<String>,
        project: se_types::ProjectId,
        agent: se_types::AgentId,
        profile: NativePath,
        session: se_types::SessionId,
        vendor_session: String,
        initial_input: String,
        initial_sha256: se_types::Sha256,
        initial_offered: InitialInputIntent,
        session_create_attempted: bool,
        policy_sha256: Option<se_types::Sha256>,
        #[serde(default)] previous_policy_sha256: Option<se_types::Sha256>,
        #[serde(default)] client_closed: Option<ClientClosed>,
        #[serde(default)] resume_release: Option<ResumeRelease>,
        #[serde(default)] input_free_resume: ResumeSupport,
        notice: Option<Notice>,
    }
    after {
        bootstrap: Option<Checkpoint>,
        service: Option<Checkpoint>,
        #[serde(default)] retirement: Option<Checkpoint>,
        #[serde(default)] registration: Option<Vec<u8>>,
        #[serde(default)] server_sha256: Option<se_types::Sha256>,
        endpoint: Option<String>,
        identity: Option<se_harness::grapt_process::ServiceIdentity>,
        #[serde(default, skip_serializing_if = "Option::is_none")] capability_repair: Option<se_harness::grapt_process::CapabilityRepair>,
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientClosed {
    pub witness: se_proc::StopWitness,
    pub capture_complete: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeRelease {
    pub session: se_types::SessionId,
    pub binding: se_harness::grapt_process::NoticeBinding,
    pub completed: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    #[serde(default)]
    pub effect: Option<se_store::RecordId>,
    pub input: String,
    pub binding: se_harness::grapt_process::NoticeBinding,
    pub messages: Vec<String>,
}
impl Journal {
    pub(crate) fn unprovisioned(&self) -> bool {
        self.identity.is_none() && self.initial_offered == InitialInputIntent::Unrecorded
    }

    pub(crate) fn require_registration(&self, current: &[u8]) -> Result<()> {
        let matches = if let Some(repair) = self
            .capability_repair
            .as_ref()
            .filter(|repair| repair.owned_binding().is_some())
        {
            se_harness::grapt_process::CapabilityRepair::fingerprint(
                current,
                &repair.before.service,
            ) == repair.registration
        } else {
            self.registration.as_deref() == Some(current)
        };
        if !matches {
            return Err(error(
                "Grapt registration custody",
                "current registration differs from retained qualified custody",
            ));
        }
        Ok(())
    }
    pub(crate) fn auxiliary(&self, auxiliary: Auxiliary) -> &Option<Checkpoint> {
        match auxiliary {
            Auxiliary::Bootstrap => &self.bootstrap,
            Auxiliary::Service => &self.service,
            Auxiliary::Retirement => &self.retirement,
        }
    }
    pub(crate) fn auxiliary_mut(&mut self, auxiliary: Auxiliary) -> &mut Option<Checkpoint> {
        match auxiliary {
            Auxiliary::Bootstrap => &mut self.bootstrap,
            Auxiliary::Service => &mut self.service,
            Auxiliary::Retirement => &mut self.retirement,
        }
    }
    pub(crate) fn checkpoint_lifecycle(
        &self,
        auxiliary: Auxiliary,
    ) -> Result<se_types::LifecycleId> {
        let checkpoint = self.auxiliary(auxiliary);
        checkpoint
            .as_ref()
            .map(|c| c.lifecycle.clone())
            .ok_or_else(|| error("Grapt auxiliary lifecycle", "original checkpoint absent"))
    }
    pub fn path(
        home: &std::path::Path,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> PathBuf {
        home.join("secode").join(format!(
            "{}.json",
            se_harness::grapt_process::service_key(project, agent)
        ))
    }
    pub fn profile(
        home: &std::path::Path,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> PathBuf {
        se_harness::grapt_process::private_profile(home, project, agent)
    }
    pub fn read<H: crate::JournalIo>(
        path: &std::path::Path,
        deadline: &Deadline,
    ) -> Result<Option<Self>> {
        Ok(Self::read_with_digest::<H>(path, deadline)?.map(|(value, _)| value))
    }
    pub fn read_with_digest<H: crate::JournalIo>(
        path: &std::path::Path,
        deadline: &Deadline,
    ) -> Result<Option<(Self, [u8; 32])>> {
        let Some(mut file) = H::open_owned_file(path, "Grapt custody", deadline)? else {
            return Ok(None);
        };
        let bytes = file
            .read(1024 * 1024)
            .map_err(|e| error("Grapt custody", e))?;
        let value: Self = serde_json::from_slice(&bytes).map_err(|e| error("Grapt custody", e))?;
        if value.version != 1 {
            return Err(error("Grapt custody", "unsupported version"));
        }
        if let Some(repair) = &value.capability_repair {
            repair.validate(&value.vendor_session)?;
        }
        for checkpoint in Auxiliary::ALL
            .into_iter()
            .filter_map(|key| value.auxiliary(key).as_ref())
        {
            se_proc::encode_checkpoint(checkpoint)
                .map_err(|e| error("Grapt custody checkpoint", e))?;
            if !matches!(&checkpoint.principal, CheckpointPrincipal::Agent(agent) if agent == &value.agent)
            {
                return Err(error("Grapt custody", "checkpoint principal differs"));
            }
        }
        Ok(Some((value, Sha256::digest(&bytes).into())))
    }
    pub fn save<H: crate::JournalIo>(
        &self,
        path: &std::path::Path,
        expected: Option<[u8; 32]>,
        deadline: &Deadline,
    ) -> Result<[u8; 32]> {
        let directory = path
            .parent()
            .ok_or_else(|| error("Grapt custody", "missing parent"))?;
        let files = se_proc::NativeStateFiles::create(directory)
            .map_err(|e| error("Grapt custody directory", e))?;
        let bytes = serde_json::to_vec(self).map_err(|e| error("Grapt custody encoding", e))?;
        if bytes.len() > 1024 * 1024 {
            return Err(error("Grapt custody", "journal exceeds one MiB"));
        }
        let wanted: [u8; 32] = Sha256::digest(&bytes).into();
        if let Some(mut observed) = H::open_owned_file(path, "Grapt custody", deadline)?
            && observed
                .sha256()
                .map_err(|e| error("Grapt custody reconciliation", e))?
                == wanted
        {
            return Ok(wanted);
        }
        if let Some(hash) = expected {
            let previous = H::open_owned_file(path, "Grapt custody", deadline)?
                .ok_or_else(|| error("Grapt custody update", "original journal absent"))?;
            previous
                .replace(hash, &bytes)
                .map_err(|e| error("Grapt custody update", e))?;
        } else {
            let mut staging = files
                .create_staging(directory)
                .map_err(|e| error("Grapt custody staging", e))?;
            // Publication flushes the staged data before moving its name.
            staging
                .file
                .write_all(&bytes)
                .map_err(|e| error("Grapt custody write", e))?;
            drop(staging.file);
            files
                .publish_no_replace(&staging.path, path)
                .map_err(|e| error("Grapt custody publication", e))?;
        }
        let observed = Self::read::<H>(path, deadline)?
            .ok_or_else(|| error("Grapt custody readback", "journal absent"))?;
        if serde_json::to_vec(&observed).map_err(|e| error("Grapt custody readback", e))? != bytes {
            return Err(error("Grapt custody readback", "journal differs"));
        }
        Ok(wanted)
    }
    pub fn checkpoint(&self, kind: CheckpointKind) -> Result<Checkpoint> {
        let (lifecycle, publication) = match &kind {
            CheckpointKind::Reservation(v) => {
                (v.lifecycle.clone(), RootPublication::NoChildCreated)
            }
            CheckpointKind::Scope(v) => (
                v.reservation.lifecycle.clone(),
                RootPublication::Unpublished,
            ),
            CheckpointKind::Root(v) => (
                v.scope.reservation.lifecycle.clone(),
                RootPublication::Identified,
            ),
            CheckpointKind::Process(v) => (v.lifecycle.clone(), RootPublication::Identified),
            CheckpointKind::Exit { witness, .. } => (
                witness.lifecycle.clone(),
                match witness.root {
                    se_proc::RootWitness::NoChildCreated => RootPublication::NoChildCreated,
                    se_proc::RootWitness::UnpublishedScope
                    | se_proc::RootWitness::PinnedUnpublished { .. } => {
                        RootPublication::Unpublished
                    }
                    se_proc::RootWitness::Identified { .. } => RootPublication::Identified,
                },
            ),
            CheckpointKind::Released { .. }
            | CheckpointKind::FailedReservation { .. }
            | CheckpointKind::Historical(_) => {
                return Err(error(
                    "Grapt checkpoint",
                    "a native reservation, scope, root, process or exit is required",
                ));
            }
        };
        Ok(Checkpoint {
            format_version: 1,
            lifecycle,
            principal: CheckpointPrincipal::Agent(self.agent.clone()),
            session: Some(self.session.clone()),
            root_identity: publication,
            checkpoint: kind,
        })
    }
}

pub(crate) fn source(checkpoint: &Checkpoint) -> Result<se_proc::RecoverySource> {
    Ok(match &checkpoint.checkpoint {
        CheckpointKind::Reservation(v) => se_proc::RecoverySource::Reservation(Box::new(v.clone())),
        CheckpointKind::Scope(v) => se_proc::RecoverySource::Prepared(Box::new(v.clone())),
        CheckpointKind::Root(v) => se_proc::RecoverySource::RootPrepared(Box::new(v.clone())),
        CheckpointKind::Process(v) => se_proc::RecoverySource::Record(Box::new(v.clone())),
        _ => {
            return Err(error(
                "Grapt native recovery",
                "terminal or unsupported checkpoint",
            ));
        }
    })
}
