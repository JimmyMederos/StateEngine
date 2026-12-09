//! Owner-protected recovery metadata for a previously trusted bind. A hook
//! never creates this file or replaces its native path/incarnation.
use super::*;
use se_core::{
    scope::{require_present, unreadable},
    store_error::store_error,
};
use se_store::{Actor, Admission, EventBody, RuntimeLease, Scope, SessionSurface, Snapshot};
use std::{
    io::{Read as _, Write as _},
    path::Path,
};
const DIRECTORY: &str = "transcripts";
const MAX_BYTES: usize = 256 * 1024;
#[derive(serde::Serialize, serde::Deserialize)]
enum Schema {
    #[serde(rename = "se.transcript-binding/v1")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: Schema,
    project: se_types::ProjectId,
    agent: se_types::AgentId,
    session: se_types::SessionId,
    conversation: se_types::ProviderSessionId,
    source: se_store::RecordId,
    path: se_types::NativePath,
    file_identity: se_types::Sha256,
    /// Written only for a conversation Codex attested as a fork, so other
    /// bindings keep their exact earlier form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forked_from: Option<se_types::ProviderSessionId>,
}
impl Record {
    fn identity(&self) -> crate::SessionIdentity {
        crate::SessionIdentity {
            project: self.project.clone(),
            agent: self.agent.clone(),
            session: self.session.clone(),
        }
    }
    fn from_source(source: &BoundTranscript) -> Self {
        let binding = &source.binding;
        Self {
            schema: Schema::V1,
            project: binding.identity.project.clone(),
            agent: binding.identity.agent.clone(),
            session: binding.identity.session.clone(),
            conversation: binding.conversation.clone(),
            source: source.source,
            path: binding.path.clone(),
            file_identity: binding.file_identity,
            forked_from: binding.forked_from.clone(),
        }
    }
    fn open(self) -> Result<BoundTranscript> {
        let path = self.path.to_local()?;
        let pin = se_proc::NativeSourcePin::open(&path)
            .map_err(native_error)?
            .ok_or_else(|| {
                unreadable(
                    "trusted capture binding",
                    "the previously adopted native file is absent; preserve its old committed cursor",
                )
            })?;
        if se_types::Sha256::from_bytes(pin.identity()) != self.file_identity {
            return Err(unreadable(
                "trusted capture binding",
                "the previously adopted file incarnation changed; an explicit trusted rebind is required",
            ));
        }
        let identity = self.identity();
        Ok(BoundTranscript {
            binding: crate::TranscriptPin {
                forked_from: self.forked_from,
                identity,
                conversation: self.conversation,
                path: self.path,
                file_identity: self.file_identity,
            },
            source: self.source,
            pin,
            queue: Default::default(),
            tools: Default::default(),
        })
    }
}
fn se(error: Box<se_store::StoreError>) -> SeError {
    store_error(&error)
}
fn directory(lease: &HostLease) -> Result<std::path::PathBuf> {
    let path = lease.files.0.root().join(DIRECTORY);
    lease.files().prepare_directory(&path).map_err(se)?;
    Ok(path)
}
fn read(lease: &HostLease, path: &Path) -> Result<Option<Vec<u8>>> {
    let file = match lease.files().readback(path).map_err(se)? {
        Read::Present { value } => value,
        Read::Absent { .. } => return Ok(None),
        other => {
            return require_present(other, "protected transcript binding", "Restore access to the original protected transcript binding in this data home; preserve the trusted file identity and committed capture cursor.")
                .map(|_: std::fs::File| None);
        }
    };
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable("protected transcript binding", &e.to_string()).with_cause(e))?;
    check_size(&bytes)?;
    Ok(Some(bytes))
}
fn check_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_BYTES {
        return Err(SeError::too_large(
            "protected transcript binding",
            MAX_BYTES,
            bytes.len(),
        ));
    }
    Ok(())
}
fn read_required(lease: &HostLease, path: &Path, subject: &str, why: &str) -> Result<Vec<u8>> {
    read(lease, path)?.ok_or_else(|| unreadable(subject, why))
}
pub(super) fn publish(lease: &HostLease, source: &BoundTranscript) -> Result<()> {
    let dir = directory(lease)?;
    let path = dir.join(format!("{}.json", source.binding.identity.session));
    let bytes = serde_json::to_vec(&Record::from_source(source))
        .map_err(|e| unreadable("transcript binding codec", &e.to_string()))?;
    check_size(&bytes)?;
    if let Some(prior) = read(lease, &path)? {
        return same(&prior, &bytes);
    }
    let staging = lease.files().create_staging(&dir).map_err(se)?;
    let mut file = staging.file;
    // Publication flushes the staged data before moving its name.
    file.write_all(&bytes)
        .map_err(|e| unreadable("publish transcript binding", &e.to_string()).with_cause(e))?;
    drop(file);
    match lease.files().publish_no_replace(&staging.path, &path) {
        Ok(()) => (),
        Err(error) if error.code == se_store::StoreErrorCode::AlreadyExists => {
            let winner = read_required(
                lease,
                &path,
                "transcript binding race",
                "published winner disappeared",
            )?;
            let match_result = same(&winner, &bytes);
            let expected = sha2::Sha256::digest(&bytes).into();
            lease
                .files()
                .remove_owned(&staging.path, expected)
                .map_err(se)?;
            match_result?;
        }
        Err(error) => return Err(se(error)),
    }
    same(
        &read_required(
            lease,
            &path,
            "transcript binding publication",
            "protected readback is absent",
        )?,
        &bytes,
    )
}
fn decode_record(bytes: &[u8]) -> Result<Record> {
    serde_json::from_slice(bytes)
        .map_err(|error| unreadable("protected transcript binding", &error.to_string()))
}
pub(super) fn retire(lease: &HostLease, identity: &crate::SessionIdentity) -> Result<()> {
    let path = directory(lease)?.join(format!("{}.json", identity.session));
    let Some(bytes) = read(lease, &path)? else {
        return Ok(());
    };
    if decode_record(&bytes)?.identity() != *identity {
        return Err(SeError::invalid(
            "capture retirement",
            "the exact protected project, agent and session",
        ));
    }
    lease
        .files()
        .remove_owned(&path, sha2::Sha256::digest(&bytes).into())
        .map_err(se)
}
fn same(a: &[u8], b: &[u8]) -> Result<()> {
    if a != b {
        return Err(unreadable(
            "trusted transcript rebind",
            "the exact original protected binding must remain unchanged; a hook cannot rotate it",
        ));
    }
    Ok(())
}
pub(super) fn restore(
    context: &ExecutionContext,
    lease: &HostLease,
    bindings: &TranscriptBindings,
    deadline: &Deadline,
) -> Result<CaptureRestoreReport> {
    let mut report = CaptureRestoreReport::default();
    let mut quarantine = |session: Option<SessionId>, error: SeError| -> Result<()> {
        bindings.quarantine(session.clone(), error.body.clone())?;
        report.unavailable.push(CaptureUnavailable {
            session,
            error: error.body,
        });
        Ok(())
    };
    let paths = match directory(lease).and_then(|directory| {
        lease
            .files()
            .list_owned(&directory, bindings.maximum)
            .map_err(se)
    }) {
        Ok(paths) => paths,
        Err(error) => {
            quarantine(None, error)?;
            return Ok(report);
        }
    };
    for path in paths {
        deadline.remaining()?;
        let session: Option<SessionId> = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .and_then(|v| v.strip_suffix(".json"))
            .and_then(|v| v.parse().ok());
        let result = (|| -> Result<bool> {
            let session = session.as_ref().ok_or_else(|| {
                SeError::invalid(
                    "capture recovery metadata",
                    "an exact session.json file in the protected binding directory",
                )
            })?;
            let record = read_record(lease, session)?;
            match session_state(context, &record)? {
                SessionState::Active => {
                    restore_record(context, bindings, record, deadline)?;
                    Ok(true)
                }
                SessionState::TerminalObserved => {
                    // Terminal observed bindings completed catch-up before retiring;
                    // sweep stranded files so they cannot exhaust bindings.maximum.
                    retire(lease, &record.identity())?;
                    Ok(false)
                }
                SessionState::TerminalManaged => Ok(false),
            }
        })();
        match result {
            Ok(true) => report.restored += 1,
            Ok(false) => (),
            Err(error) => quarantine(session, error)?,
        }
    }
    Ok(report)
}

pub(super) fn restore_session(
    context: &ExecutionContext,
    lease: &HostLease,
    bindings: &TranscriptBindings,
    session: &SessionId,
    deadline: &Deadline,
) -> Result<()> {
    deadline.remaining()?;
    restore_record(context, bindings, read_record(lease, session)?, deadline)
}
fn read_record(lease: &HostLease, session: &SessionId) -> Result<Record> {
    let path = directory(lease)?.join(format!("{session}.json"));
    let why = "the original protected binding is absent";
    let record = decode_record(&read_required(lease, &path, "capture restoration", why)?)?;
    if &record.session != session {
        return Err(SeError::invalid(
            "transcript binding filename",
            "the exact protected session identifier",
        ));
    }
    Ok(record)
}
fn restore_record(
    context: &ExecutionContext,
    bindings: &TranscriptBindings,
    record: Record,
    deadline: &Deadline,
) -> Result<()> {
    let mut source = record.open()?;
    source::validate(context, &mut source, deadline)?;
    bindings.insert(source, None)
}
enum SessionState {
    Active,
    TerminalObserved,
    TerminalManaged,
}

fn session_state(context: &ExecutionContext, record: &Record) -> Result<SessionState> {
    let admission = Admission {
        scope: Scope::Project(record.project.clone()),
        actor: Actor::Agent(record.agent.clone()),
        session: Some(record.session.clone()),
        generation: context.generation.get(),
    };
    let mut read =
        super::super::executor::checked_pooled_phase(&context.reads, context.generation)?
            .into_snapshot(se_core::admission::read_scope(&admission))
            .map_err(se)?;
    let result = (|| {
        let session = require_present(
            read.session(record.session.clone()).map_err(se)?,
            "capture recovery session",
            "Restore the exact protected session before reopening its transcript.",
        )?;
        let origin = &session.original.as_deref().unwrap_or(&session.current).body;
        let observed = matches!(
            origin,
            EventBody::SessionPrepared {
                surface: Some(SessionSurface::Observed),
                ..
            }
        );
        match session.current.body {
            EventBody::SessionActivated { .. } => Ok(SessionState::Active),
            EventBody::SessionEnded { .. } | EventBody::SessionRevoked { .. } => Ok(if observed {
                SessionState::TerminalObserved
            } else {
                SessionState::TerminalManaged
            }),
            _ => Err(SeError::invalid(
                "capture recovery session",
                "an activated or terminal session",
            )),
        }
    })();
    super::super::executor::close_read(result, read.close())
}
