//! The owner's side of `se agent export` and `se agent import`: the bundle
//! file is read and written here, in the command the owner runs, never by a
//! host. A move writes its file before it closes the agent, so the only copy
//! is never the one just closed.
use super::execute::{RouteContext, finish_read, now_us};
use crate::bootstrap::Bootstrap;
use se_core::{
    commit::Cx,
    ops::{
        AgentExport, AgentExportOutput, AgentImport, AgentMove, AnyOp, AnyOutput,
        agent_transfer::{self, bundle},
        inputs::Validate as _,
    },
    scope,
    store_error::store_error,
};
use se_native_path::dir_ops::{DirHandle, DirOpError, NodeId};
use se_store::Snapshot as _;
use se_types::{Code, Detail, ErrorCommitted, Result, SeError, details, terminal};
use std::{
    ffi::OsString,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

/// Reads the bundle the owner named into the request, before any store opens.
pub(super) fn load(cx: &Bootstrap, input: &mut AgentImport) -> Result<()> {
    let Some(source) = input.source.take() else {
        return Ok(());
    };
    let bytes = if source.as_os_str() == "-" {
        read_bounded(io::stdin().lock())
            .map_err(|error| unreadable("standard input", &error.to_string()))?
    } else {
        read_file(&cx.cwd.join(source))?
    };
    input.bundle =
        bundle::decode(&bytes).map_err(|error| error.with_committed(ErrorCommitted::No))?;
    Ok(())
}

/// One byte past the limit is enough to refuse a longer bundle.
fn read_bounded(source: impl io::Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source
        .take(bundle::MAX_BUNDLE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The file's bytes, refusing links, pipes, devices and folders unread.
fn read_file(path: &Path) -> Result<Vec<u8>> {
    let (Some(folder), Some(name)) = (
        path.parent(),
        path.file_name().and_then(|name| name.to_str()),
    ) else {
        return Err(unreadable(&shown(path), "it does not name a file"));
    };
    // The folder may be reached through links the owner set up; the file
    // itself is opened without following one.
    let read = se_proc::canonicalize_path(folder)
        .and_then(|folder| se_proc::NativeSourceRoot::open(&folder))
        .and_then(|folder| {
            se_proc::file_access::read_retained_in_root(&folder, name, |file| {
                let size = file.opened_revision().size;
                if size > bundle::MAX_BUNDLE_BYTES as u64 {
                    return Ok(Err(size));
                }
                read_bounded(file).map(Ok)
            })
        });
    match read {
        Ok(Some(Ok(bytes))) => Ok(bytes),
        Ok(None) => Err(unreadable(&shown(path), "it does not exist")),
        Ok(Some(Err(size))) => Err(SeError::too_large(
            "agent bundle",
            bundle::MAX_BUNDLE_BYTES,
            usize::try_from(size).unwrap_or(usize::MAX),
        )),
        Err(error) => Err(unreadable(&shown(path), &error.to_string())),
    }
}

fn unreadable(subject: &str, reason: &str) -> SeError {
    scope::unreadable_with(
        subject,
        reason,
        "Name a regular file written by `se agent export`, not a link, pipe or folder; then retry.",
    )
    .with_committed(ErrorCommitted::No)
}

fn shown(path: &Path) -> String {
    terminal::line(&path.to_string_lossy()).into_owned()
}

/// Where a read-only export goes; `None` leaves the bundle in the output.
pub(super) fn destination(cx: &Bootstrap, op: &AnyOp) -> Option<PathBuf> {
    let AnyOp::AgentExport(input) = op else {
        return None;
    };
    input.output.as_ref().map(|path| cx.cwd.join(path))
}

/// Moves a finished export's bundle from the output into its file.
pub(super) fn save(path: Option<PathBuf>, mut output: AnyOutput) -> Result<AnyOutput> {
    if let (Some(path), AnyOutput::AgentExport(export)) = (path, &mut output) {
        BundleFile::write(&path, &mut export.value)?;
    }
    Ok(output)
}

/// `se agent export --move-to`: export, write the file, then close the agent
/// through `commit`. A move that was refused leaves no file behind; one whose
/// outcome is unknown keeps it and says so.
pub(super) fn relocate(
    ctx: RouteContext<'_>,
    mut input: AgentMove,
    commit: impl FnOnce(AnyOp) -> Result<AnyOutput>,
) -> Result<AnyOutput> {
    input.validate()?;
    let path = input.output.take().map(|path| ctx.cx.cwd.join(path));
    let mut snapshot = super::select::open_snapshot(ctx.reader, &ctx.caller.admission)?;
    let exported = export_to_move(&input, ctx.caller, &mut snapshot);
    let exported = finish_read(exported, snapshot.close().map_err(|e| store_error(&e)))?;
    let Some(mut export) = exported else {
        return commit(AnyOp::AgentMove(input));
    };
    let path = path.ok_or_else(|| {
        SeError::new(Detail::UsageMissingArgument(
            details::UsageMissingArgument {
                command: "se agent export --move-to".into(),
                argument: "--output FILE".into(),
            },
        ))
    })?;
    input.through = Some(export.through.clone());
    let file = BundleFile::write(&path, &mut export)?;
    match commit(AnyOp::AgentMove(input)) {
        Ok(AnyOutput::AgentMove(mut moved)) => {
            moved.value.export = Some(Box::new(export));
            Ok(AnyOutput::AgentMove(moved))
        }
        Ok(_) => Err(scope::unreadable(
            "agent move",
            "the runtime answered with another output",
        )),
        Err(error) if refused(&error) => {
            let error = error.with_committed(ErrorCommitted::No);
            Err(match file.remove() {
                Ok(()) => error,
                Err(left) => noting(
                    error,
                    &format!(
                        "The bundle at {} could not be removed ({left}); delete it, or keep it as a copy.",
                        shown(&path)
                    ),
                ),
            })
        }
        Err(error) => Err(noting(
            error,
            &format!(
                "The bundle is at {}. Retry the same command with the same --key to learn whether the agent was closed here; import the bundle elsewhere only once it was.",
                shown(&path)
            ),
        )),
    }
}

/// The export a new move is based on; `None` when this request already
/// committed and only its receipt is wanted.
fn export_to_move(
    input: &AgentMove,
    caller: &super::admit::Caller,
    snapshot: &mut se_store::SqliteSnapshot,
) -> Result<Option<AgentExportOutput>> {
    let mut cx = Cx {
        read: snapshot,
        admission: &caller.admission,
    };
    if agent_transfer::already_moved(&input.idempotency_key, &mut cx)? {
        return Ok(None);
    }
    agent_transfer::require_movable(&input.agent, &mut cx)?;
    let now = u64::try_from(now_us()?)
        .map_err(|_| SeError::invalid("export clock", "nonnegative Unix microseconds"))?;
    let request = AgentExport {
        agent: input.agent.clone(),
        output: None,
    };
    agent_transfer::export(&request, se_types::UnixMicros::new(now)?, &mut cx).map(Some)
}

/// Whether the store turned the move down. It reports a conflict only from
/// inside the transaction it then rolls back.
fn refused(error: &SeError) -> bool {
    error.body.committed() == ErrorCommitted::No || error.code() == Code::StateConflict
}

/// The same error with one more thing the owner should know.
fn noting(error: SeError, note: &str) -> SeError {
    let next = match error.body.remedy(&se_types::RenderCx::default()) {
        Ok(remedy) => format!("{} {note}", remedy.text),
        Err(_) => note.to_owned(),
    };
    error.advise(&next)
}

/// A bundle file this command created, held so only that file is ever removed.
struct BundleFile {
    folder: DirHandle,
    name: OsString,
    id: NodeId,
}

impl BundleFile {
    /// Writes `export`'s bundle to a new file at `path`. An existing file is
    /// never replaced.
    fn write(path: &Path, export: &mut AgentExportOutput) -> Result<Self> {
        let value = export
            .bundle
            .take()
            .ok_or_else(|| scope::unreadable("agent export", "the bundle is missing"))?;
        let bytes = bundle::encode(&value)?;
        let file = Self::create(path, &bytes)?;
        export.path = Some(path.to_string_lossy().into_owned());
        Ok(file)
    }

    fn create(path: &Path, bytes: &[u8]) -> Result<Self> {
        let refuse = |reason: String, next_step: &str| {
            scope::unreadable_with(&shown(path), &reason, next_step)
                .with_committed(ErrorCommitted::No)
        };
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(SeError::invalid("--output", "the path of a new file"));
        };
        const FOLDER: &str = "Name a new file in a folder that exists and that you can write to.";
        let parent = se_proc::canonicalize_path(parent)
            .map_err(|error| refuse(format!("its folder: {error}"), FOLDER))?;
        let folder = DirHandle::open_root(&parent)
            .map_err(|error| refuse(format!("its folder {}", folder_error(&error)), FOLDER))?;
        folder
            .create_child_file_exclusive(name, bytes)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    return exists(path);
                }
                refuse(
                    format!("could not be written: {error}"),
                    "Free some space or name another place with --output. Delete the file if part of it was written.",
                )
            })?;
        let id = folder
            .inspect_child(name)
            .map_err(|error| {
                refuse(
                    format!("was written but {}", folder_error(&error)),
                    "Check the file, then retry with another --output.",
                )
            })?
            .id;
        Ok(Self {
            folder,
            name: name.to_owned(),
            id,
        })
    }

    fn remove(self) -> std::result::Result<(), String> {
        self.folder
            .unlink_child_file(&self.name, Some(self.id))
            .map_err(|error| match error {
                se_native_path::dir_ops::DeleteChildError::Link(_)
                | se_native_path::dir_ops::DeleteChildError::IdentityMismatch => {
                    "another file took its place".into()
                }
                se_native_path::dir_ops::DeleteChildError::ClearReadonlyFailed(error)
                | se_native_path::dir_ops::DeleteChildError::Io(error) => error.to_string(),
            })
    }
}

fn exists(path: &Path) -> SeError {
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: "--output".into(),
        reason: format!("{} already exists", shown(path)),
        next_step: "Name a new file with --output; an existing one is never replaced.".into(),
    }))
    .with_committed(ErrorCommitted::No)
}

fn folder_error(error: &DirOpError) -> String {
    match error {
        DirOpError::NotFound => "was not found".into(),
        DirOpError::Link(kind) => format!("is a {kind}"),
        DirOpError::NotDir => "is not a folder".into(),
        DirOpError::Io(error) => format!("could not be opened: {error}"),
    }
}
