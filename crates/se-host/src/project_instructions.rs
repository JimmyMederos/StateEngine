//! The Owner's private per-project instructions, named by
//! `[projects.<project>].instructions_file` in config.toml and delivered with
//! every local repository seat's operating prompt. A seat a remote peer
//! started, directly or through agents, never receives them. Reads block:
//! async callers run them on the blocking pool.
mod lineage;

use se_config::config_policy::{ConfigFile, ProjectEntry};
use se_core::project_row::ProjectRow;
use se_types::{Detail, ProjectId, Result, SeError, details};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

/// The largest instructions file a seat receives, in bytes.
pub const MAX_PROJECT_INSTRUCTIONS_BYTES: usize = 64 * 1024;

/// Who started a seat, directly or through the agents that launched it: only
/// a locally started seat receives the Owner's file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeatOrigin {
    Local,
    RemotePeer,
}

/// A configured instructions file and every root its project's agents can
/// write; a file inside any of them is refused.
#[derive(Debug)]
pub struct Source {
    pub file: PathBuf,
    pub workspace: Vec<PathBuf>,
}

impl Source {
    /// A configured file and the workspace of all of a project's roots.
    pub fn new(file: &str, roots: &[se_store::Root]) -> Result<Self> {
        Ok(Self {
            file: PathBuf::from(file),
            workspace: roots
                .iter()
                .map(|root| root.path.to_local())
                .collect::<Result<_>>()?,
        })
    }

    /// The file's text; `None` when blank.
    pub fn read(&self) -> Result<Option<String>> {
        read(&self.file, &self.workspace)
    }
}

/// Resolve a seat's instructions from one Owner snapshot scoped to `project`,
/// which alone reads the coordination home as itself rather than as a missing
/// project: the project's row, its roots and, for a name-keyed entry, every
/// registered project with that name come from the same pin. `None` for a
/// remote peer's seat, the coordination home, or a project without a file.
pub fn resolve<S: se_store::Snapshot>(
    configuration: &ConfigFile,
    snapshot: &mut S,
    project: &ProjectId,
    origin: SeatOrigin,
) -> Result<Option<Source>> {
    match origin {
        SeatOrigin::Local if !configuration.projects.is_empty() => {}
        SeatOrigin::Local | SeatOrigin::RemotePeer => return Ok(None),
    }
    let subject = "project instructions";
    let (name, roots) = match se_core::project_row::current(snapshot, project.clone(), subject)? {
        ProjectRow::Repository { name, roots, .. } => (name, roots),
        ProjectRow::CoordinationHome { .. } | ProjectRow::Removed { .. } => return Ok(None),
    };
    let named = |name: &str| se_core::project_row::repositories_named(snapshot, name);
    configured_file(configuration, project, &name, named)?
        .map(|file| Source::new(file, &roots))
        .transpose()
}

/// Resolve a seat's instructions on its own admission pin: who started the
/// seat, its project's row and that row's namesakes are all read on `phase`,
/// the last two with the visibility of `owner`, the protected Owner.
pub fn on_pin(
    configuration: &ConfigFile,
    phase: se_store::ReadPhase,
    seat: &se_store::Admission,
    owner: se_store::Actor,
) -> Result<Option<Source>> {
    let (phase, seated) = lineage::of_seat(phase, seat)?;
    let Some((project, origin)) = seated else {
        return close_read(Ok(None), phase.close());
    };
    let owner = owner_scope(&project, owner, seat.generation);
    let mut read = phase
        .into_snapshot(se_core::admission::read_scope(&owner))
        .map_err(|e| se_core::store_error::store_error(&e))?;
    let source = resolve(configuration, &mut read, &project, origin);
    close_read(source, se_store::Snapshot::close(read))
}

/// A read's result once its pin closed; a failed close adds to its own error.
fn close_read<T>(result: Result<T>, closed: se_store::StoreResult<()>) -> Result<T> {
    match (result, closed) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(se_core::store_error::store_error(&error)),
        (Err(original), Err(error)) => Err(original.with_cause(error)),
    }
}

/// The Owner reading one project.
fn owner_scope(
    project: &ProjectId,
    owner: se_store::Actor,
    generation: u64,
) -> se_store::Admission {
    se_store::Admission {
        scope: se_store::Scope::Project(project.clone()),
        actor: owner,
        session: None,
        generation,
    }
}

/// The instructions file configured for a project. An entry keyed by the
/// project's name applies only while `named` lists exactly the bound project
/// among registered projects with that name; otherwise the lookup refuses
/// rather than guess. `named` runs only for such an entry.
pub fn configured_file<'a>(
    configuration: &'a ConfigFile,
    project: &ProjectId,
    name: &str,
    named: impl FnOnce(&str) -> Result<Vec<ProjectId>>,
) -> Result<Option<&'a str>> {
    Ok(
        match configuration.project_entry(project.as_str(), Some(name)) {
            ProjectEntry::Id(entry) => entry.instructions_file.as_deref(),
            ProjectEntry::Name(name, entry) => match entry.instructions_file.as_deref() {
                Some(file) => match named(name)?.as_slice() {
                    [sole] if sole == project => Some(file),
                    others => return Err(ambiguous(name, others.len(), project)),
                },
                None => None,
            },
            ProjectEntry::Unconfigured => None,
        },
    )
}

fn ambiguous(name: &str, count: usize, id: &ProjectId) -> SeError {
    SeError::new(Detail::ConfigurationInvalid(
        details::ConfigurationInvalid {
            subject: format!("[projects.{name}] in config.toml"),
            reason: format!(
                "{count} other or shared registered projects are named {name:?}, so a name-keyed entry cannot choose this one"
            ),
            next_step: format!(
                "Key the entry by project ID instead, for example [projects.{id}], and run `se down` and `se up`."
            ),
        },
    ))
}

/// A managed launch's instructions, resolved under the Owner's visibility and
/// read on the blocking pool before spawn. A Chief of Staff launch has none,
/// and neither has a seat a remote peer started, directly or through agents.
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub(crate) async fn for_launch(
    store: &crate::runtime::store::Store,
    deadline: &crate::client::lease::Deadline,
    configuration: &ConfigFile,
    plan: &se_core::ops::agent_launch::LaunchPlan,
    caller: &se_store::Admission,
) -> Result<Option<String>> {
    use se_core::ops::agent_launch::LaunchWorkspace;
    match plan.workspace {
        LaunchWorkspace::Repository if !configuration.projects.is_empty() => {}
        LaunchWorkspace::Repository | LaunchWorkspace::CoordinationHome => return Ok(None),
    }
    let origin = lineage::of_launch(store, deadline, plan, caller).await?;
    let project = plan.project.id.clone();
    let owner = owner_scope(
        &project,
        se_store::Actor::Human(plan.owner.clone()),
        store.generation.get(),
    );
    let configuration = configuration.clone();
    let source = store
        .read(owner, deadline, move |cx| {
            resolve(&configuration, cx.read, &project, origin)
        })
        .await?;
    match source {
        Some(source) => store.pool.run_owned(deadline, move || source.read()).await,
        None => Ok(None),
    }
}

/// Refuse to reopen a saved conversation that may hold the Owner's private
/// instructions for a seat a remote peer started through a local agent.
/// Checked before a relaunch stops anything.
#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
pub(crate) async fn refuse_private_resume(
    store: &crate::runtime::store::Store,
    deadline: &crate::client::lease::Deadline,
    configuration: &ConfigFile,
    plan: &se_core::ops::agent_launch::LaunchPlan,
    caller: &se_store::Admission,
) -> Result<()> {
    let (project, name) = (plan.project.id.as_str(), plan.project.name.as_str());
    if !matches!(plan.conversation, se_types::Read::Present { .. })
        || !configuration.may_have_project_instructions(project, name)
    {
        return Ok(());
    }
    match lineage::of_launch(store, deadline, plan, caller).await? {
        SeatOrigin::Local => Ok(()),
        SeatOrigin::RemotePeer => Err(SeError::new(Detail::CapabilityInvalid(
            details::CapabilityInvalid {
                subject: "resume for a remote peer's agent".into(),
                reason: "a remote peer started the agent making this launch, and this saved conversation may hold the Owner's private project instructions".into(),
                next_step: "Launch without resume for a fresh conversation, or ask the project Owner to resume it from their own terminal.".into(),
            },
        ))),
    }
}

/// Read one bounded UTF-8 regular file without waiting on a FIFO or device.
/// Every path component is opened without following links, and a file with a
/// second hard link or inside a `workspace` root the project's agents can
/// write is refused, so a seat cannot redirect its Owner's private file at
/// another secret. A configured file that cannot be used is refused, never
/// silently skipped; a blank one is `None`.
pub fn read(path: &Path, workspace: &[PathBuf]) -> Result<Option<String>> {
    let refuse = |reason: String| {
        SeError::new(Detail::ConfigurationInvalid(
            details::ConfigurationInvalid {
                subject: format!("project instructions file {}", path.display()),
                reason,
                next_step: "Point [projects.<project>].instructions_file in config.toml at a readable UTF-8 regular file of at most 64 KiB, outside the project's repository, named by its real path without symbolic links and with no other hard link, or remove the entry.".into(),
            },
        ))
    };
    for root in workspace {
        let unproven = |error: std::io::Error| {
            refuse(format!(
                "cannot be placed outside {}: {error}",
                root.display()
            ))
        };
        if inside(path, root).map_err(unproven)? {
            return Err(refuse(format!(
                "is inside the project workspace {}, which its agents can change",
                root.display()
            )));
        }
    }
    let bytes = se_proc::file_access::with_readable_regular_file_without_links(path, |file| {
        let mut bytes = Vec::new();
        file.take(MAX_PROJECT_INSTRUCTIONS_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    })
    .map_err(|error| {
        refuse(match error.kind() {
            std::io::ErrorKind::NotFound => "does not exist".into(),
            _ => format!(
                "is not a readable single-link regular file reached without symbolic links: {error}"
            ),
        })
    })?;
    if bytes.len() > MAX_PROJECT_INSTRUCTIONS_BYTES {
        return Err(refuse(format!(
            "is larger than {MAX_PROJECT_INSTRUCTIONS_BYTES} bytes"
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| refuse("is not valid UTF-8".into()))?;
    Ok((!text.trim().is_empty()).then_some(text))
}

/// Whether `path` is at or below `root`: by spelling, ignoring case where the
/// platform's usual file systems do, and by filesystem identity, so a short
/// name, verbatim or UNC alias of the root cannot hide a file inside it.
fn inside(path: &Path, root: &Path) -> std::io::Result<bool> {
    let fold = |path: &Path| -> PathBuf {
        if cfg!(any(windows, target_os = "macos")) {
            let text = path.as_os_str().to_string_lossy().to_lowercase();
            PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
        } else {
            path.to_path_buf()
        }
    };
    if fold(path).starts_with(fold(root)) {
        return Ok(true);
    }
    se_proc::file_access::directory_contains(root, path)
}
