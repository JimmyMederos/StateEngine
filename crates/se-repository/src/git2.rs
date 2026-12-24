//! The replaceable native-library backend. It returns owned facts, never a
//! library handle or status entry across the repository-observation interface.
use super::{Facts, Flight, ScanError};
use git2::{DiffOptions, ErrorCode, Repository, RepositoryOpenFlags, Status, StatusOptions};
#[cfg(any(windows, target_os = "macos"))]
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub(super) fn open_repository(root: &Path) -> Result<Repository, git2::Error> {
    // Omit FROM_ENV so inherited Git paths cannot redirect this worktree.
    Repository::open_ext(root, RepositoryOpenFlags::empty(), None::<&Path>)
}

/// The user's own ignore list, if there is one: `core.excludesFile` of their
/// Git settings, or Git's usual place. A repository's settings are not asked,
/// so one that was only cloned cannot name a file to read. Runs nothing.
pub fn user_ignore_list() -> Option<PathBuf> {
    let set = git2::Config::open_default().and_then(|all| all.get_path("core.excludesFile"));
    let usual = || {
        let folder = std::env::var_os("XDG_CONFIG_HOME").filter(|folder| !folder.is_empty());
        let home = || Some(std::env::home_dir()?.join(".config"));
        Some(folder.map(PathBuf::from).or_else(home)?.join("git/ignore"))
    };
    let list = se_proc::canonicalize_path(set.ok().or_else(usual)?).ok()?;
    list.is_file().then_some(list)
}

pub(super) fn check_fallback_index(root: &Path) -> Result<(), ScanError> {
    match Repository::discover_path(root, None::<&Path>) {
        Ok(git_dir) => {
            let _flight = Flight::reserve(git_dir.clone())?;
            crate::fast_scan::check_v4_index(&git_dir).map_err(ScanError::Unreadable)
        }
        Err(error) if error.code() == ErrorCode::NotFound => Ok(()),
        Err(error) => Err(ScanError::Fallback(format!(
            "cannot resolve the Git index: {error}"
        ))),
    }
}

pub(super) struct Prepared {
    repository: Repository,
    key: PathBuf,
    facts: Facts,
    scan: crate::fast_scan::ScanConfig,
    #[cfg(any(windows, target_os = "macos"))]
    config_token: [u8; 32],
}
impl Prepared {
    pub(super) fn open(root: &Path) -> Result<Self, String> {
        // Opening without FROM_ENV also omits command-scoped configuration and
        // alternate global/system files. Preserve that entire configuration
        // family through Git rather than silently observing different values.
        if std::env::vars_os().any(|(name, _)| {
            name.as_encoded_bytes()
                .get(..b"GIT_CONFIG".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"GIT_CONFIG"))
        }) {
            return Err("environment configuration requires the command-line observer".into());
        }
        let repository = open_repository(root).map_err(describe)?;
        let config = repository.config().map_err(describe)?;
        // The library follows plain includes and these conditional includes.
        // Inspect inactive directives too: unknown conditions must select Git
        // rather than silently omitting configuration it could have applied.
        let mut entries = config.entries(None).map_err(describe)?;
        let mut gitdir_condition = false;
        #[cfg(any(windows, target_os = "macos"))]
        let mut config_hash = Sha256::new();
        while let Some(entry) = entries.next() {
            let entry = entry.map_err(describe)?;
            let name = entry.name_bytes();
            #[cfg(any(windows, target_os = "macos"))]
            if status_config_key(name) {
                let value = entry.value_bytes();
                config_hash.update((name.len() as u64).to_le_bytes());
                config_hash.update(name);
                config_hash.update((value.len() as u64).to_le_bytes());
                config_hash.update(value);
            }
            if let Some(condition) = name
                .strip_prefix(b"includeif.")
                .and_then(|name| name.strip_suffix(b".path"))
            {
                let mut parts = condition.splitn(2, |byte| *byte == b':');
                match (parts.next(), parts.next()) {
                    (Some(b"gitdir" | b"gitdir/i"), Some(pattern)) if !pattern.is_empty() => {
                        gitdir_condition = true;
                    }
                    (Some(b"onbranch"), Some(pattern)) if !pattern.is_empty() => {}
                    _ => {
                        return Err(
                            "unsupported include condition requires the command-line observer"
                                .into(),
                        );
                    }
                }
            }
        }
        drop(entries);
        if gitdir_condition {
            // Git matches both selected and resolved directory names. The
            // library does not preserve both identities for aliased paths.
            // Use the shared Windows-aware canonicalizer so an ordinary drive
            // path is not mistaken for an alias of its verbatim spelling.
            let canonical = se_proc::canonicalize_path(root)
                .map_err(|error| format!("cannot resolve conditional Git directory: {error}"))?;
            if root != canonical {
                return Err(
                    "aliased Git directory condition requires the command-line observer".into(),
                );
            }
        }
        let scan = read_scan_config(&config)?;
        let key = repository
            .workdir()
            .ok_or("repository has no working tree")?
            .canonicalize()
            .map_err(|error| format!("cannot identify working tree: {error}"))?;
        let facts = header(&repository)?;
        drop(config);
        Ok(Self {
            repository,
            key,
            facts,
            scan,
            #[cfg(any(windows, target_os = "macos"))]
            config_token: config_hash.finalize().into(),
        })
    }
    pub(super) fn facts(&self) -> &Facts {
        &self.facts
    }
    pub(super) fn key(&self) -> &Path {
        &self.key
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn metadata_directory(&self) -> &Path {
        self.repository.path()
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn common_directory(&self) -> &Path {
        self.repository.commondir()
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn ticket(&self) -> Result<String, String> {
        let mut hash = Sha256::new();
        for bytes in [
            self.key.as_os_str().as_encoded_bytes(),
            self.repository.path().as_os_str().as_encoded_bytes(),
            self.repository.commondir().as_os_str().as_encoded_bytes(),
            &self.config_token,
        ] {
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        for value in [self.facts.head.as_deref(), self.facts.branch.as_deref()] {
            let bytes = value.unwrap_or("").as_bytes();
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        hash.update([u8::from(self.scan.untracked)]);
        Ok(hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn watchable(&self) -> Result<(), String> {
        let profile = watch_environment()?;
        let config = self.repository.config().map_err(describe)?;
        match config.get_bool("core.ignorecase") {
            Ok(true) => (),
            Ok(false) => {
                return Err("case-sensitive Git status is enabled (core.ignorecase=false)".into());
            }
            Err(error) if error.code() == ErrorCode::NotFound => {
                return Err("Git core.ignorecase is not set".into());
            }
            Err(error) => return Err(describe(error)),
        }
        for name in ["core.excludesfile", "core.attributesfile"] {
            match config.get_string(name) {
                Ok(_) => return Err(format!("external Git config `{name}` is set")),
                Err(error) if error.code() == ErrorCode::NotFound => (),
                Err(error) => return Err(describe(error)),
            }
        }
        for name in [".config/git/ignore", ".config/git/attributes"] {
            match std::fs::symlink_metadata(profile.join(name)) {
                Ok(_) => return Err(format!("global Git config file `~/{name}` is present")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.to_string()),
            }
        }
        Ok(())
    }
    /// Count reachable commits once per watched baseline, or retain unknown.
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn commit_count(&self) -> Option<u64> {
        let head = self.facts.head.as_deref()?;
        for directory in [self.repository.path(), self.repository.commondir()] {
            match std::fs::symlink_metadata(directory.join("info/grafts")) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                _ => return None,
            }
        }
        if self
            .repository
            .references_glob("refs/replace/*")
            .ok()?
            .next()
            .is_some()
        {
            return None;
        }
        let mut walk = self.repository.revwalk().ok()?;
        walk.push(git2::Oid::from_str(head).ok()?).ok()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
        let mut count = 0u64;
        for commit in walk {
            commit.ok()?;
            count = count.checked_add(1)?;
            if count > 100_000 || std::time::Instant::now() >= deadline {
                return None;
            }
        }
        Some(count)
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn check_index(&self) -> Result<(), String> {
        Ok(crate::fast_scan::check_v4_index(self.repository.path())?)
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn inventory(&self) -> Result<std::collections::HashSet<String>, String> {
        self.check_index()?;
        let index = self.repository.index().map_err(describe)?;
        if index.iter().any(|entry| entry.mode & 0o170000 == 0o160000) {
            return Err("repository uses Git submodules".into());
        }
        let mut names = std::collections::HashMap::new();
        let mut directories = std::collections::HashSet::new();
        let mut bytes = 0usize;
        for entry in index.iter() {
            let path = std::str::from_utf8(&entry.path)
                .map_err(|_| "repository contains non-UTF-8 Git paths")?;
            if !path.is_ascii() {
                return Err("repository contains non-ASCII Git paths".into());
            }
            if path.len() > 4096 {
                return Err("Git path exceeds the watched path bound".into());
            }
            let folded = path.to_ascii_lowercase();
            for (position, _) in folded.match_indices('/') {
                let prefix = &folded[..position];
                if !directories.contains(prefix) {
                    bytes = bytes.saturating_add(prefix.len());
                    if bytes > 4_000_000 {
                        return Err("Git path inventory exceeds its memory bound".into());
                    }
                    directories.insert(prefix.to_owned());
                }
            }
            bytes = bytes.saturating_add(folded.len().saturating_mul(2));
            if bytes > 4_000_000 {
                return Err("Git path inventory exceeds its memory bound".into());
            }
            if names
                .insert(folded, path.to_owned())
                .is_some_and(|old| old != path)
            {
                return Err("repository contains case-colliding Git paths".into());
            }
            if names.len() > 32768 {
                return Err("Git index exceeds the watched inventory bound".into());
            }
        }
        let tracked = names.into_keys().collect();
        crate::watch_inventory::check(
            &self.repository,
            &self.key,
            &tracked,
            &directories,
            self.scan.untracked,
        )?;
        let mut options = StatusOptions::new();
        options
            .include_untracked(self.scan.untracked)
            .recurse_untracked_dirs(false)
            .include_ignored(false)
            .include_unmodified(false)
            .exclude_submodules(false)
            .renames_head_to_index(false)
            .renames_index_to_workdir(false)
            .include_unreadable(true)
            .include_unreadable_as_untracked(false)
            .no_refresh(false)
            .update_index(false);
        let statuses = self
            .repository
            .statuses(Some(&mut options))
            .map_err(describe)?;
        let mut changed = std::collections::HashSet::new();
        let mut changed_bytes = 0usize;
        for entry in statuses.iter() {
            let status = entry.status();
            if status.contains(Status::WT_UNREADABLE) {
                return Err("working-tree status contains an unreadable path".into());
            }
            if status != Status::CURRENT && status != Status::IGNORED {
                let path = entry.path().map_err(describe)?;
                if changed.len() >= 32768 {
                    return Err("working-tree change set exceeds its bound".into());
                }
                if !path.is_ascii() {
                    return Err("working tree has non-ASCII changed paths".into());
                }
                changed_bytes = changed_bytes.saturating_add(path.len());
                if path.len() > 4096 || changed_bytes > 4_000_000 {
                    return Err("working-tree change set exceeds its memory bound".into());
                }
                changed.insert(path.to_ascii_lowercase());
            }
        }
        if header(&self.repository)? != self.facts {
            return Err("repository HEAD or branch changed during the working-tree scan".into());
        }
        Ok(changed)
    }
    #[cfg(any(windows, target_os = "macos"))]
    pub(super) fn changed_file(&self, path: &Path) -> Result<bool, String> {
        let status = match self.repository.status_file(path) {
            Ok(status) => status,
            Err(error) if error.code() == ErrorCode::NotFound => return Ok(false),
            Err(error) => return Err(describe(error)),
        };
        if status.contains(Status::WT_UNREADABLE) {
            return Err("working-tree status contains an unreadable path".into());
        }
        let mut relevant = status & !Status::IGNORED;
        if !self.scan.untracked {
            relevant.remove(Status::WT_NEW);
        }
        Ok(relevant != Status::CURRENT)
    }
    pub(super) fn scan(self) -> Result<bool, ScanError> {
        let dirty = if let Some(head) = self.facts.head.as_deref() {
            match crate::fast_scan::try_scan(&self.repository, head, &self.scan)? {
                Some(dirty) => dirty,
                None => self.scan_libgit2()?,
            }
        } else {
            self.scan_libgit2()?
        };
        if header(&self.repository)? != self.facts {
            return Err(ScanError::Fallback(
                "repository HEAD or branch changed during the working-tree scan".into(),
            ));
        }
        Ok(dirty)
    }
    fn scan_libgit2(&self) -> Result<bool, String> {
        // With core.ignorecase=true on a case-sensitive filesystem, libgit2
        // folds case-only renames to clean while `git status` reports dirty.
        // Probe lowercase "head" (Git always writes "HEAD") to detect a case-sensitive filesystem.
        if self.scan.case_policy == crate::fast_scan::CasePolicy::Insensitive
            && std::fs::symlink_metadata(self.repository.path().join("head"))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(
                "core.ignorecase on a case-sensitive filesystem requires the command-line observer"
                    .into(),
            );
        }
        let mut options = StatusOptions::new();
        options
            .include_untracked(self.scan.untracked)
            // One untracked directory already proves dirtiness. Its contents
            // need not be retained to answer this boolean observation.
            .recurse_untracked_dirs(false)
            .include_ignored(false)
            .include_unmodified(false)
            .exclude_submodules(false)
            .renames_head_to_index(false)
            .renames_index_to_workdir(false)
            .include_unreadable(true)
            .include_unreadable_as_untracked(false)
            .no_refresh(false)
            .update_index(false);
        // This call can block. The interface waits only until its deadline and
        // retains single-flight ownership until the scan actually returns.
        let statuses = self
            .repository
            .statuses(Some(&mut options))
            .map_err(describe)?;
        for entry in statuses.iter() {
            let status = entry.status();
            if status.contains(Status::WT_UNREADABLE) {
                return Err("working-tree status contains an unreadable path".into());
            }
            if status != Status::CURRENT && status != Status::IGNORED {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// The working tree and index against `tree`. An index that is that tree
/// cannot differ from it, so then only the working tree is compared.
fn against<'a>(
    repository: &'a Repository,
    tree: &git2::Tree<'_>,
    options: &mut DiffOptions,
) -> Result<git2::Diff<'a>, git2::Error> {
    if let Some(index) = crate::fast_scan::TreeIndex::of(repository.path(), tree.id()) {
        let diff = repository.diff_index_to_workdir(None, Some(options))?;
        // Otherwise it was written meanwhile, and which one was read is unknown.
        if index.is_current(repository.path()) {
            return Ok(diff);
        }
    }
    repository.diff_tree_to_workdir_with_index(Some(tree), Some(options))
}

/// The working tree and index against `base`'s tree, untracked files
/// included, as paths relative to `root` (which may sit below the top).
pub(super) fn changed_paths(
    root: &Path,
    base: &str,
    max: usize,
) -> Result<crate::ChangedPaths, super::DiffError> {
    let prepared = Prepared::open(root).map_err(|reason| {
        if matches!(
            open_repository(root).err().map(|e| e.code()),
            Some(ErrorCode::NotFound)
        ) {
            super::DiffError::Fatal(reason)
        } else {
            super::DiffError::Fallback(reason)
        }
    })?;
    let repository = &prepared.repository;
    let tree = repository
        .revparse_single(base)
        .and_then(|object| object.peel_to_tree())
        .map_err(|error| {
            super::DiffError::Fatal(format!(
                "cannot read revision {base:?}: {}",
                describe(error)
            ))
        })?;
    let mut options = DiffOptions::new();
    options
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(false)
        .ignore_submodules(true)
        .context_lines(0)
        .interhunk_lines(0)
        .max_size(crate::diff::hunks::MAX_BYTES as i64);
    let diff = against(repository, &tree, &mut options)
        .map_err(|error| super::DiffError::Fallback(describe(error)))?;
    let root = root.canonicalize().map_err(|error| {
        super::DiffError::Fatal(format!("cannot identify the registered root: {error}"))
    })?;
    let below = root.strip_prefix(&prepared.key).map_err(|_| {
        super::DiffError::Fatal("the registered root is outside its Git working tree".to_owned())
    })?;
    let mut found = crate::ChangedPaths {
        paths: Vec::new(),
        more: false,
        hunks: crate::Hunks::new(),
        deleted: std::collections::BTreeMap::new(),
        added: std::collections::BTreeSet::new(),
    };
    let mut seen = std::collections::HashSet::new();
    for (at, delta) in diff.deltas().enumerate() {
        let Some(path) = delta.new_file().path().or_else(|| delta.old_file().path()) else {
            continue;
        };
        let Ok(inside) = path.strip_prefix(below) else {
            continue;
        };
        let Some(text) = inside.to_str() else {
            found.more = true;
            continue;
        };
        if found.paths.len() == max {
            found.more = true;
            break;
        }
        // A backslash is a separator only on Windows; elsewhere it is part
        // of the file's name.
        #[cfg(windows)]
        let text = text.replace('\\', "/");
        #[cfg(not(windows))]
        let text = text.to_owned();
        if seen.insert(text.clone()) {
            // A file whose lines cannot be read is changed as a whole.
            if matches!(delta.status(), git2::Delta::Added | git2::Delta::Untracked) {
                found.added.insert(text.clone());
            }
            if found.paths.len() < crate::diff::hunks::MAX_FILES {
                if delta.status() == git2::Delta::Deleted
                    && let Ok(Some(base)) = base_text(repository, &delta)
                {
                    found.deleted.insert(text.clone(), base);
                } else if let Ok(Some(hunks)) = file_hunks(repository, &diff, at, &delta) {
                    found.hunks.insert(text.clone(), hunks);
                }
            }
            found.paths.push(text);
        }
    }
    Ok(found)
}

/// The base side of one delta, when it is a file of bounded size.
fn base_text(
    repository: &Repository,
    delta: &git2::DiffDelta<'_>,
) -> Result<Option<Vec<u8>>, git2::Error> {
    let old = delta.old_file().id();
    if old.is_zero() {
        return Ok(None);
    }
    let base = repository.find_blob(old)?;
    Ok((base.size() <= crate::diff::hunks::MAX_BYTES).then(|| base.content().to_vec()))
}

/// The changed lines of one delta, when it modified a text file.
fn file_hunks(
    repository: &Repository,
    diff: &git2::Diff<'_>,
    at: usize,
    delta: &git2::DiffDelta<'_>,
) -> Result<Option<crate::FileHunks>, git2::Error> {
    if delta.status() != git2::Delta::Modified {
        return Ok(None);
    }
    let Some(base) = base_text(repository, delta)? else {
        return Ok(None);
    };
    let Some(patch) = git2::Patch::from_diff(diff, at)? else {
        return Ok(None);
    };
    let mut runs = crate::diff::hunks::Runs::default();
    for index in 0..patch.num_hunks() {
        let (hunk, _) = patch.hunk(index)?;
        let (old, new) = (
            (hunk.old_start(), hunk.old_lines()),
            (hunk.new_start(), hunk.new_lines()),
        );
        if !runs.add(old, new) {
            return Ok(None);
        }
    }
    Ok(runs.over(base))
}

#[cfg(any(windows, target_os = "macos"))]
pub(super) fn watch_environment() -> Result<PathBuf, String> {
    if std::env::vars_os().any(|(name, _)| {
        name.as_encoded_bytes()
            .get(..4)
            .is_some_and(|v| v.eq_ignore_ascii_case(b"GIT_"))
            || name
                .as_encoded_bytes()
                .eq_ignore_ascii_case(b"XDG_CONFIG_HOME")
    }) {
        return Err("Git environment overrides (GIT_* or XDG_CONFIG_HOME) are set".into());
    }
    let claim = se_proc::installation_claim_path().map_err(|e| e.to_string())?;
    let profile = claim
        .parent()
        .ok_or("native user profile has no directory")?;
    let expected = se_proc::canonicalize_path(profile).map_err(|e| e.to_string())?;
    for key in ["HOME", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(key) {
            let actual =
                se_proc::canonicalize_path(Path::new(&value)).map_err(|e| e.to_string())?;
            if actual != expected {
                return Err("Git user profile differs from the native account".into());
            }
        }
    }
    Ok(profile.to_owned())
}

#[cfg(any(windows, target_os = "macos"))]
fn status_config_key(name: &[u8]) -> bool {
    [
        b"core.filemode".as_slice(),
        b"core.symlinks",
        b"core.ignorecase",
        b"core.trustctime",
        b"core.checkstat",
        b"core.precomposeunicode",
        b"core.sparsecheckout",
        b"core.autocrlf",
        b"core.eol",
        b"core.safecrlf",
        b"core.excludesfile",
        b"core.attributesfile",
        b"core.untrackedcache",
        b"index.sparse",
        b"extensions.worktreeconfig",
        b"extensions.objectformat",
        b"status.showuntrackedfiles",
        b"status.submodulesummary",
        b"diff.ignoresubmodules",
    ]
    .iter()
    .any(|key| name.eq_ignore_ascii_case(key))
}

fn header(repository: &Repository) -> Result<Facts, String> {
    let (head, branch) = match repository.head() {
        Ok(reference) => {
            let head = reference
                .target()
                .ok_or("HEAD did not resolve to an object")?;
            let branch = reference
                .is_branch()
                .then(|| branch_name(reference.name_bytes()))
                .transpose()?;
            (Some(head.to_string()), branch)
        }
        Err(error) if error.code() == ErrorCode::UnbornBranch => {
            let reference = repository.find_reference("HEAD").map_err(describe)?;
            let name = reference
                .symbolic_target_bytes()
                .ok_or("unborn HEAD has no UTF-8 branch")?;
            (None, Some(branch_name(name)?))
        }
        Err(error) => return Err(describe(error)),
    };
    Ok(Facts {
        head,
        branch,
        dirty: None,
    })
}

fn branch_name(bytes: &[u8]) -> Result<String, String> {
    std::str::from_utf8(bytes)
        .map_err(|error| error.to_string())?
        .strip_prefix("refs/heads/")
        .map(str::to_owned)
        .ok_or_else(|| "invalid branch reference".into())
}

fn read_scan_config(config: &git2::Config) -> Result<crate::fast_scan::ScanConfig, String> {
    for name in [
        "core.sparseCheckout",
        "index.sparse",
        "extensions.worktreeConfig",
    ] {
        match config.get_bool(name) {
            Ok(true) => return Err(format!("{name} requires the command-line observer")),
            Ok(false) => {}
            Err(error) if error.code() == ErrorCode::NotFound => {}
            Err(error) => return Err(describe(error)),
        }
    }
    let untracked = match config.get_string("status.showUntrackedFiles") {
        Ok(value) => match value.as_str() {
            "no" => false,
            "normal" | "all" => true,
            _ => return Err("unsupported status.showUntrackedFiles value".into()),
        },
        Err(error) if error.code() == ErrorCode::NotFound => true,
        Err(error) => return Err(describe(error)),
    };
    #[cfg(unix)]
    let filemode = config_bool(config, "core.filemode", true)?;
    let trustctime = config_bool(config, "core.trustctime", true)?;
    let case_policy = if config_bool(
        config,
        "core.ignorecase",
        cfg!(any(windows, target_os = "macos")),
    )? {
        crate::fast_scan::CasePolicy::Insensitive
    } else {
        crate::fast_scan::CasePolicy::Sensitive
    };
    Ok(crate::fast_scan::ScanConfig {
        untracked,
        #[cfg(unix)]
        filemode,
        trustctime,
        case_policy,
    })
}

fn config_bool(config: &git2::Config, name: &str, default: bool) -> Result<bool, String> {
    match config.get_bool(name) {
        Ok(value) => Ok(value),
        Err(error) if error.code() == ErrorCode::NotFound => Ok(default),
        Err(error) => Err(describe(error)),
    }
}

pub(super) fn describe(error: git2::Error) -> String {
    error.message().to_owned()
}
