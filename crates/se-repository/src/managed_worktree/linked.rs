//! Worktrees someone made with `git worktree add`: the checkout a folder
//! inside one stands for, and whether a project's repository lists it.
use super::*;

/// The top folder of the linked worktree `folder` is inside, and the main
/// checkout of its repository, by what the worktree's own files say.
pub fn linked(folder: &Path) -> Option<(PathBuf, PathBuf)> {
    let found = open_repository(folder).ok()?;
    let common = found.commondir();
    if !found.is_worktree() || common.file_name() != Some(OsStr::new(".git")) {
        return None;
    }
    Some((real(found.workdir()?).ok()?, real(common.parent()?).ok()?))
}

/// How closely the registered `root` holds `folder`; of several roots the
/// highest is meant. A `linked` worktree stands for its main checkout, unless
/// it, or a folder in it, is registered itself.
pub fn nearness(root: &Path, folder: &Path, linked: Option<&(PathBuf, PathBuf)>) -> Option<usize> {
    let depth = |path: &Path| 2 * path.components().count();
    let inside = folder.starts_with(root).then(|| depth(root) + 1);
    let stands_for = linked.filter(|(_, main)| main == root);
    inside.max(stands_for.map(|(top, _)| depth(top)))
}

/// The worktree whose top folder is `top`, when the repository at `root`
/// lists it. The repository decides: a folder's own claim is not enough.
pub fn linked_at(root: &Path, top: &Path) -> Result<Option<ManagedWorktree>, String> {
    let Ok(repository) = open_top(root) else {
        return Ok(None);
    };
    let names = repository.worktrees().map_err(describe)?;
    let at_top = |name: &&str| {
        let listed = repository.find_worktree(name);
        listed.is_ok_and(|listed| real(listed.path()).is_ok_and(|path| path == top))
    };
    let Some(name) = names.iter().flatten().flatten().find(at_top) else {
        return Ok(None);
    };
    let Some(worktree) = open_linked(&repository, top, name)? else {
        return Ok(None);
    };
    let commit = |at: &Repository| Ok::<Oid, git2::Error>(at.head()?.peel_to_commit()?.id());
    let tip = commit(&worktree).map_err(describe)?;
    let base = commit(&repository).and_then(|main| repository.merge_base(main, tip));
    Ok(Some(ManagedWorktree {
        root: root.to_owned(),
        path: top.to_owned(),
        branch: name.to_owned(),
        base: base.unwrap_or(tip).to_string(),
    }))
}
