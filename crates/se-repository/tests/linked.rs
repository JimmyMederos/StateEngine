//! Worktrees made with `git worktree add`: which registered folder one stands
//! for, and that only the project's own repository vouches for one.
use se_repository::{linked, linked_at, nearness};
use std::{error::Error, fs, path::Path, process::Command};

type Case<T> = Result<T, Box<dyn Error>>;

fn git(at: &Path, args: &[&str]) -> Case<String> {
    let identity = ["-c", "user.name=Test", "-c", "user.email=t@example.invalid"];
    let done = Command::new("git")
        .arg("-C")
        .arg(at)
        .args(identity)
        .args(args)
        .output()?;
    if !done.status.success() {
        return Err(String::from_utf8_lossy(&done.stderr).into());
    }
    Ok(String::from_utf8(done.stdout)?.trim().to_owned())
}

#[test]
fn a_linked_worktree_is_vouched_for_by_its_own_repository() -> Case<()> {
    let home = std::env::temp_dir().join(format!("se-linked-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    for repo in ["all/main", "other"] {
        fs::create_dir_all(home.join(repo).join("src"))?;
        git(&home.join(repo), &["init", "-q", "-b", "main"])?;
        git(
            &home.join(repo),
            &["commit", "-q", "--allow-empty", "-m", "one"],
        )?;
    }
    let home = se_proc::canonicalize_path(&home)?;
    let (all, main, other) = (home.join("all"), home.join("all/main"), home.join("other"));
    let tree = all.join("tree");
    git(&main, &["worktree", "add", "-q", "-b", "side", "../tree"])?;
    let base = git(&main, &["rev-parse", "HEAD"])?;
    git(&tree, &["commit", "-q", "--allow-empty", "-m", "two"])?;
    git(&main, &["commit", "-q", "--allow-empty", "-m", "three"])?;
    fs::create_dir_all(tree.join("deep"))?;

    let found = linked_at(&main, &tree)?.ok_or("the project's own worktree")?;
    assert_eq!(
        (found.path, found.base),
        (tree.clone(), base),
        "where it branched off"
    );
    assert!(linked_at(&other, &tree)?.is_none(), "another project's");
    assert!(linked_at(&main, &main)?.is_none(), "the checkout itself");
    assert!(
        linked_at(&main, &tree.join("deep"))?.is_none(),
        "not its top"
    );
    let forged = home.join("forged");
    fs::create_dir_all(&forged)?;
    fs::copy(tree.join(".git"), forged.join(".git"))?;
    assert!(
        !matches!(linked_at(&main, &forged), Ok(Some(_))),
        "only its own claim"
    );

    // It stands for its checkout, also inside another registered folder,
    // unless it is registered itself.
    let folder = tree.join("deep");
    let seen = linked(&folder);
    let near = |root: &Path| nearness(root, &folder, seen.as_ref());
    assert!(near(&main) > near(&all) && near(&all).is_some());
    assert!(near(&tree) > near(&main));
    assert_eq!(near(&other), None);
    assert!(linked(&main).is_none() && linked(&home).is_none());
    fs::remove_dir_all(home)?;
    Ok(())
}
