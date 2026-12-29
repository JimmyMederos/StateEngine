//! Watch each pathname edge, including the spelling of every trusted
//! ancestor link and the edges used to resolve its target.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{OsStr, OsString},
    path::PathBuf,
};

pub(super) type Names = BTreeMap<u32, BTreeSet<OsString>>;

pub(super) fn subscribe(source: &NativeSourceWatch, home: &Path) -> io::Result<Names> {
    let mut names = Names::new();
    let mut descriptors = BTreeMap::new();
    let mut parent = PathBuf::new();
    let mut pending: VecDeque<_> = home.iter().map(OsStr::to_owned).collect();
    // The last edge watches the key in the resolved home itself.
    pending.push_back(OsString::from("credential"));
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == "/" {
            parent = PathBuf::from("/");
            continue;
        }
        if part == ".." {
            parent.pop();
            continue;
        }
        if part == "." {
            continue;
        }
        let descriptor = match descriptors.get(&parent) {
            Some(id) => *id,
            None => {
                let root = NativeSourceRoot::open(&parent)?;
                let id = source
                    .subscribe(&root, "")?
                    .ok_or_else(|| io::Error::other("home ancestor disappeared"))?
                    .descriptor;
                descriptors.insert(parent.clone(), id);
                id
            }
        };
        names.entry(descriptor).or_default().insert(part.clone());
        if pending.is_empty() {
            break;
        }
        let path = parent.join(part);
        if path.symlink_metadata()?.is_symlink() {
            links += 1;
            if links > 40 {
                return Err(io::Error::other("home ancestor link limit"));
            }
            let target = path.read_link()?;
            for component in target.iter().rev() {
                pending.push_front(component.to_owned());
            }
        } else {
            parent = path;
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink, time::Duration};

    #[test]
    fn retargeting_a_link_above_the_immediate_parent_wakes_the_watch()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = crate::test_directory::private_directory()?;
        for target in ["original", "replacement"] {
            fs::create_dir_all(root.join(target).join("inner/state"))?;
        }
        symlink("original", root.join("alias"))?;
        symlink("alias", root.join("second"))?;
        let home = root.join("second/inner/state");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut watch = {
            let _entered = rt.enter();
            Watch::arm(&home)?.ok_or("watch unavailable")?
        };
        symlink("replacement", root.join("new"))?;
        fs::rename(root.join("new"), root.join("alias"))?;
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), watch.changed()).await
        })??;
        rt.block_on(watch.close(rt.handle()))?;
        fs::remove_file(root.join("second"))?;
        fs::remove_file(root.join("alias"))?;
        Ok(())
    }
}
