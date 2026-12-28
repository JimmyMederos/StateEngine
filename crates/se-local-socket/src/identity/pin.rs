//! The socket directory observed before retirement, kept across asynchronous
//! liveness checks. A missing socket never transfers custody of its parent.
use super::{ObjectId, Removal, replaced};
use std::{
    io,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use se_native_path::dir_ops::{DeleteChildError, DirHandle, DirOpError, NodeId};

pub struct DirectoryPin {
    path: PathBuf,
    id: ObjectId,
    #[cfg(unix)]
    outer: DirHandle,
    #[cfg(unix)]
    directory: DirHandle,
    #[cfg(unix)]
    node: NodeId,
    #[cfg(windows)]
    _held: std::fs::File,
}

impl DirectoryPin {
    pub fn open(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let outer = DirHandle::open_root(&path.parent().ok_or_else(replaced)?.canonicalize()?)
                .map_err(open_error)?;
            let directory = outer
                .open_child_dir(path.file_name().ok_or_else(replaced)?)
                .map_err(open_error)?;
            let (node, _) = directory.stat_self()?;
            Ok(Self {
                path: path.to_owned(),
                id: ObjectId::unix(node.dev, node.ino),
                outer,
                directory,
                node,
            })
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
            let held = super::windows::open(path, FILE_READ_ATTRIBUTES)?;
            let id = super::windows::identify(&held, super::Kind::Directory)?;
            Ok(Self {
                path: path.to_owned(),
                id,
                _held: held,
            })
        }
    }

    #[cfg(unix)]
    pub fn unix_identity(&self) -> (u64, u64) {
        (self.node.dev, self.node.ino)
    }

    pub fn identity(&self) -> ObjectId {
        self.id
    }

    pub fn check(&self) -> io::Result<()> {
        if ObjectId::directory(&self.path)? != self.id {
            return Err(replaced());
        }
        Ok(())
    }

    pub fn remove_socket(
        &self,
        path: &Path,
        expected: ObjectId,
        allowed: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Removal> {
        if path.parent() != Some(self.path.as_path()) {
            return Err(replaced());
        }
        self.check()?;
        #[cfg(unix)]
        {
            let name = path.file_name().ok_or_else(replaced)?;
            let entry = match self.directory.inspect_child(name) {
                Ok(entry) => entry,
                Err(DirOpError::NotFound) => return Ok(Removal::Absent),
                Err(e) => return Err(open_error(e)),
            };
            if ObjectId::unix(entry.id.dev, entry.id.ino) != expected
                || ObjectId::local_socket(path)? != expected
            {
                return Err(replaced());
            }
            allowed()?;
            deletion(self.directory.unlink_child_file(name, Some(entry.id)))
        }
        #[cfg(windows)]
        expected.remove_local_socket_if(path, allowed)
    }

    pub fn remove_empty(self) -> io::Result<Removal> {
        self.check()?;
        #[cfg(unix)]
        {
            let name = self.path.file_name().ok_or_else(replaced)?;
            deletion(self.outer.remove_child_dir(name, Some(self.node)))
        }
        #[cfg(windows)]
        self.id.remove_directory(&self.path)
    }
}

#[cfg(unix)]
impl ObjectId {
    pub fn unix(device: u64, inode: u64) -> Self {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&device.to_be_bytes());
        bytes[16..24].copy_from_slice(&inode.to_be_bytes());
        Self(bytes)
    }
}

#[cfg(unix)]
fn open_error(e: DirOpError) -> io::Error {
    match e {
        DirOpError::NotFound => io::ErrorKind::NotFound.into(),
        DirOpError::Io(error) => error,
        DirOpError::Link(_) | DirOpError::NotDir => replaced(),
    }
}

#[cfg(unix)]
fn deletion(result: Result<(), DeleteChildError>) -> io::Result<Removal> {
    match result {
        Ok(()) => Ok(Removal::Removed),
        Err(DeleteChildError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(Removal::Absent),
        Err(DeleteChildError::Io(e) | DeleteChildError::ClearReadonlyFailed(e)) => Err(e),
        Err(DeleteChildError::Link(_) | DeleteChildError::IdentityMismatch) => Err(replaced()),
    }
}
