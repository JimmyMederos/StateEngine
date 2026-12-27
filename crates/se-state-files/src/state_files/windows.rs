use super::*;
#[path = "effects/windows.rs"]
pub mod effects;
use std::{
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::Component,
    ptr,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    Storage::FileSystem::*,
    System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
};

pub(crate) mod metadata;
mod relative;
mod security;
use security::{Layout, descriptor};
fn validate_component(value: &std::ffi::OsStr, path: &Path) -> Result<()> {
    let units: Vec<_> = value.encode_wide().collect();
    if units
        .iter()
        .any(|unit| matches!(*unit, 0 | 0x2f | 0x5c | 0x3a))
        || units
            .last()
            .is_some_and(|unit| matches!(*unit, 0x2e | 0x20))
    {
        return Err(unsafe_path("ambiguous native path component", path));
    }
    Ok(())
}

/// One bounded literal name beneath a held directory: never a path or alias.
fn literal_leaf(leaf: &std::ffi::OsStr, path: &Path) -> Result<Vec<u16>> {
    validate_component(leaf, path)?;
    let units: Vec<u16> = leaf.encode_wide().collect();
    if units.is_empty() || units.len() > u16::MAX as usize / 2 {
        return Err(unsafe_path(
            "one bounded literal native name required",
            path,
        ));
    }
    Ok(units)
}

pub fn wide(path: &Path) -> Result<Vec<u16>> {
    encode_path(path).map(|(_, value)| value)
}

fn encode_path(path: &Path) -> Result<(u8, Vec<u16>)> {
    use std::path::Prefix;
    let mut components = path.components();
    let disk = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(disk) | Prefix::VerbatimDisk(disk) => disk,
            _ => {
                return Err(unsafe_path(
                    "local drive path required; UNC and device paths are unsupported",
                    path,
                ));
            }
        },
        _ => return Err(unsafe_path("absolute local drive path required", path)),
    };
    if components.next() != Some(Component::RootDir) {
        return Err(unsafe_path("absolute local drive path required", path));
    }

    // Only the separators recognized by Path are separators in the native
    // name. In a verbatim path a forward slash inside a component is refused.
    let mut value: Vec<u16> = "\\\\?\\".encode_utf16().collect();
    value.extend([u16::from(disk), u16::from(b':'), u16::from(b'\\')]);
    for (index, component) in components.enumerate() {
        let Component::Normal(name) = component else {
            return Err(unsafe_path("normalized native path required", path));
        };
        validate_component(name, path)?;
        if index != 0 {
            value.push(u16::from(b'\\'));
        }
        value.extend(name.encode_wide());
        if value.len() >= 32767 {
            return Err(unsafe_path("bounded native path required", path));
        }
    }
    value.push(0);
    Ok((disk, value))
}

fn require_local_volume(path: &Path) -> Result<()> {
    let (disk, _) = encode_path(path)?;
    let root = [u16::from(disk), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: a drive letter from a validated prefix and a terminated root.
    let drive_type = unsafe { GetDriveTypeW(root.as_ptr()) };
    if !matches!(drive_type, DRIVE_FIXED | DRIVE_REMOVABLE) {
        return Err(unsafe_path(
            "use an available local fixed or removable drive",
            path,
        ));
    }
    Ok(())
}

fn last(operation: &'static str, path: &Path) -> StateFileError {
    io_error(operation, path, io::Error::last_os_error())
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Identity {
    volume: u64,
    index: [u8; 16],
}
fn metadata(file: &File, path: &Path, directory: bool, check_security: bool) -> Result<Identity> {
    let info = se_native_path::windows::file::file_information(file)
        .map_err(|e| io_error("read pinned native file identity", path, e))?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        // SAFETY: immutable query of this retained native handle.
        || unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
    {
        return Err(unsafe_path(
            "native regular file/directory without reparse point required",
            path,
        ));
    }
    if !directory && info.nNumberOfLinks == 0 {
        return Err(unlinked("state file was removed", path));
    }
    if !directory && info.nNumberOfLinks != 1 {
        return Err(unsafe_path("state file has external hard links", path));
    }
    if check_security {
        security::verify(file, path, !directory)?;
    }
    let id = se_native_path::windows::file::file_id(file)
        .map_err(|e| io_error("read 128-bit native file identity", path, e))?;
    Ok(Identity {
        volume: id.volume,
        index: id.index,
    })
}
fn metadata_for(file: &File, path: &Path, directory: bool, layout: Layout) -> Result<Identity> {
    let identity = metadata(file, path, directory, false);
    // A removed file is reported as one only if nothing else is wrong with it.
    let flawed = identity.as_ref().is_err_and(|e| !e.is_unlinked());
    if !flawed {
        security::verify_for(file, path, !directory, layout)?;
    }
    identity
}
fn open(path: &Path, directory: bool, create: bool, write: bool) -> Result<File> {
    open_access(path, directory, create, write, 0)
}
fn open_access(
    path: &Path,
    directory: bool,
    create: bool,
    write: bool,
    extra_access: u32,
) -> Result<File> {
    open_with_layout(path, directory, create, write, extra_access, Layout::State)
}
fn open_with_layout(
    path: &Path,
    directory: bool,
    create: bool,
    write: bool,
    extra_access: u32,
    layout: Layout,
) -> Result<File> {
    let data = wide(path)?;
    let descriptor = if create {
        Some(security::descriptor_for(path, directory, layout)?)
    } else {
        None
    };
    let attributes = descriptor.as_ref().map(|s| SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: s.as_ptr(),
        bInheritHandle: 0,
    });
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
    // Directory pins deny delete sharing for their entire lifetime. File pins
    // permit our own no-replace rename while retaining the original object.
    let share = FILE_SHARE_READ
        | if directory || !create {
            FILE_SHARE_WRITE
        } else {
            0
        }
        | if directory { 0 } else { FILE_SHARE_DELETE };
    // SAFETY: retained UTF-16 path and optional descriptor outlive this native open.
    let raw = unsafe {
        CreateFileW(
            data.as_ptr(),
            GENERIC_READ | READ_CONTROL | if write { GENERIC_WRITE } else { 0 } | extra_access,
            share,
            attributes.as_ref().map_or(ptr::null(), |a| a as *const _),
            if create { CREATE_NEW } else { OPEN_EXISTING },
            flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(last("open protected native file", path));
    }
    // SAFETY: successful native allocation transfers exactly one owned handle.
    Ok(unsafe { File::from_raw_handle(raw) })
}
fn walk(path: &Path, create: bool, private_from: Option<&Path>) -> Result<File> {
    walk_for(path, create, private_from, Layout::State)
}
fn walk_for(
    path: &Path,
    create: bool,
    private_from: Option<&Path>,
    layout: Layout,
) -> Result<File> {
    walk_with_ancestry(path, create, private_from, layout).map(|(file, _)| file)
}
fn walk_with_ancestry(
    path: &Path,
    create: bool,
    private_from: Option<&Path>,
    layout: Layout,
) -> Result<(File, bool)> {
    walk_with_parent(path, create, private_from, layout, false, false)
        .map(|(file, ordinary, _)| (file, ordinary))
}
fn walk_with_parent(
    path: &Path,
    create: bool,
    private_from: Option<&Path>,
    layout: Layout,
    retain_parent: bool,
    adopt_empty: bool,
) -> Result<(File, bool, Option<File>)> {
    require_local_volume(path)?;
    let mut prefix = PathBuf::new();
    let mut last_file = None;
    let mut root_parent = None;
    let mut reparse_pins = Vec::new();
    // Admission follows the original component positions even if a junction
    // resolves to a path with a different number of ancestors.
    let private_depth = private_from
        .filter(|root| path.starts_with(root))
        .map_or(usize::MAX, |root| root.components().count());
    let components = path.components();
    let final_depth = components.clone().count();
    for (index, component) in components.enumerate() {
        let depth = index + 1;
        let at_root = depth == final_depth;
        match component {
            Component::Prefix(p) => {
                prefix.push(p.as_os_str());
                continue;
            }
            Component::RootDir => prefix.push(component.as_os_str()),
            Component::Normal(n) => {
                prefix.push(n);
                if create {
                    let parent_path = prefix
                        .parent()
                        .ok_or_else(|| unsafe_path("directory parent missing", &prefix))?;
                    let sd = descriptor(&prefix, true)?;
                    let sa = SECURITY_ATTRIBUTES {
                        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                        lpSecurityDescriptor: sd.as_ptr(),
                        bInheritHandle: 0,
                    };
                    // SAFETY: valid descriptor and terminated native path outlive creation.
                    let created = unsafe { CreateDirectoryW(wide(&prefix)?.as_ptr(), &sa) };
                    if created == 0 {
                        // SAFETY: reads this thread's immediately preceding native error.
                        if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
                            return Err(last("create protected directory", &prefix));
                        }
                    } else {
                        let parent = open(parent_path, true, false, true)?;
                        metadata(&parent, parent_path, true, false)?;
                        parent
                            .sync_all()
                            .map_err(|e| io_error("flush new directory parent", parent_path, e))?;
                    }
                }
            }
            _ => return Err(unsafe_path("normalized state directory required", path)),
        }
        // Ancestors need query/traverse only. The final private root and every
        // descendant receive full protection checks, never an inherited-DACL guess.
        let file = if at_root || depth >= private_depth {
            if create && at_root && adopt_empty {
                security::open_or_protect_empty_root(&prefix, layout)?
            } else {
                let file = open(&prefix, true, false, true)?;
                metadata_for(&file, &prefix, true, layout)?;
                file
            }
        } else {
            let data = wide(&prefix)?;
            let observed = open_walk_ancestor(&prefix, &data, AncestorOpen::Inspect)?;
            let info = ancestor_information(&observed, &prefix)?;
            let file = if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                let pin = open_walk_ancestor(&prefix, &data, AncestorOpen::PinLink)?;
                let pinned = ancestor_information(&pin, &prefix)?;
                if pinned.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                    || pinned.dwVolumeSerialNumber != info.dwVolumeSerialNumber
                    || pinned.nFileIndexHigh != info.nFileIndexHigh
                    || pinned.nFileIndexLow != info.nFileIndexLow
                {
                    return Err(super::effects::changed(
                        "reparse ancestor changed before follow",
                        &prefix,
                    ));
                }
                security::verify_system_ancestor(&pin, &prefix)?;
                let target = open_walk_ancestor(&prefix, &data, AncestorOpen::FollowLink)?;
                let resolved = final_local_path(&target, &prefix)?;
                security::verify_resolved_ancestor_owner(&target, &resolved)?;
                reparse_pins.push(pin);
                prefix = resolved;
                target
            } else {
                observed
            };
            metadata(&file, &prefix, true, false)?;
            file
        };
        if retain_parent && at_root {
            root_parent = last_file.take();
        }
        last_file = Some(file);
    }
    last_file
        .map(|file| (file, reparse_pins.is_empty(), root_parent))
        .ok_or_else(|| unsafe_path("state directory missing", path))
}
pub(crate) use security::is_empty_unprotected_user_home;

enum AncestorOpen {
    Inspect,
    PinLink,
    FollowLink,
}

fn open_walk_ancestor(path: &Path, name: &[u16], how: AncestorOpen) -> Result<File> {
    let shared = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let (access, share, flags, operation) = match how {
        AncestorOpen::Inspect => (
            0,
            shared,
            FILE_FLAG_OPEN_REPARSE_POINT,
            "open native ancestor",
        ),
        AncestorOpen::PinLink => (
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ,
            FILE_FLAG_OPEN_REPARSE_POINT,
            "pin reparse ancestor",
        ),
        AncestorOpen::FollowLink => (0, shared, 0, "open trusted reparse target"),
    };
    // SAFETY: the caller retains the validated NUL-terminated native name.
    // Only FollowLink omits OPEN_REPARSE_POINT, under a verified link pin.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            access | FILE_READ_ATTRIBUTES | READ_CONTROL,
            share,
            ptr::null(),
            OPEN_EXISTING,
            flags | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(last(operation, path));
    }
    // SAFETY: successful open transfers a single owned native handle.
    Ok(unsafe { File::from_raw_handle(raw) })
}

fn ancestor_information(file: &File, path: &Path) -> Result<BY_HANDLE_FILE_INFORMATION> {
    se_native_path::windows::file::file_information(file)
        .map_err(|error| io_error("read native ancestor", path, error))
}

pub(super) fn create_directories(path: &Path) -> Result<()> {
    let file = walk(path, true, None)?;
    file.sync_all()
        .map_err(|e| io_error("flush created state directory", path, e))
}
pub(super) fn create_directories_adopting_empty(path: &Path) -> Result<()> {
    let (file, _, _) = walk_with_parent(path, true, None, Layout::State, false, true)?;
    file.sync_all()
        .map_err(|e| io_error("flush created state directory", path, e))
}
fn final_local_path(file: &File, path: &Path) -> Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    // SAFETY: retained directory handle, writable UTF-16 buffer and explicit
    // capacity. Resolve once from the pinned object, not a caller pathname.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if length == 0 {
        return Err(last("resolve held state directory", path));
    }
    if length as usize >= buffer.len() {
        return Err(unsafe_path(
            "resolved state directory exceeds native path capacity",
            path,
        ));
    }
    let resolved_root = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length as usize]));
    require_local_volume(&resolved_root)?;
    Ok(resolved_root)
}

pub(super) struct Directory {
    file: File,
    identity: Identity,
    resolved_root: PathBuf,
    layout: Layout,
    retained: Option<RetainedParent>,
}
impl Directory {
    pub fn identity(&self, file: &File, path: &Path) -> Result<Identity> {
        metadata_for(file, path, false, self.layout)
    }
    pub fn available_bytes(&self, path: &Path) -> Result<u64> {
        let root = wide(&self.resolved_root)?;
        let mut available = 0;
        // SAFETY: the NUL-terminated retained directory name and writable u64
        // remain live; root identity is checked on both sides by the caller.
        if unsafe {
            GetDiskFreeSpaceExW(
                root.as_ptr(),
                &mut available,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(last("measure available volume space", path));
        }
        Ok(available)
    }
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_layout(path, Layout::State)
    }
    pub fn open_profile(path: &Path) -> Result<Self> {
        Self::open_with_layout(path, Layout::UserPrivate)
    }
    fn open_with_layout(path: &Path, layout: Layout) -> Result<Self> {
        Self::open_for(path, layout, false)
    }
    pub fn open_retained(path: &Path) -> Result<Self> {
        Self::open_for(path, Layout::State, true)
    }
    fn open_for(path: &Path, layout: Layout, retain: bool) -> Result<Self> {
        let (file, _, parent) = walk_with_parent(path, false, None, layout, retain, false)?;
        let identity = metadata_for(&file, path, true, layout)?;
        let resolved_root = final_local_path(&file, path)?;
        Ok(Self {
            file,
            identity,
            resolved_root,
            layout,
            retained: parent.map(RetainedParent::new),
        })
    }
    pub fn is_retained(&self) -> bool {
        self.retained.is_some()
    }
    pub fn verify_root(&self, file: &File, path: &Path) -> Result<()> {
        self.same_metadata_root(file, path)
    }
    pub fn check_name(&self, path: &Path) -> Result<()> {
        let Some(retained) = &self.retained else {
            return self.same_metadata_root(&walk_for(path, false, None, self.layout)?, path);
        };
        let leaf = path
            .file_name()
            .ok_or_else(|| unsafe_path("state root name missing", path))?;
        match retained.fresh(|parent| relative::open(parent, leaf, path, true)) {
            Some(Ok(found)) => return self.same_metadata_root(&found, path),
            Some(Err(error)) if !relative::retry_by_name(&error) => return Err(error),
            _ => (),
        }
        let (found, _, parent) = walk_with_parent(path, false, None, self.layout, true, false)?;
        self.same_metadata_root(&found, path)?;
        if let Some(parent) = parent {
            retained.refresh(parent);
        }
        Ok(())
    }
    fn absolute(&self, path: &Path, root: &Path) -> Result<PathBuf> {
        // A relative Path loses the verbatim prefix and its separator rules.
        encode_path(path)?;
        let relative = path
            .strip_prefix(root)
            .map_err(|_| unsafe_path("path outside held root", path))?;
        let mut absolute = self.resolved_root.clone();
        for component in relative.components() {
            let Component::Normal(name) = component else {
                return Err(unsafe_path("normalized relative state path required", path));
            };
            absolute.push(name);
        }
        Ok(absolute)
    }
    /// The protected directory at `path`: the held root handle itself, or a
    /// descendant walked privately from the resolved held root.
    pub(in crate::state_files) fn held(&self, path: &Path, root: &Path) -> Result<File> {
        let file = if path == root {
            self.file
                .try_clone()
                .map_err(|e| io_error("duplicate held state directory", path, e))?
        } else {
            walk_for(
                &self.absolute(path, root)?,
                false,
                Some(&self.resolved_root),
                self.layout,
            )?
        };
        metadata_for(&file, path, true, self.layout)?;
        Ok(file)
    }
    fn parent(&self, path: &Path, root: &Path) -> Result<File> {
        let path = self.absolute(path, root)?;
        walk_for(
            path.parent()
                .ok_or_else(|| unsafe_path("file parent missing", &path))?,
            false,
            Some(&self.resolved_root),
            self.layout,
        )
    }
    pub fn prepare_directory(&self, path: &Path, root: &Path) -> Result<()> {
        self.prepare_directory_impl(path, root, false)
    }
    pub fn prepare_new_directory(&self, path: &Path, root: &Path) -> Result<()> {
        self.prepare_directory_impl(path, root, true)
    }
    fn prepare_directory_impl(&self, path: &Path, root: &Path, exclusive: bool) -> Result<()> {
        let parent = self.parent(path, root)?;
        let absolute = self.absolute(path, root)?;
        let descriptor = security::descriptor_for(path, true, self.layout)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: resolved held-root descendant, retained parent and descriptor;
        // this creates one leaf only and never changes an existing directory.
        if unsafe { CreateDirectoryW(wide(&absolute)?.as_ptr(), &attributes) } == 0 {
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(last("create protected child directory", path));
            }
            if exclusive {
                return Err(failure(
                    StateFileErrorCode::AlreadyExists,
                    "fresh directory already exists; preserve it",
                    path,
                ));
            }
        }
        let file = open(&absolute, true, false, true)?;
        let before = metadata_for(&file, path, true, self.layout)?;
        file.sync_all()
            .map_err(|e| io_error("flush protected child directory", path, e))?;
        parent
            .sync_all()
            .map_err(|e| io_error("flush protected child parent", path, e))?;
        let outside = open(&absolute, true, false, true)?;
        if metadata_for(&outside, path, true, self.layout)? != before {
            return Err(failure(
                StateFileErrorCode::SourceChanged,
                "prepared directory changed on readback",
                path,
            ));
        }
        Ok(())
    }
    pub fn create_staging_at(&self, path: &Path, root: &Path) -> Result<File> {
        let parent = self.parent(path, root)?;
        let file = open_with_layout(
            &self.absolute(path, root)?,
            false,
            true,
            true,
            0,
            self.layout,
        )?;
        metadata_for(&file, path, false, self.layout)?;
        parent
            .sync_all()
            .map_err(|e| io_error("flush staging parent", path, e))?;
        Ok(file)
    }
    pub fn retire_empty_staging(&self, path: &Path, file: &File, root: &Path) -> Result<()> {
        let parent = self.parent(path, root)?;
        let physical = self.absolute(path, root)?;
        let held = metadata_for(file, path, false, self.layout)?;
        // Use a separate native open, never DuplicateHandle: POSIX disposition
        // unlinks the name when its deletion handle closes. The original
        // writable file must survive that close for anonymous staging.
        let retiring =
            open_access(&physical, false, false, false, DELETE).map_err(|mut error| {
                error.operation = "open empty staging deletion handle";
                error
            })?;
        if metadata_for(&retiring, path, false, self.layout)? != held {
            return Err(unsafe_path("empty staging name changed", path));
        }
        // Both opens share deletion; the original CREATE_NEW handle still
        // denies competing writes. This handle requests no write access.
        let info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        };
        // SAFETY: independently opened DELETE-capable staging handle and exact layout.
        if unsafe {
            SetFileInformationByHandle(
                retiring.as_raw_handle(),
                FileDispositionInfoEx,
                (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
                size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        } == 0
        {
            return Err(last("retire exact empty staging handle", path));
        }
        drop(retiring);
        parent
            .sync_all()
            .map_err(|e| io_error("flush anonymous staging parent", path, e))?;
        match open(&physical, false, false, false) {
            Err(error)
                if error
                    .source
                    .as_ref()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(())
            }
            Err(mut error) => {
                error.operation = "witness empty staging name absence";
                Err(error)
            }
            Ok(_) => Err(unsafe_path("retired staging name remains present", path)),
        }
    }
    pub fn open_for_publication(&self, path: &Path, root: &Path) -> Result<File> {
        let _parent = self.parent(path, root)?;
        let file = open(&self.absolute(path, root)?, false, false, true)?;
        metadata_for(&file, path, false, self.layout)?;
        Ok(file)
    }
    pub fn readback(&self, path: &Path, root: &Path) -> Result<Option<File>> {
        if self.retained.is_some() && path.parent() == Some(root) {
            match self.readback_relative(path) {
                Ok(result) => return Ok(result),
                Err(error) if relative::retry_by_name(&error) => (),
                Err(error) => return Err(error),
            }
        }
        let _parent = match self.parent(path, root) {
            Ok(v) => v,
            Err(e)
                if e.source
                    .as_ref()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let file = match open(&self.absolute(path, root)?, false, false, false) {
            Ok(file) => file,
            Err(e)
                if e.source
                    .as_ref()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        metadata_for(&file, path, false, self.layout)?;
        Ok(Some(file))
    }
    pub fn publish(
        &self,
        staged: &Path,
        destination: &Path,
        root: &Path,
        source: &File,
    ) -> Result<()> {
        let from = self.parent(staged, root)?;
        let to = self.parent(destination, root)?;
        // SAFETY: terminated native paths and no replacement/copy flags.
        // No REPLACE_EXISTING or COPY_ALLOWED: an existing destination is never
        // overwritten, and a different volume cannot turn rename into a copy.
        if unsafe {
            MoveFileExW(
                wide(&self.absolute(staged, root)?)?.as_ptr(),
                wide(&self.absolute(destination, root)?)?.as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(last("no-replace write-through publication", destination));
        }
        source
            .sync_all()
            .map_err(|e| io_error("flush published file metadata", destination, e))?;
        to.sync_all()
            .map_err(|e| io_error("flush publication directory", destination, e))?;
        from.sync_all()
            .map_err(|e| io_error("flush staging directory after rename", staged, e))?;
        Ok(())
    }
}

pub(super) fn random(path: &Path) -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    crate::fill_entropy(&mut bytes)
        .map_err(|e| io_error("native staging entropy", path, io::Error::other(e)))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_io_and_path_components_agree_on_separators() -> Result<()> {
        let expected: Vec<_> = r"\\?\C:\state\child"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        assert_eq!(wide(Path::new(r"C:/state\child"))?, expected);
        assert_eq!(wide(Path::new(r"\\?\C:\state\child"))?, expected);
        for name in [r"\\?\C:\state/child", r"\\?\C:\state\child/"] {
            assert!(wide(Path::new(name)).is_err());
            assert!(walk(Path::new(name), false, None).is_err());
        }
        Ok(())
    }

    #[test]
    fn directory_open_refuses_both_unc_forms_before_native_io() {
        for name in [r"\\127.0.0.1\share\state", r"\\?\UNC\127.0.0.1\share\state"] {
            let result = Directory::open(Path::new(name));
            assert!(
                matches!(result, Err(error) if error.code == StateFileErrorCode::LocationUnsafe)
            );
        }
    }

    #[test]
    fn ancestor_security_allows_foreign_reads_but_refuses_foreign_writes() -> Result<()> {
        let temp = std::env::temp_dir();
        let sid = security::current_owner_sid(&temp)?;
        for (permission, valid) in [("GR", true), ("GW", false)] {
            let name = se_types::hex_lower(&random(&temp)?);
            let path = temp.join(format!("se-state-dacl-{name}"));
            let acl = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;BA)(A;;{permission};;;WD)");
            let descriptor = security::descriptor_from_sddl(&acl, &path)?;
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.as_ptr(),
                bInheritHandle: 0,
            };
            let data = wide(&path)?;
            // SAFETY: terminated name and live descriptor. CREATE_NEW owns a
            // throwaway file, removed by the OS on close of this test handle.
            let raw = unsafe {
                CreateFileW(
                    data.as_ptr(),
                    READ_CONTROL | DELETE,
                    0,
                    &attributes,
                    CREATE_NEW,
                    FILE_FLAG_DELETE_ON_CLOSE,
                    ptr::null_mut(),
                )
            };
            if raw == INVALID_HANDLE_VALUE || raw.is_null() {
                return Err(last("create test security descriptor fixture", &path));
            }
            // SAFETY: creation transferred this unique native handle.
            let file = unsafe { File::from_raw_handle(raw) };
            assert_eq!(
                security::verify_system_ancestor(&file, &path).is_ok(),
                valid
            );
        }
        Ok(())
    }
}
