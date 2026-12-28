//! Descriptor ownership and borrowed ACL traversal, without caller policy.
use super::allocation::Allocation;
use std::{io, marker::PhantomData, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, HANDLE},
    Security::{Authorization::*, *},
    System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SYSTEM_MANDATORY_LABEL_ACE_TYPE},
};

/// A protected descriptor for a new file that this process's user owns and
/// alone may open: it inherits nothing from the folder the file is created in.
pub fn owner_only_descriptor() -> io::Result<Allocation> {
    let user = super::sid::ProcessUser::current()
        .map_err(|error| io::Error::new(error.source.kind(), error.source.to_string()))?;
    let sid = user.text();
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;;FA;;;{sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut raw = ptr::null_mut();
    // SAFETY: owned terminated SDDL input and writable LocalFree-owned output.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut raw,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the native API returned a unique LocalFree allocation.
    Ok(unsafe { Allocation::from_raw(raw) })
}

pub struct SecurityDescriptor {
    allocation: Allocation,
    pub owner: PSID,
    dacl: *mut ACL,
    sacl: *mut ACL,
}

impl SecurityDescriptor {
    /// # Safety
    /// `handle` must remain a valid native handle throughout the query.
    pub unsafe fn query(
        handle: HANDLE,
        kind: SE_OBJECT_TYPE,
        information: u32,
    ) -> io::Result<Self> {
        let (mut owner, mut dacl, mut sacl, mut raw) = (
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        // SAFETY: caller retains a readable native object; all outputs start null.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                kind,
                information,
                if information & OWNER_SECURITY_INFORMATION != 0 {
                    &mut owner
                } else {
                    ptr::null_mut()
                },
                ptr::null_mut(),
                if information & DACL_SECURITY_INFORMATION != 0 {
                    &mut dacl
                } else {
                    ptr::null_mut()
                },
                if information & (SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION) != 0 {
                    &mut sacl
                } else {
                    ptr::null_mut()
                },
                &mut raw,
            )
        };
        // SAFETY: GetSecurityInfo returned this unique LocalFree allocation or null.
        let allocation = unsafe { Allocation::from_raw(raw) };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(Self {
            allocation,
            owner,
            dacl,
            sacl,
        })
    }

    /// # Safety
    /// `name` must contain a terminating NUL for the native name query.
    pub unsafe fn named_owner(name: &[u16]) -> io::Result<Self> {
        let (mut owner, mut raw) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: caller supplies a retained terminated native name; only owner is requested.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut raw,
            )
        };
        // SAFETY: GetNamedSecurityInfoW returned this unique LocalFree allocation or null.
        let allocation = unsafe { Allocation::from_raw(raw) };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(Self {
            allocation,
            owner,
            dacl: ptr::null_mut(),
            sacl: ptr::null_mut(),
        })
    }

    pub fn control(&self) -> io::Result<u16> {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: successful native descriptor remains owned through this query.
        if unsafe {
            GetSecurityDescriptorControl(self.allocation.as_ptr(), &mut control, &mut revision)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(control)
    }

    pub fn sddl(&self, information: u32) -> io::Result<String> {
        let (mut raw, mut length) = (ptr::null_mut(), 0);
        // SAFETY: retained native descriptor and writable LocalFree-owned string
        // output; the API reports the UTF-16 extent including its terminating NUL.
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.allocation.as_ptr(),
                SDDL_REVISION_1,
                information,
                &mut raw,
                &mut length,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful conversion transferred this LocalFree allocation.
        let allocation = unsafe { Allocation::from_raw(raw.cast()) };
        if length == 0 || length > 65536 || allocation.as_ptr().is_null() {
            return Err(io::Error::other("native security text has invalid length"));
        }
        // SAFETY: successful native conversion owns exactly length initialized
        // UTF-16 units, retained by allocation through the copy below.
        let units = unsafe { std::slice::from_raw_parts(raw, length as usize) };
        String::from_utf16(&units[..units.len() - 1])
            .map_err(|_| io::Error::other("native security text is invalid UTF-16"))
    }

    pub fn dacl(&self) -> Option<Acl<'_>> {
        self.acl(self.dacl)
    }
    pub fn sacl(&self) -> Option<Acl<'_>> {
        self.acl(self.sacl)
    }

    fn acl(&self, raw: *mut ACL) -> Option<Acl<'_>> {
        // SAFETY: a non-null pointer belongs to this retained successful descriptor.
        if raw.is_null() || unsafe { IsValidAcl(raw) } == 0 {
            return None;
        }
        Some(Acl {
            raw,
            _descriptor: PhantomData,
        })
    }
}

pub struct Acl<'a> {
    raw: *mut ACL,
    _descriptor: PhantomData<&'a SecurityDescriptor>,
}
impl Acl<'_> {
    pub fn len(&self) -> u16 {
        // SAFETY: construction validated the ACL and the descriptor borrow keeps it alive.
        unsafe { (*self.raw).AceCount }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn ace(&self, index: u16) -> io::Result<Ace<'_>> {
        let mut raw = ptr::null_mut();
        // SAFETY: retained valid ACL and native checked index, with writable ACE output.
        if unsafe { GetAce(self.raw, u32::from(index), &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Ace {
            raw,
            _acl: PhantomData,
        })
    }
}
pub struct Ace<'a> {
    raw: *mut std::ffi::c_void,
    _acl: PhantomData<&'a ACL>,
}
impl Ace<'_> {
    pub fn header(&self) -> &ACE_HEADER {
        // SAFETY: successful GetAce supplies a header within the borrowed valid ACL.
        unsafe { &*self.raw.cast::<ACE_HEADER>() }
    }
    /// The mask and SID of an access-allowed ACE, or `None` for any other
    /// type or an ACE too small to hold its whole SID.
    pub fn allowed(&self) -> Option<SidAce<'_>> {
        self.sid_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            std::mem::offset_of!(ACCESS_ALLOWED_ACE, Mask),
            std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart),
        )
    }
    /// The mask and SID of a mandatory-label ACE, as [`Ace::allowed`].
    pub fn mandatory_label(&self) -> Option<SidAce<'_>> {
        self.sid_ace(
            SYSTEM_MANDATORY_LABEL_ACE_TYPE,
            std::mem::offset_of!(SYSTEM_MANDATORY_LABEL_ACE, Mask),
            std::mem::offset_of!(SYSTEM_MANDATORY_LABEL_ACE, SidStart),
        )
    }
    /// Both ACE layouts end in a variable-length SID whose declared
    /// `SidStart: u32` is only its first four bytes. A reference to the
    /// struct or to `SidStart` would carry four bytes of provenance, so SID
    /// APIs reading the rest of it would read out of bounds. The mask and SID
    /// are instead read through raw pointers from the ACE base, which carries
    /// the ACL's provenance, after the SID is proved to end within `AceSize`.
    fn sid_ace(&self, kind: u32, mask_at: usize, sid_at: usize) -> Option<SidAce<'_>> {
        let header = self.header();
        let size = usize::from(header.AceSize);
        // A SID is 8 header bytes (revision, sub-authority count, 6-byte
        // authority) followed by `count` 4-byte sub-authorities.
        const SID_HEADER: usize = 8;
        if u32::from(header.AceType) != kind || size < sid_at.checked_add(SID_HEADER)? {
            return None;
        }
        let base = self.raw.cast::<u8>();
        // SAFETY: `sid_at + 1` < `AceSize`, so the sub-authority count byte
        // lies inside this ACE within the borrowed ACL.
        let count = usize::from(unsafe { base.add(sid_at + 1).read() });
        if size
            < sid_at
                .checked_add(SID_HEADER)?
                .checked_add(count.checked_mul(4)?)?
        {
            return None;
        }
        // SAFETY: `mask_at + 4` <= `sid_at` < `AceSize`; the read is unaligned
        // because only the ACL format, not the pointer type, guarantees DWORD
        // alignment.
        let mask = unsafe { base.add(mask_at).cast::<u32>().read_unaligned() };
        Some(SidAce {
            mask,
            // SAFETY: the whole SID was proved to end within `AceSize`.
            sid: unsafe { base.add(sid_at) }.cast(),
            _ace: PhantomData,
        })
    }
}

/// The mask and embedded SID of one ACE, borrowed from its ACL.
pub struct SidAce<'a> {
    mask: u32,
    sid: *mut u8,
    _ace: PhantomData<&'a Ace<'a>>,
}
impl SidAce<'_> {
    pub fn mask(&self) -> u32 {
        self.mask
    }
    /// The SID, valid while the ACL borrow lasts. It is proved to fit inside
    /// its ACE; callers still check `IsValidSid` where policy requires.
    pub fn sid(&self) -> PSID {
        self.sid.cast()
    }
}
