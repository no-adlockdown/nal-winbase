use super::{
    owned, raw, wide, win_error, AccessToken, LocalAllocation, LockedFile, SecurityDescriptor,
};
use std::{
    ffi::OsStr,
    io,
    mem::size_of,
    os::windows::ffi::OsStrExt,
    path::{Component, Path, PathBuf, Prefix},
};
use windows::{
    core::{BOOL, PCWSTR},
    Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE},
        Security::{
            AccessCheck,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, PRIVILEGE_SET, PSECURITY_DESCRIPTOR, PSID,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, GetDriveTypeW, DELETE, FILE_ALL_ACCESS,
            FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
            FILE_WRITE_DATA, FILE_WRITE_EA, OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_GUID,
            WRITE_DAC, WRITE_OWNER,
        },
        System::WindowsProgramming::DRIVE_REMOTE,
    },
};

const SYSTEM_STAGING_SDDL: &str = "O:SYG:SYD:P(A;OICI;FA;;;SY)";
const MAXIMUM_ALLOWED: u32 = 0x02000000;
const MODIFY_OBJECT: u32 = DELETE.0 | WRITE_DAC.0 | WRITE_OWNER.0 | FILE_WRITE_ATTRIBUTES.0;
const MODIFY_FILE: u32 = MODIFY_OBJECT | FILE_WRITE_DATA.0 | FILE_APPEND_DATA.0 | FILE_WRITE_EA.0;
const MODIFY_ANCESTOR: u32 = MODIFY_OBJECT | FILE_DELETE_CHILD.0;

/// Atomically creates a new staging directory with SYSTEM ownership and a
/// protected, inheritable SYSTEM-only DACL. The caller supplies a trusted local
/// parent path whose traversal is controlled by the service/installer.
pub fn create_system_staging_dir(
    parent: impl AsRef<Path>,
    name: impl AsRef<OsStr>,
) -> io::Result<PathBuf> {
    let parent = parent.as_ref();
    let name = name.as_ref();
    let valid_leaf = matches!(
        Path::new(name).components().collect::<Vec<_>>().as_slice(),
        [Component::Normal(leaf)] if *leaf == name
    );
    let invalid_chars = name
        .encode_wide()
        .any(|c| c < 32 || matches!(c, 34 | 42 | 58..=60 | 62..=63 | 124));
    let trailing_dot_or_space = name
        .encode_wide()
        .last()
        .is_some_and(|c| matches!(c, 32 | 46));
    if !parent.is_absolute() || !valid_leaf || invalid_chars || trailing_dot_or_space {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute parent and a single Windows directory name",
        ));
    }
    if is_remote(parent)? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "staging parent must be on a local volume",
        ));
    }
    let path = parent.join(name);
    let v = wide(path.as_os_str())?;
    let descriptor = SecurityDescriptor::from_sddl(SYSTEM_STAGING_SDDL)?;
    let attrs = descriptor.attributes();
    // SAFETY: path is NUL terminated and attrs borrows a live descriptor.
    unsafe { CreateDirectoryW(PCWSTR(v.as_ptr()), Some(&attrs)) }.map_err(win_error)?;
    Ok(path)
}

pub(super) fn is_user_writable(file: &LockedFile, user: &AccessToken) -> io::Result<bool> {
    if is_remote(&file.final_path()?)? {
        return Ok(true);
    }
    let identity = user.identity()?;
    let token = user.identification_token()?;
    if may_modify(file.handle(), &identity.user, &token, MODIFY_FILE)? {
        return Ok(true);
    }

    // Use the volume path to avoid drive-letter aliases while traversing parents.
    let path = file.final_path_with(VOLUME_NAME_GUID)?;
    for ancestor in path.ancestors().skip(1).take_while(|path| path.has_root()) {
        let name = wide(ancestor.as_os_str())?;
        // SAFETY: the name is NUL terminated. ACCESS_CHECK uses the returned
        // object's descriptor, with the final reparse point opened as itself.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                READ_CONTROL.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(win_error)?;
        // SAFETY: CreateFileW transferred an owned handle.
        let handle = unsafe { owned(handle) };
        if may_modify(raw(&handle), &identity.user, &token, MODIFY_ANCESTOR)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_remote(path: &Path) -> io::Result<bool> {
    let mut root = match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::UNC(..) | Prefix::VerbatimUNC(..) => return Ok(true),
            Prefix::Disk(..) | Prefix::VerbatimDisk(..) => prefix.as_os_str().to_os_string(),
            Prefix::Verbatim(volume) if volume.to_string_lossy().starts_with("Volume{") => {
                prefix.as_os_str().to_os_string()
            }
            _ => return Err(io::Error::other("unsupported Windows volume prefix")),
        },
        _ => return Err(io::Error::other("path has no volume prefix")),
    };
    root.push("\\");
    let root = wide(&root)?;
    // SAFETY: root is a NUL-terminated root directory path.
    match unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } {
        0 | 1 => Err(io::Error::other("could not determine Windows volume type")),
        drive => Ok(drive == DRIVE_REMOTE),
    }
}

fn may_modify(
    handle: HANDLE,
    user: &super::Sid,
    token: &AccessToken,
    rights: u32,
) -> io::Result<bool> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let mut owner = PSID::default();
    // SAFETY: handle is live and owner points into the descriptor allocated by this call.
    let error = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if error.0 != 0 {
        return Err(io::Error::from_raw_os_error(error.0 as i32));
    }
    let _allocation = LocalAllocation(descriptor.0);
    // SAFETY: owner points to a SID in the live security descriptor.
    if !owner.0.is_null() && unsafe { super::Sid::from_raw(owner) }? == *user {
        return Ok(true);
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ.0,
        GenericWrite: FILE_GENERIC_WRITE.0,
        GenericExecute: FILE_GENERIC_EXECUTE.0,
        GenericAll: FILE_ALL_ACCESS.0,
    };
    let mut privileges = vec![0usize; 8];
    loop {
        let mut size = (privileges.len() * size_of::<usize>()) as u32;
        let mut granted = 0;
        let mut allowed = BOOL::default();
        // SAFETY: descriptor, token and mapping are live and the output buffer is
        // aligned and sized by size. token is an identification-level duplicate.
        let result = unsafe {
            AccessCheck(
                descriptor,
                token.handle(),
                MAXIMUM_ALLOWED,
                &mapping,
                Some(privileges.as_mut_ptr().cast::<PRIVILEGE_SET>()),
                &mut size,
                &mut granted,
                &mut allowed,
            )
        }
        .map_err(win_error);
        match result {
            Ok(()) => return Ok(allowed.as_bool() && granted & rights != 0),
            Err(err) if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.0 as i32) => {
                privileges.resize((size as usize).div_ceil(size_of::<usize>()), 0);
            }
            Err(err) => return Err(err),
        }
    }
}
