use crate::{conflict, invalid, Dacl, Scope};
use std::{
    ffi::{OsStr, OsString},
    io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    time::Duration,
};
use windows::{
    core::{PCWSTR, PWSTR},
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FileIdExtdDirectoryInformation, NtCreateFile, NtQueryDirectoryFile,
            NtQuerySecurityObject, NtSetSecurityObject, RtlNtStatusToDosErrorNoTeb,
            FILE_ID_EXTD_DIR_INFORMATION, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT,
        },
    },
    Win32::{
        Foundation::{
            ERROR_SHARING_VIOLATION, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE,
            STATUS_BUFFER_TOO_SMALL, STATUS_NO_MORE_FILES, UNICODE_STRING,
        },
        Globalization::{CompareStringOrdinal, CSTR_EQUAL},
        Security::{
            DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::{
            CreateFileW, FileIdInfo, GetDriveTypeW, GetFileInformationByHandle,
            GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
            BY_HANDLE_FILE_INFORMATION, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_TRAVERSE, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
            VOLUME_NAME_DOS, WRITE_DAC,
        },
        System::{
            SystemInformation::GetWindowsDirectoryW, WindowsProgramming::DRIVE_FIXED,
            IO::IO_STATUS_BLOCK,
        },
    },
};

const QUERY_SECURITY: u32 =
    OWNER_SECURITY_INFORMATION.0 | GROUP_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0;
const DACL_PRESENT: u16 = 4;
const DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
const DACL_AUTO_INHERITED: u16 = 0x0400;
const DACL_PROTECTED: u16 = 0x1000;
const SELF_RELATIVE: u16 = 0x8000;
const SHARE: windows::Win32::Storage::FileSystem::FILE_SHARE_MODE =
    windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub volume: u64,
    pub file_id: [u8; 16],
    pub creation_filetime: u64,
    pub is_directory: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub identity: Identity,
    pub owner: crate::Sid,
    pub group: crate::Sid,
    pub control: u16,
    pub dacl: Dacl,
    pub descriptor: Vec<u8>,
}

impl Snapshot {
    pub fn has_auto_inherited_dacl(&self) -> bool {
        self.control & DACL_AUTO_INHERITED != 0
    }

    pub fn is_protected(&self) -> bool {
        self.control & DACL_PROTECTED != 0
    }
}

/// Proof supplied by the registration/ledger layer, which has verified ACL
/// writer exclusivity and controlled movement/link creation for this object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedObject(Identity);

impl ManagedObject {
    /// # Safety
    /// Confirm that other principals cannot replace, move, hard link, or edit
    /// the DACL of this object during mutation. File IDs and share flags alone
    /// cannot establish this invariant.
    pub unsafe fn attest(identity: Identity) -> Self {
        Self(identity)
    }
}

/// Pins the complete drive-relative path against rename and delete sharing.
pub struct PinnedPath {
    _ancestors: Vec<OwnedHandle>,
    object: OwnedHandle,
    identity: Identity,
    canonical: PathBuf,
    protected: Vec<PathBuf>,
}

impl PinnedPath {
    /// Pins an absolute drive-letter path. Supply protected deployment roots
    /// for any additional service, boot, recovery, or executable load paths.
    pub fn open(path: &Path, additional_protected: &[PathBuf]) -> io::Result<Self> {
        Self::open_with_access(
            path,
            additional_protected,
            READ_CONTROL | WRITE_DAC | FILE_LIST_DIRECTORY,
        )
    }

    /// Pin only the object identity while impersonating a requesting standard user.
    pub fn inspect(path: &Path, additional_protected: &[PathBuf]) -> io::Result<Self> {
        Self::open_with_access(path, additional_protected, FILE_READ_ATTRIBUTES)
    }

    fn open_with_access(
        path: &Path,
        additional_protected: &[PathBuf],
        leaf_access: FILE_ACCESS_RIGHTS,
    ) -> io::Result<Self> {
        let mut parts = path.components();
        let drive = match parts.next() {
            Some(Component::Prefix(p)) => match p.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
                _ => return Err(invalid("only local drive paths are accepted")),
            },
            _ => return Err(invalid("an absolute drive path is required")),
        };
        if parts.next() != Some(Component::RootDir) {
            return Err(invalid("an absolute drive path is required"));
        }
        let mut names = parts
            .map(|part| match part {
                Component::Normal(name) => Ok(name),
                _ => Err(invalid("a relative path component is not permitted")),
            })
            .collect::<io::Result<Vec<_>>>()?;
        let leaf = names
            .pop()
            .ok_or_else(|| conflict("volume root is protected"))?;
        let root = PathBuf::from(format!("{}:\\", char::from(drive)));
        let text = nul(root.as_os_str());
        // SAFETY: drive root is a terminated local drive name.
        if unsafe { GetDriveTypeW(PCWSTR(text.as_ptr())) } != DRIVE_FIXED {
            return Err(conflict("fixed NTFS volume required"));
        }
        // SAFETY: root path is terminated and no optional pointers are used.
        let drive_handle = retry(|| {
            unsafe {
                CreateFileW(
                    PCWSTR(text.as_ptr()),
                    FILE_READ_ATTRIBUTES.0 | FILE_TRAVERSE.0 | SYNCHRONIZE.0,
                    SHARE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
            }
            .map_err(win_error)
        })?;
        let drive_handle = own(drive_handle);
        let volume = identity(&drive_handle)?.volume;
        let mut fs = [0u16; 32];
        // SAFETY: the drive handle is live and filesystem name storage is writable.
        unsafe {
            GetVolumeInformationByHandleW(raw(&drive_handle), None, None, None, None, Some(&mut fs))
        }
        .map_err(win_error)?;
        if !fs.starts_with(&[78, 84, 70, 83, 0])
            || !equal(canonical_path(&drive_handle)?.as_os_str(), root.as_os_str())
        {
            return Err(conflict("NTFS drive-root alias rejected"));
        }

        let mut ancestors = vec![drive_handle];
        let mut expected = root;
        for name in names {
            let parent = ancestors.last().expect("drive root");
            let child = open_relative(parent, name, false)?;
            expected.push(name);
            validate_path(&child, &expected, volume, true)?;
            ancestors.push(child);
        }
        let object =
            open_relative_access(ancestors.last().expect("drive root"), leaf, leaf_access)?;
        expected.push(leaf);
        let (identity, canonical) = validate_path(&object, &expected, volume, false)?;
        let mut protected = protected_paths()?;
        protected.extend_from_slice(additional_protected);
        check_protected(&canonical, &protected)?;
        Ok(Self {
            _ancestors: ancestors,
            object,
            identity,
            canonical,
            protected,
        })
    }

    /// Binds the path to the registered object's persisted identity.
    pub fn open_registered(
        path: &Path,
        expected: Identity,
        additional_protected: &[PathBuf],
    ) -> io::Result<Self> {
        let result = Self::open(path, additional_protected)?;
        if result.identity != expected {
            return Err(conflict("registered object identity changed"));
        }
        Ok(result)
    }

    /// Opens the approved object relative to this pinned root and rejects
    /// a replaced child. Every path component is independently verified.
    pub fn open_beneath(&self, relative: &[OsString], expected: Identity) -> io::Result<Self> {
        if !self.identity.is_directory {
            return Err(invalid("registered root must be a directory"));
        }
        let mut ancestors = self
            ._ancestors
            .iter()
            .map(OwnedHandle::try_clone)
            .collect::<io::Result<Vec<_>>>()?;
        let mut object = self.object.try_clone()?;
        let mut canonical = self.canonical.clone();
        let mut identity = self.identity;
        for (index, name) in relative.iter().enumerate() {
            let target = index + 1 == relative.len();
            let child = open_relative(&object, name, target)?;
            canonical.push(name);
            (identity, canonical) =
                validate_path(&child, &canonical, self.identity.volume, !target)?;
            ancestors.push(object);
            object = child;
        }
        check_protected(&canonical, &self.protected)?;
        if identity != expected {
            return Err(conflict("approved object identity changed"));
        }
        Ok(Self {
            _ancestors: ancestors,
            object,
            identity,
            canonical,
            protected: self.protected.clone(),
        })
    }

    /// Reports the target and the existing eligible descendants. Callers can
    /// preflight strict coverage by treating any reported exclusion as an error.
    /// The callback's handle is only available while its full path is pinned.
    pub fn visit_scope(
        &self,
        scope: Scope,
        mut visit: impl FnMut(&Path, io::Result<Object<'_>>) -> io::Result<()>,
    ) -> io::Result<()> {
        let target = self.target();
        if scope == Scope::Tree && !target.identity.is_directory {
            return Err(invalid("Tree requires a directory target"));
        }
        visit(&self.canonical, Ok(self.target()))?;
        if scope == Scope::Tree {
            walk(&target, 0, &mut visit)?;
        }
        Ok(())
    }

    pub fn target(&self) -> Object<'_> {
        Object {
            handle: &self.object,
            identity: self.identity,
            path: &self.canonical,
            protected: &self.protected,
        }
    }
}

pub struct Object<'a> {
    handle: &'a OwnedHandle,
    identity: Identity,
    path: &'a Path,
    protected: &'a [PathBuf],
}

impl Object<'_> {
    pub fn path(&self) -> &Path {
        self.path
    }
    pub fn identity(&self) -> Identity {
        self.identity
    }

    pub fn snapshot(&self) -> io::Result<Snapshot> {
        if identity(self.handle)? != self.identity {
            return Err(conflict("file identity changed"));
        }
        snapshot(self.handle, self.identity)
    }

    /// Visits existing children by pinned handle. Protected directories form
    /// subtree boundaries. The caller decides whether an exclusion rejects
    /// the full grant or becomes a partial result.
    pub fn visit_children(
        &self,
        mut visit: impl FnMut(&Path, io::Result<Object<'_>>) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.identity.is_directory {
            return Err(invalid("expected a directory"));
        }
        let mut restart = true;
        loop {
            let mut bytes = vec![0u64; 512];
            let mut status = IO_STATUS_BLOCK::default();
            // SAFETY: the directory handle is synchronous and buffers remain live.
            let result = unsafe {
                NtQueryDirectoryFile(
                    raw(self.handle),
                    None,
                    None,
                    None,
                    &mut status,
                    bytes.as_mut_ptr().cast(),
                    size_of::<[u64; 512]>() as u32,
                    FileIdExtdDirectoryInformation,
                    true,
                    None,
                    restart,
                )
            };
            restart = false;
            if result == STATUS_NO_MORE_FILES {
                return Ok(());
            }
            nt(result)?;
            let header_bytes = offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
            if status.Information < header_bytes {
                return Err(invalid("invalid directory enumeration header"));
            }
            // SAFETY: the kernel initialized the fixed header and this buffer is aligned.
            let entry = unsafe { &*bytes.as_ptr().cast::<FILE_ID_EXTD_DIR_INFORMATION>() };
            let len_bytes = entry.FileNameLength as usize;
            if len_bytes % 2 != 0
                || len_bytes > size_of::<[u64; 512]>() - header_bytes
                || status.Information < header_bytes + len_bytes
            {
                return Err(invalid("invalid directory enumeration result"));
            }
            // SAFETY: the name lies in the initialized, validated byte range.
            let name = OsString::from_wide(unsafe {
                std::slice::from_raw_parts(
                    bytes.as_ptr().cast::<u8>().add(header_bytes).cast(),
                    len_bytes / 2,
                )
            });
            let enumerated_id = entry.FileId.Identifier;
            let enumerated_birth = entry.CreationTime as u64;
            if name == "." || name == ".." {
                continue;
            }
            let path = self.path.join(&name);
            let child = match open_relative(self.handle, &name, true) {
                Ok(handle) => handle,
                Err(error) => {
                    visit(&path, Err(error))?;
                    continue;
                }
            };
            let entry = validate_path(&child, &path, self.identity.volume, false).and_then(
                |(identity, _)| {
                    if identity.file_id != enumerated_id
                        || identity.creation_filetime != enumerated_birth
                    {
                        return Err(conflict("directory entry was replaced before opening"));
                    }
                    check_protected(&path, self.protected)?;
                    let object = Object {
                        handle: &child,
                        identity,
                        path: &path,
                        protected: self.protected,
                    };
                    if object.snapshot()?.is_protected() {
                        return Err(conflict("protected child DACL"));
                    }
                    Ok(object)
                },
            );
            visit(&path, entry)?;
        }
    }

    /// Rechecks the journal's prepared snapshot, writes one DACL without
    /// inheritance propagation, then verifies identity and security readback.
    pub fn write_dacl(
        &self,
        authority: ManagedObject,
        expected: &Snapshot,
        desired: &Dacl,
    ) -> io::Result<Snapshot> {
        if authority.0 != self.identity || self.snapshot()? != *expected {
            return Err(conflict(
                "ACL mutation identity or security descriptor changed",
            ));
        }
        if desired == &expected.dacl {
            return Ok(expected.clone());
        }
        let mut bytes = vec![0u8; 20];
        bytes[0] = 1;
        let mut control = expected.control;
        if expected.has_auto_inherited_dacl() {
            // NTFS clears AUTO_INHERITED unless this descriptor requests it.
            // The single-object NtSetSecurityObject call leaves existing children untouched.
            control |= DACL_AUTO_INHERIT_REQ;
        }
        bytes[2..4].copy_from_slice(&control.to_le_bytes());
        bytes[16..20].copy_from_slice(&20u32.to_le_bytes());
        bytes.extend(desired.to_bytes()?);
        let buffer: Vec<_> = bytes
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().expect("aligned ACL")))
            .collect();
        // SAFETY: handle is pinned with WRITE_DAC, and buffer is an aligned self-relative SD.
        nt(unsafe {
            NtSetSecurityObject(
                raw(self.handle),
                DACL_SECURITY_INFORMATION.0,
                PSECURITY_DESCRIPTOR(buffer.as_ptr().cast_mut().cast()),
            )
        })?;
        let actual = self.snapshot()?;
        if actual.dacl != *desired
            || actual.owner != expected.owner
            || actual.group != expected.group
            || actual.control != expected.control
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!(
                "DACL write readback differs from prepared mutation (control {:#06x} -> {:#06x}, DACL equal: {}, owner/group equal: {})",
                expected.control, actual.control, actual.dacl == *desired,
                actual.owner == expected.owner && actual.group == expected.group
            )));
        }
        Ok(actual)
    }
}

type Visit<'a> = dyn FnMut(&Path, io::Result<Object<'_>>) -> io::Result<()> + 'a;

fn walk(object: &Object<'_>, depth: usize, visit: &mut Visit<'_>) -> io::Result<()> {
    object.visit_children(|path, child| {
        let child = match child {
            Ok(child) => child,
            Err(error) => return visit(path, Err(error)),
        };
        let directory = child.identity.is_directory;
        if directory && depth == 127 {
            return visit(
                path,
                Err(conflict("directory depth exceeds the pinned walk limit")),
            );
        }
        visit(path, Ok(Object { ..child }))?;
        if directory {
            walk(&child, depth + 1, visit)?;
        }
        Ok(())
    })
}

fn validate_path(
    handle: &OwnedHandle,
    expected: &Path,
    volume: u64,
    directory: bool,
) -> io::Result<(Identity, PathBuf)> {
    let id = identity(handle)?;
    let canonical = canonical_path(handle)?;
    if id.volume != volume
        || directory && !id.is_directory
        || !equal(canonical.as_os_str(), expected.as_os_str())
    {
        return Err(conflict("path alias, movement, or volume substitution"));
    }
    Ok((id, canonical))
}

fn open_relative(parent: &OwnedHandle, name: &OsStr, target: bool) -> io::Result<OwnedHandle> {
    let access = if target {
        READ_CONTROL | WRITE_DAC | FILE_LIST_DIRECTORY
    } else {
        FILE_TRAVERSE
    };
    open_relative_access(parent, name, access)
}

fn open_relative_access(
    parent: &OwnedHandle,
    name: &OsStr,
    access: FILE_ACCESS_RIGHTS,
) -> io::Result<OwnedHandle> {
    let mut name: Vec<_> = name.encode_wide().collect();
    if name.is_empty()
        || name.len() > 255
        || name.iter().any(|c| matches!(*c, 0 | 47 | 58 | 92))
        || matches!(name.last(), Some(32 | 46))
    {
        return Err(invalid("invalid NTFS path component"));
    }
    let attributes = FILE_READ_ATTRIBUTES | SYNCHRONIZE | access;
    let len = name.len() as u16 * 2;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: PWSTR(name.as_mut_ptr()),
    };
    let attributes_object = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: raw(parent),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    retry(|| {
        let mut block = IO_STATUS_BLOCK::default();
        let mut handle = HANDLE::default();
        // SAFETY: parent and name stay live and all outputs are writable.
        nt(unsafe {
            NtCreateFile(
                &mut handle,
                FILE_ACCESS_RIGHTS(attributes.0),
                &attributes_object,
                &mut block,
                None,
                Default::default(),
                SHARE,
                FILE_OPEN,
                FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                None,
                0,
            )
        })?;
        Ok(own(handle))
    })
}

fn snapshot(handle: &OwnedHandle, identity: Identity) -> io::Result<Snapshot> {
    let mut size = 0;
    // SAFETY: a zero-length query probes needed storage.
    let probe = unsafe { NtQuerySecurityObject(raw(handle), QUERY_SECURITY, None, 0, &mut size) };
    if probe != STATUS_BUFFER_TOO_SMALL {
        nt(probe)?;
    }
    let mut aligned = vec![0u32; (size as usize).div_ceil(4)];
    // SAFETY: storage is aligned and writable for the advertised size.
    nt(unsafe {
        NtQuerySecurityObject(
            raw(handle),
            QUERY_SECURITY,
            Some(PSECURITY_DESCRIPTOR(aligned.as_mut_ptr().cast())),
            size,
            &mut size,
        )
    })?;
    let mut bytes: Vec<_> = aligned.into_iter().flat_map(u32::to_le_bytes).collect();
    bytes.truncate(size as usize);
    let header = bytes
        .get(..20)
        .ok_or_else(|| invalid("truncated security descriptor"))?;
    let control = u16::from_le_bytes([header[2], header[3]]);
    if control & (DACL_PRESENT | SELF_RELATIVE) != DACL_PRESENT | SELF_RELATIVE {
        return Err(invalid("expected a self-relative descriptor with a DACL"));
    }
    let field = |offset: usize| {
        let value =
            u32::from_le_bytes(header[offset..offset + 4].try_into().expect("SD offset")) as usize;
        bytes
            .get(value..)
            .filter(|_| value >= 20 && value % 4 == 0)
            .ok_or_else(|| invalid("NULL or invalid descriptor field"))
    };
    let sid = |offset| {
        let data = field(offset)?;
        let length = data
            .get(1)
            .map(|count| usize::from(*count) * 4 + 8)
            .ok_or_else(|| invalid("truncated SID"))?;
        crate::Sid::from_bytes(data.get(..length).ok_or_else(|| invalid("truncated SID"))?)
    };
    Ok(Snapshot {
        identity,
        owner: sid(4)?,
        group: sid(8)?,
        control,
        dacl: Dacl::from_bytes(field(16)?)?,
        descriptor: bytes,
    })
}

fn identity(handle: &OwnedHandle) -> io::Result<Identity> {
    let mut basic = BY_HANDLE_FILE_INFORMATION::default();
    let mut id = FILE_ID_INFO::default();
    // SAFETY: handle is live and structures have the correct size for each query.
    unsafe {
        GetFileInformationByHandle(raw(handle), &mut basic).map_err(win_error)?;
        GetFileInformationByHandleEx(
            raw(handle),
            FileIdInfo,
            (&raw mut id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
        .map_err(win_error)?;
    }
    let is_directory = basic.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
    if basic.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || !is_directory && basic.nNumberOfLinks != 1
    {
        return Err(conflict(
            "reparse point or file with an unexpected hard-link count",
        ));
    }
    Ok(Identity {
        volume: id.VolumeSerialNumber,
        file_id: id.FileId.Identifier,
        is_directory,
        creation_filetime: (u64::from(basic.ftCreationTime.dwHighDateTime) << 32)
            | u64::from(basic.ftCreationTime.dwLowDateTime),
    })
}

fn canonical_path(handle: &OwnedHandle) -> io::Result<PathBuf> {
    let mut buffer = vec![0; 32_768];
    // SAFETY: handle is live and the UTF-16 buffer is writable.
    let len =
        unsafe { GetFinalPathNameByHandleW(raw(handle), &mut buffer, VOLUME_NAME_DOS) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let prefix = [92, 92, 63, 92];
    if !buffer[..len].starts_with(&prefix) {
        return Err(invalid("unexpected final path prefix"));
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[4..len])))
}

fn protected_paths() -> io::Result<Vec<PathBuf>> {
    let mut buffer = [0u16; 260];
    // SAFETY: this is a writable array for the Windows directory.
    let len = unsafe { GetWindowsDirectoryW(Some(&mut buffer)) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let windows = PathBuf::from(OsString::from_wide(&buffer[..len]));
    let drive = windows
        .ancestors()
        .last()
        .ok_or_else(|| invalid("missing Windows drive"))?;
    Ok(vec![
        windows.clone(),
        drive.join("Program Files"),
        drive.join("Program Files (x86)"),
        drive.join("ProgramData\\NAL"),
        drive.join("Boot"),
        drive.join("Recovery"),
        drive.join("System Volume Information"),
        drive.join("EFI"),
    ])
}

fn check_protected(path: &Path, protected: &[PathBuf]) -> io::Result<()> {
    for candidate in protected {
        if prefix(path, candidate) || prefix(candidate, path) {
            return Err(conflict("target intersects a protected path"));
        }
    }
    Ok(())
}

fn prefix(path: &Path, prefix: &Path) -> bool {
    let mut parts = path.components();
    prefix.components().all(|expected| {
        parts
            .next()
            .is_some_and(|p| equal(p.as_os_str(), expected.as_os_str()))
    })
}

fn equal(left: &OsStr, right: &OsStr) -> bool {
    let left: Vec<_> = left.encode_wide().collect();
    let right: Vec<_> = right.encode_wide().collect();
    // SAFETY: both slices are valid UTF-16 buffer ranges.
    unsafe { CompareStringOrdinal(&left, &right, true) == CSTR_EQUAL }
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

fn own(handle: HANDLE) -> OwnedHandle {
    // SAFETY: private callers transfer a successfully opened Win32 handle.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

fn nul(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

fn nt(status: NTSTATUS) -> io::Result<()> {
    if status.0 >= 0 {
        return Ok(());
    }
    // SAFETY: translation accepts any NTSTATUS value.
    Err(io::Error::from_raw_os_error(
        unsafe { RtlNtStatusToDosErrorNoTeb(status) } as i32,
    ))
}

fn win_error(error: windows::core::Error) -> io::Error {
    let code = error.code().0;
    if (code as u32) >> 16 == 0x8007 {
        io::Error::from_raw_os_error(code & 0xffff)
    } else {
        io::Error::other(error)
    }
}

fn retry<T>(mut open: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for delay in [100, 250, 500] {
        match open() {
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32) => {
                std::thread::sleep(Duration::from_millis(delay));
            }
            result => return result,
        }
    }
    open()
}
