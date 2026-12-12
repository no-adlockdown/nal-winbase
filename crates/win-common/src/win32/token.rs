use super::{owned, raw, wide, win_error, LocalAllocation};
use crate::OsVersion;
use std::{
    ffi::OsStr,
    io,
    mem::{offset_of, size_of},
    os::windows::io::OwnedHandle,
};
use windows::{
    core::{PCWSTR, PWSTR},
    Wdk::System::SystemServices::RtlGetVersion,
    Win32::{
        Foundation::{ERROR_ALIAS_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, HANDLE},
        NetworkManagement::NetManagement::{
            NERR_GroupExists, NetApiBufferFree, NetLocalGroupAdd, NetLocalGroupGetMembers,
            LOCALGROUP_INFO_0,
        },
        Security::{
            Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
            DuplicateToken, GetTokenInformation, ImpersonateLoggedOnUser, LookupAccountNameW,
            RevertToSelf, SecurityIdentification, SecurityImpersonation, SidTypeAlias, TokenGroups,
            TokenImpersonationLevel, TokenIsAppContainer, TokenSessionId, TokenStatistics,
            TokenUser, PSID, SID_AND_ATTRIBUTES, SID_NAME_USE, TOKEN_ACCESS_MASK, TOKEN_DUPLICATE,
            TOKEN_GROUPS, TOKEN_IMPERSONATE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
            TOKEN_STATISTICS, TOKEN_USER,
        },
        System::{
            SystemInformation::{OSVERSIONINFOEXW, OSVERSIONINFOW},
            Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
            WindowsProgramming::GetComputerNameW,
        },
    },
};

pub const ELEVATION_MARKER_GROUP: &str = "NAL Elevated Context";
const SE_GROUP_LOGON_ID: u32 = 0xc0000000;
const SE_GROUP_ENABLED: u32 = 0x00000004;
const VER_NT_WORKSTATION: u8 = 1;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Sid(String);

impl Sid {
    pub fn parse(value: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(value))?;
        let mut sid = PSID::default();
        // SAFETY: text is NUL terminated and sid receives a LocalFree allocation.
        unsafe { ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut sid) }.map_err(win_error)?;
        let allocation = LocalAllocation(sid.0);
        // SAFETY: the successfully converted SID is alive through allocation.
        unsafe { Self::from_raw(PSID(allocation.0)) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_local_system(&self) -> bool {
        self.0 == "S-1-5-18"
    }

    /// # Safety
    /// sid points to a valid SID for the duration of the call.
    pub(super) unsafe fn from_raw(sid: PSID) -> io::Result<Self> {
        let mut text = PWSTR::null();
        // SAFETY: sid is valid by contract and text receives a LocalFree allocation.
        unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(win_error)?;
        let _allocation = LocalAllocation(text.0.cast());
        // SAFETY: Windows returned a NUL-terminated string, valid until LocalFree.
        unsafe { text.to_string() }
            .map(Self)
            .map_err(io::Error::other)
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Sid {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        Self::parse(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupSid {
    pub sid: Sid,
    pub attributes: u32,
}

impl GroupSid {
    pub fn is_enabled(&self) -> bool {
        self.attributes & SE_GROUP_ENABLED != 0
    }

    pub fn is_logon_id(&self) -> bool {
        self.attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LogonLuid {
    pub high: i32,
    pub low: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenIdentity {
    pub user: Sid,
    pub groups: Vec<GroupSid>,
    pub session_id: u32,
    pub logon_luid: LogonLuid,
}

impl TokenIdentity {
    fn matches_consent_identity(&self, elevated: &Self) -> bool {
        const SE_GROUP_INTEGRITY: u32 = 0x20;
        let is_label = |g: &&GroupSid| {
            g.attributes & SE_GROUP_INTEGRITY != 0 && g.sid.as_str().starts_with("S-1-16-")
        };
        let mut old = self.groups.iter().filter(is_label);
        let mut new = elevated.groups.iter().filter(is_label);
        let (Some(_), Some(label)) = (old.next(), new.next()) else {
            return false;
        };
        self.user == elevated.user
            && self.session_id == elevated.session_id
            && self.logon_luid == elevated.logon_luid
            && label.sid.as_str() == "S-1-16-12288"
            && old.next().is_none()
            && new.next().is_none()
            && self
                .groups
                .iter()
                .filter(|g| !is_label(g))
                .eq(elevated.groups.iter().filter(|g| !is_label(g)))
    }

    pub fn logon_sid(&self) -> Option<&Sid> {
        self.groups
            .iter()
            .find(|group| group.is_logon_id())
            .map(|group| &group.sid)
    }

    pub fn is_interactive(&self) -> bool {
        self.groups
            .iter()
            .any(|group| group.is_enabled() && group.sid.as_str() == "S-1-5-4")
    }
}

#[derive(Debug)]
pub struct AccessToken(OwnedHandle);

impl AccessToken {
    pub fn current_process() -> io::Result<Self> {
        // SAFETY: GetCurrentProcess returns a pseudohandle for this process.
        Self::for_process(
            unsafe { GetCurrentProcess() },
            TOKEN_QUERY | TOKEN_DUPLICATE,
        )
    }

    /// Returns the current thread token when impersonating, otherwise the process token.
    pub fn current_user() -> io::Result<Self> {
        match Self::thread_token(TOKEN_QUERY | TOKEN_DUPLICATE) {
            Err(err) if err.raw_os_error() == Some(ERROR_NO_TOKEN.0 as i32) => {
                Self::current_process()
            }
            result => result,
        }
    }

    pub fn identity(&self) -> io::Result<TokenIdentity> {
        let user = self.query(TokenUser)?;
        let groups = self.query(TokenGroups)?;
        let session = self.query(TokenSessionId)?;
        let statistics = self.query(TokenStatistics)?;
        let user_data = user.get::<TOKEN_USER>(0)?;
        let count = *groups.get::<u32>(0)? as usize;
        let mut group_sids = Vec::with_capacity(count.min(1024));
        for index in 0..count {
            let offset = offset_of!(TOKEN_GROUPS, Groups) + index * size_of::<SID_AND_ATTRIBUTES>();
            let group = groups.get::<SID_AND_ATTRIBUTES>(offset)?;
            group_sids.push(GroupSid {
                // SAFETY: the successful TokenGroups query supplies valid SIDs in groups.
                sid: unsafe { Sid::from_raw(group.Sid) }?,
                attributes: group.Attributes,
            });
        }
        let auth_id = statistics.get::<TOKEN_STATISTICS>(0)?.AuthenticationId;
        Ok(TokenIdentity {
            // SAFETY: user_data points into the successful TokenUser query.
            user: unsafe { Sid::from_raw(user_data.User.Sid) }?,
            groups: group_sids,
            session_id: *session.get::<u32>(0)?,
            logon_luid: LogonLuid {
                high: auth_id.HighPart,
                low: auth_id.LowPart,
            },
        })
    }

    pub(super) fn for_process(process: HANDLE, access: TOKEN_ACCESS_MASK) -> io::Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: caller supplies a live process handle, token receives a new owned handle.
        unsafe { OpenProcessToken(process, access, &mut token) }.map_err(win_error)?;
        // SAFETY: the successful call transferred token ownership.
        Ok(Self(unsafe { owned(token) }))
    }

    fn thread_token(access: TOKEN_ACCESS_MASK) -> io::Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: the pseudohandle denotes this thread and the output is writable.
        unsafe { OpenThreadToken(GetCurrentThread(), access, true, &mut token) }
            .map_err(win_error)?;
        // SAFETY: the successful call transferred token ownership.
        Ok(Self(unsafe { owned(token) }))
    }

    pub(super) fn impersonated_client() -> io::Result<Self> {
        Self::thread_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE)
    }

    pub(super) fn validate_pipe_token(&self) -> io::Result<()> {
        let level = self.query(TokenImpersonationLevel)?;
        let app_container = self.query(TokenIsAppContainer)?;
        if *level.get::<i32>(0)? < SecurityImpersonation.0 || *app_container.get::<u32>(0)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe client must allow local impersonation and cannot be an AppContainer",
            ));
        }
        Ok(())
    }

    pub(super) fn identification_token(&self) -> io::Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: self holds a live token and token receives an owned duplicate.
        unsafe { DuplicateToken(self.handle(), SecurityIdentification, &mut token) }
            .map_err(win_error)?;
        // SAFETY: the successful call transferred token ownership.
        Ok(Self(unsafe { owned(token) }))
    }

    pub(super) fn handle(&self) -> HANDLE {
        raw(&self.0)
    }

    pub(super) fn as_user<T>(&self, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let _impersonation = Impersonation::enter(|| {
            // SAFETY: self holds a live token for the duration of impersonation.
            unsafe { ImpersonateLoggedOnUser(self.handle()) }.map_err(win_error)
        })?;
        operation()
    }

    fn query(&self, class: TOKEN_INFORMATION_CLASS) -> io::Result<TokenBuffer> {
        let mut size = 0;
        // SAFETY: the size probe supplies no output buffer and a writable size.
        let result = unsafe { GetTokenInformation(self.handle(), class, None, 0, &mut size) };
        expect_buffer_probe(result)?;
        let mut bytes = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        // SAFETY: bytes is aligned and has room for size bytes.
        unsafe {
            GetTokenInformation(
                self.handle(),
                class,
                Some(bytes.as_mut_ptr().cast()),
                size,
                &mut size,
            )
        }
        .map_err(win_error)?;
        Ok(TokenBuffer {
            bytes,
            len: size as usize,
        })
    }
}

struct TokenBuffer {
    bytes: Vec<usize>,
    len: usize,
}

impl TokenBuffer {
    fn get<T>(&self, offset: usize) -> io::Result<&T> {
        if offset
            .checked_add(size_of::<T>())
            .is_none_or(|end| end > self.len)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated token information",
            ));
        }
        let ptr = self
            .bytes
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(offset)
            .cast::<T>();
        if !ptr.is_aligned() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "misaligned token information",
            ));
        }
        // SAFETY: range and alignment are checked, and callers use only the
        // Win32 structure type matching the kernel output for this query.
        Ok(unsafe { &*ptr })
    }
}

pub(super) struct Impersonation {
    _thread_bound: std::marker::PhantomData<*mut ()>,
}

impl Impersonation {
    pub(super) fn enter(impersonate: impl FnOnce() -> io::Result<()>) -> io::Result<Self> {
        match AccessToken::thread_token(TOKEN_QUERY) {
            Err(err) if err.raw_os_error() == Some(ERROR_NO_TOKEN.0 as i32) => (),
            Err(err) => return Err(err),
            Ok(_) => {
                return Err(io::Error::other(
                    "thread already has an impersonation token",
                ))
            }
        }
        impersonate()?;
        Ok(Self {
            _thread_bound: std::marker::PhantomData,
        })
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: the guard is thread-bound and is created only after impersonation succeeds.
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    }
}

fn expect_buffer_probe(result: windows::core::Result<()>) -> io::Result<()> {
    match result.map_err(win_error) {
        Err(err) if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.0 as i32) => Ok(()),
        Err(err) => Err(err),
        Ok(()) => Err(io::Error::other("unexpected successful buffer size probe")),
    }
}

/// Resolves the machine-local token marker created by the installer.
pub fn elevation_marker_sid() -> io::Result<Sid> {
    let mut computer = [0u16; 16];
    let mut len = computer.len() as u32;
    // SAFETY: computer has room for len UTF-16 code units.
    unsafe { GetComputerNameW(Some(PWSTR(computer.as_mut_ptr())), &mut len) }.map_err(win_error)?;
    let mut account = computer[..len as usize].to_vec();
    account.extend(format!("\\{ELEVATION_MARKER_GROUP}").encode_utf16());
    account.push(0);
    let mut sid_size = 0;
    let mut domain_size = 0;
    let mut kind = SID_NAME_USE::default();
    // SAFETY: the account name is NUL terminated, and output lengths are writable.
    let result = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            None,
            &mut sid_size,
            None,
            &mut domain_size,
            &mut kind,
        )
    };
    expect_buffer_probe(result)?;
    let mut sid = vec![0u32; (sid_size as usize).div_ceil(size_of::<u32>())];
    let mut domain = vec![0u16; domain_size as usize];
    let sid = PSID(sid.as_mut_ptr().cast());
    // SAFETY: the buffers have the sizes requested by the previous call.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account.as_ptr()),
            Some(sid),
            &mut sid_size,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_size,
            &mut kind,
        )
    }
    .map_err(win_error)?;
    if kind != SidTypeAlias {
        return Err(io::Error::other("elevation marker is not a local group"));
    }
    // SAFETY: LookupAccountNameW wrote a valid SID into the still-live buffer.
    unsafe { Sid::from_raw(sid) }
}

/// Provisions the elevation marker as an empty local group. Run under the installer account.
pub fn ensure_elevation_marker_group() -> io::Result<Sid> {
    let mut name = wide(OsStr::new(ELEVATION_MARKER_GROUP))?;
    let group = LOCALGROUP_INFO_0 {
        lgrpi0_name: PWSTR(name.as_mut_ptr()),
    };
    // SAFETY: group is a level-0 record and its name is NUL terminated.
    let status = unsafe { NetLocalGroupAdd(PCWSTR::null(), 0, (&raw const group).cast(), None) };
    if status != 0 && status != NERR_GroupExists && status != ERROR_ALIAS_EXISTS.0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let mut buffer = std::ptr::null_mut();
    let mut read = 0;
    let mut total = 0;
    // SAFETY: the group name is NUL terminated and output pointers are writable.
    let status = unsafe {
        NetLocalGroupGetMembers(
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            0,
            &mut buffer,
            4096,
            &mut read,
            &mut total,
            None,
        )
    };
    if !buffer.is_null() {
        // SAFETY: the membership query allocated this buffer.
        unsafe { NetApiBufferFree(Some(buffer.cast())) };
    }
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if read != 0 || total != 0 {
        return Err(io::Error::other("elevation marker group contains members"));
    }
    elevation_marker_sid()
}

pub fn current_os_version() -> io::Result<OsVersion> {
    let mut version = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
        ..Default::default()
    };
    // SAFETY: the extended layout has the base structure prefix and carries its full size.
    unsafe { RtlGetVersion((&raw mut version).cast::<OSVERSIONINFOW>()) }
        .ok()
        .map_err(win_error)?;
    Ok(OsVersion {
        major: version.dwMajorVersion,
        minor: version.dwMinorVersion,
        build: version.dwBuildNumber,
        workstation: version.wProductType == VER_NT_WORKSTATION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_native_build_and_process_token() {
        let version = current_os_version().unwrap();
        assert!(version.build > 0);
        let identity = AccessToken::current_process().unwrap().identity().unwrap();
        assert_eq!(identity.user, identity.user.as_str().parse().unwrap());
        assert!(Sid::parse("S-1-5-18").unwrap().is_local_system());
        assert!(Sid::parse("not-a-sid").is_err());
    }
}

/// Starts a prevalidated consent UI using a duplicate of the interactive
/// user's token. Invoke on a dedicated blocking thread. The caller supplies
/// the protected UI path, working directory, and process/thread descriptors.
pub fn launch_high_integrity_consent(
    user: &AccessToken,
    launch: &ConsentLaunch<'_>,
) -> io::Result<OwnedHandle> {
    use std::mem::size_of_val;
    use windows::{
        core::{w, PWSTR},
        Win32::{
            Foundation::{GetLastError, SetLastError, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS},
            Security::{
                AdjustTokenPrivileges, DuplicateTokenEx, GetLengthSid, ImpersonateSelf,
                SetTokenInformation, TokenIntegrityLevel, TokenPrimary, TokenPrivileges,
                LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_DEFAULT,
                TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY, TOKEN_MANDATORY_LABEL,
                TOKEN_PRIVILEGES,
            },
            System::Threading::{
                CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
            },
        },
    };

    let identity = user.identity()?;
    if identity.session_id == 0
        || !identity.is_interactive()
        || identity.logon_sid().is_none()
        || identity
            .groups
            .iter()
            .any(|group| group.is_enabled() && group.sid.as_str() == "S-1-5-32-544")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected a non-administrative interactive token",
        ));
    }
    let image = wide(launch.image.as_os_str())?;
    let directory = wide(launch.directory.as_os_str())?;
    if !launch.image.is_absolute() || !launch.directory.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "consent UI requires absolute paths",
        ));
    }
    let mut command = super::validate_command_line(launch.image.as_os_str(), launch.args)?;
    let environment = consent_environment(launch.environment)?;
    let process_sd = super::SecurityDescriptor::from_sddl(launch.process_sddl)?;
    let thread_sd = super::SecurityDescriptor::from_sddl(launch.thread_sddl)?;
    let process_attributes = process_sd.attributes();
    let thread_attributes = thread_sd.attributes();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(w!("winsta0\\default").as_ptr().cast_mut()),
        ..Default::default()
    };
    let tcb = privilege_luid(w!("SeTcbPrivilege"))?;
    // SAFETY: impersonation only affects this thread and is reverted by the guard.
    let impersonation = Impersonation::enter(|| {
        unsafe { ImpersonateSelf(SecurityImpersonation) }.map_err(win_error)
    })?;
    let thread = AccessToken::thread_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: tcb,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: thread and privilege descriptor are valid. The call can succeed with NOT_ALL_ASSIGNED.
    unsafe {
        SetLastError(ERROR_SUCCESS);
        AdjustTokenPrivileges(thread.handle(), false, Some(&privileges), 0, None, None)
            .map_err(win_error)?;
        if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
            return Err(io::Error::from_raw_os_error(
                ERROR_NOT_ALL_ASSIGNED.0 as i32,
            ));
        }
    }

    let mut duplicate = HANDLE::default();
    // SAFETY: user is live and duplicate receives an owned primary token.
    unsafe {
        DuplicateTokenEx(
            user.handle(),
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut duplicate,
        )
    }
    .map_err(win_error)?;
    // SAFETY: DuplicateTokenEx transferred a valid handle.
    let duplicate = AccessToken(unsafe { owned(duplicate) });
    let mut high = PSID::default();
    // SAFETY: the SID output receives a LocalFree allocation.
    unsafe { ConvertStringSidToSidW(w!("S-1-16-12288"), &mut high) }.map_err(win_error)?;
    let _integrity_sid = LocalAllocation(high.0);
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: high,
            Attributes: 0x20,
        },
    };
    // SAFETY: label and SID are valid for the call and information length includes both.
    unsafe {
        SetTokenInformation(
            duplicate.handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of_val(&label) as u32 + GetLengthSid(high),
        )
    }
    .map_err(win_error)?;
    let check = duplicate.query(TokenIntegrityLevel)?;
    let label_sid = check.get::<TOKEN_MANDATORY_LABEL>(0)?.Label.Sid;
    // SAFETY: label_sid is part of the successful token information query.
    if unsafe { Sid::from_raw(label_sid) }?.as_str() != "S-1-16-12288"
        || !identity.matches_consent_identity(&duplicate.identity()?)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "duplicated user token changed unexpectedly",
        ));
    }
    let child_privileges = duplicate.query(TokenPrivileges)?;
    let count = *child_privileges.get::<u32>(0)? as usize;
    let allowed = [
        w!("SeChangeNotifyPrivilege"),
        w!("SeShutdownPrivilege"),
        w!("SeUndockPrivilege"),
        w!("SeIncreaseWorkingSetPrivilege"),
        w!("SeTimeZonePrivilege"),
    ]
    .map(privilege_luid)
    .into_iter()
    .collect::<io::Result<Vec<_>>>()?;
    for index in 0..count {
        let offset =
            offset_of!(TOKEN_PRIVILEGES, Privileges) + index * size_of::<LUID_AND_ATTRIBUTES>();
        let luid = child_privileges.get::<LUID_AND_ATTRIBUTES>(offset)?.Luid;
        if !allowed.contains(&luid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "consent token has unexpected privileges",
            ));
        }
    }

    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: all inputs and security descriptors are live. Handle inheritance is disabled.
    let result = unsafe {
        CreateProcessAsUserW(
            Some(duplicate.handle()),
            PCWSTR(image.as_ptr()),
            Some(PWSTR(command.as_mut_ptr())),
            Some(&process_attributes),
            Some(&thread_attributes),
            false,
            CREATE_UNICODE_ENVIRONMENT,
            Some(environment.as_ptr().cast()),
            PCWSTR(directory.as_ptr()),
            &startup,
            &mut process,
        )
    };
    drop(impersonation);
    drop(thread);
    result.map_err(win_error)?;
    // SAFETY: successful launch transferred both handle ownerships.
    drop(unsafe { owned(process.hThread) });
    Ok(unsafe { owned(process.hProcess) })
}

pub struct ConsentLaunch<'a> {
    pub image: &'a std::path::Path,
    pub args: &'a [std::ffi::OsString],
    pub directory: &'a std::path::Path,
    /// Trusted environment entries built by the caller for the consent UI.
    pub environment: &'a [(std::ffi::OsString, std::ffi::OsString)],
    pub process_sddl: &'a str,
    pub thread_sddl: &'a str,
}

fn consent_environment(
    entries: &[(std::ffi::OsString, std::ffi::OsString)],
) -> io::Result<Vec<u16>> {
    let mut sorted = std::collections::BTreeMap::new();
    for (key, value) in entries {
        let key_wide = wide(key)?;
        if key.is_empty() || key_wide.contains(&u16::from(b'=')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid consent environment name",
            ));
        }
        let previous = sorted.insert(
            key.to_string_lossy().to_uppercase(),
            (key_wide, wide(value)?),
        );
        if previous.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duplicate consent environment name",
            ));
        }
    }
    let mut block = Vec::new();
    for (mut key, value) in sorted.into_values() {
        *key.last_mut().expect("NUL-terminated key") = u16::from(b'=');
        block.extend(key);
        block.extend(value);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn privilege_luid(name: PCWSTR) -> io::Result<windows::Win32::Foundation::LUID> {
    use windows::Win32::Security::LookupPrivilegeValueW;
    let mut luid = Default::default();
    // SAFETY: name is an OS privilege constant and luid is writable.
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), name, &mut luid) }.map_err(win_error)?;
    Ok(luid)
}

#[cfg(test)]
mod consent_identity_tests {
    use super::*;

    #[test]
    fn consent_preserves_every_non_label_group() {
        let group = |sid: &str, attributes| GroupSid {
            sid: Sid(sid.to_owned()),
            attributes,
        };
        let source = TokenIdentity {
            user: Sid("S-1-5-21-1-2-3-1001".into()),
            groups: vec![group("S-1-5-4", 4), group("S-1-16-8192", 0x60)],
            session_id: 3,
            logon_luid: LogonLuid { high: 1, low: 2 },
        };
        let mut high = source.clone();
        high.groups[1] = group("S-1-16-12288", 0x60);
        assert!(source.matches_consent_identity(&high));
        high.groups.push(group("S-1-5-32-544", 0x24));
        assert!(!source.matches_consent_identity(&high));
        high.groups.pop();
        high.groups[0].attributes = 0x10;
        assert!(!source.matches_consent_identity(&high));
        high.groups[0] = source.groups[0].clone();
        high.logon_luid.low += 1;
        assert!(!source.matches_consent_identity(&high));
    }
}
