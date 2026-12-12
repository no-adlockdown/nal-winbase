use super::token::Impersonation;
use super::{
    owned, raw, wide, win_error, AccessToken, LockedFile, SecurityDescriptor, TokenIdentity,
};
use std::{
    ffi::{OsStr, OsString},
    io,
    mem::size_of,
    os::windows::{ffi::OsStringExt, io::OwnedHandle},
    path::PathBuf,
};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{FILETIME, HANDLE, WAIT_TIMEOUT},
        Security::TOKEN_QUERY,
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
            FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IMPERSONATION,
            SECURITY_SQOS_PRESENT,
        },
        System::{
            Pipes::{
                CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeClientSessionId,
                GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
                ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_TYPE_BYTE, PIPE_WAIT,
            },
            Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
                SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
                SERVICE_STATUS_PROCESS, SERVICE_WIN32_OWN_PROCESS,
            },
            Threading::{
                GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
                PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            },
            IO::CancelIoEx,
        },
    },
};

const BROKER_SDDL: &str = "O:SYG:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x12018b;;;IU)S:(ML;;NW;;;ME)";
const INTERNAL_SDDL: &str = "O:SYG:SYD:P(A;;GA;;;SY)S:(ML;;NW;;;ME)";
const MAX_INSTANCES: u32 = 16;
const PIPE_BUFFER: u32 = 65536 + 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PipeEndpoint {
    Broker,
    Internal,
    InternalV2,
}

impl PipeEndpoint {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Broker => r"\\.\pipe\NAL.Broker.v1",
            Self::InternalV2 => r"\\.\pipe\NAL.Internal.v2",
            Self::Internal => r"\\.\pipe\NAL.Internal.v1",
        }
    }

    fn sddl(self) -> &'static str {
        match self {
            Self::Broker => BROKER_SDDL,
            Self::Internal | Self::InternalV2 => INTERNAL_SDDL,
        }
    }

    /// The first instance must be created with an exclusive name claim.
    pub fn first_instance(self) -> io::Result<NamedPipeServer> {
        self.create(true)
    }

    /// Creates another instance while a pipe of the same name is still held.
    pub fn next_instance(self, _existing: &NamedPipeServer) -> io::Result<NamedPipeServer> {
        // Requiring a reference keeps the name claimed for the wrapper in win-ipc.
        self.create(false)
    }

    fn create(self, first: bool) -> io::Result<NamedPipeServer> {
        create_server(self.name(), self.sddl(), first)
    }

    /// Opens a local overlapped client with static, local impersonation and
    /// individual access rights that exclude FILE_CREATE_PIPE_INSTANCE.
    pub fn open_client(self) -> io::Result<NamedPipeClient> {
        open_client(self.name())
    }

    /// Verifies the server before the caller writes anything to the pipe.
    pub fn verify_server(self, pipe: &NamedPipeClient, broker: &ServicePeer) -> io::Result<()> {
        if broker.name != "NalBroker" || (self != Self::Broker && broker.image.is_none()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid broker service expectation",
            ));
        }
        let handle = raw(pipe);
        let mut pid = 0;
        let mut session = 0;
        // SAFETY: pipe holds a live client handle and both outputs are writable.
        unsafe {
            GetNamedPipeServerProcessId(handle, &mut pid)
                .and_then(|()| GetNamedPipeServerSessionId(handle, &mut session))
        }
        .map_err(win_error)?;
        if pid == 0 || session != 0 {
            return Err(permission("pipe server is outside the service session"));
        }
        broker.verify(pid, None)
    }
}

fn create_server(name: &str, sddl: &str, first: bool) -> io::Result<NamedPipeServer> {
    let name = wide(OsStr::new(name))?;
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let attrs = sd.attributes();
    let mut flags = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        flags |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: the pipe name is NUL terminated and attrs borrows a live descriptor.
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            flags,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_INSTANCES,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            Some(&attrs),
        )
    };
    if handle.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: handle is a newly owned overlapped pipe server handle.
    unsafe { NamedPipeServer::from_raw_handle(handle.0) }
}

fn open_client(name: &str) -> io::Result<NamedPipeClient> {
    let name = wide(OsStr::new(name))?;
    // SAFETY: the pipe name is NUL terminated and no optional pointers are present.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0,
            Default::default(),
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            None,
        )
    }
    .map_err(win_error)?;
    // SAFETY: CreateFileW transferred ownership of an overlapped pipe handle.
    unsafe { NamedPipeClient::from_raw_handle(handle.0) }
}

#[derive(Debug)]
pub struct PipePeer {
    process: OwnedHandle,
    pid: u32,
    creation_time: u64,
    pub identity: TokenIdentity,
    pub token: AccessToken,
}

impl PipePeer {
    /// Captures the security context for the pipe data just read. This function
    /// is synchronous so impersonation never spans a task suspension.
    pub fn capture(pipe: &NamedPipeServer) -> io::Result<Self> {
        let handle = raw(pipe);
        let mut pid = 0;
        let mut session = 0;
        // SAFETY: pipe owns the connected handle and both output locations are writable.
        unsafe {
            GetNamedPipeClientProcessId(handle, &mut pid)
                .and_then(|()| GetNamedPipeClientSessionId(handle, &mut session))
        }
        .map_err(win_error)?;
        let process = open_process(pid)?;
        let token = {
            let _impersonation = Impersonation::enter(|| {
                // SAFETY: the live server handle has received data from the connected client.
                unsafe { ImpersonateNamedPipeClient(handle) }.map_err(win_error)
            })?;
            AccessToken::impersonated_client()?
        };
        token.validate_pipe_token()?;
        let identity = token.identity()?;
        let primary = AccessToken::for_process(raw(&process), TOKEN_QUERY)?.identity()?;
        if identity.session_id != session
            || primary.session_id != session
            || identity.user != primary.user
            || identity.logon_luid != primary.logon_luid
        {
            return Err(permission(
                "pipe identity does not match the connecting process and session",
            ));
        }
        let creation_time = creation_time(raw(&process))?;
        ensure_running(&process)?;
        Ok(Self {
            process,
            pid,
            creation_time,
            identity,
            token,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Creation time as a Windows FILETIME (100 ns units since 1601 UTC).
    pub fn creation_time(&self) -> u64 {
        self.creation_time
    }
}

/// A locally installed service identity to verify via the SCM.
#[derive(Clone, Debug)]
pub struct ServicePeer {
    name: String,
    image: Option<PathBuf>,
}

impl ServicePeer {
    /// External broker clients verify the service PID reported by SCM.
    pub fn broker() -> Self {
        Self {
            name: "NalBroker".into(),
            image: None,
        }
    }

    pub fn internal_broker(image: impl Into<PathBuf>) -> io::Result<Self> {
        Self::with_image("NalBroker", image.into())
    }

    pub fn internal_agent(image: impl Into<PathBuf>) -> io::Result<Self> {
        Self::with_image("NalAgent", image.into())
    }

    /// Verifies the SYSTEM client of the internal broker endpoint.
    pub fn verify_agent(&self, client: &PipePeer) -> io::Result<()> {
        if self.name != "NalAgent" || self.image.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected the installed NalAgent service",
            ));
        }
        if client.identity.session_id != 0 || !client.identity.user.is_local_system() {
            return Err(permission(
                "internal pipe client must run as LocalSystem in session 0",
            ));
        }
        self.verify(client.pid, Some(&client.process))
    }

    fn with_image(name: &str, image: PathBuf) -> io::Result<Self> {
        if !image.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an absolute installed service image path",
            ));
        }
        Ok(Self {
            name: name.to_owned(),
            image: Some(image),
        })
    }

    fn verify(&self, pid: u32, process: Option<&OwnedHandle>) -> io::Result<()> {
        let name = wide(OsStr::new(&self.name))?;
        // SAFETY: null names select the local active service control manager.
        let scm = ServiceHandle(
            unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
                .map_err(win_error)?,
        );
        // SAFETY: the SCM handle is live and name is NUL terminated.
        let service = ServiceHandle(
            unsafe { OpenServiceW(scm.0, PCWSTR(name.as_ptr()), SERVICE_QUERY_STATUS) }
                .map_err(win_error)?,
        );
        service.check_pid(pid)?;
        if let Some(path) = &self.image {
            let opened;
            let process = match process {
                Some(process) => process,
                None => {
                    opened = open_process(pid)?;
                    &opened
                }
            };
            let actual = LockedFile::open(image_path(raw(process))?)?;
            let expected = LockedFile::open(path)?;
            if actual.final_path()? != expected.final_path()?
                || actual.extended_file_id()? != expected.extended_file_id()?
            {
                return Err(permission(
                    "pipe peer does not match the installed service image",
                ));
            }
            ensure_running(process)?;
            service.check_pid(pid)?;
        }
        Ok(())
    }
}

struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    fn check_pid(&self, pid: u32) -> io::Result<()> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        // SAFETY: a writable byte slice spans exactly one aligned status structure.
        // The bytes of the plain Win32 structure are initialized.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(
                (&raw mut status).cast(),
                size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        // SAFETY: self holds a live service handle and the outputs are writable.
        unsafe { QueryServiceStatusEx(self.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed) }
            .map_err(win_error)?;
        if status.dwCurrentState == SERVICE_RUNNING
            && status.dwProcessId == pid
            && status.dwServiceType.contains(SERVICE_WIN32_OWN_PROCESS)
        {
            Ok(())
        } else {
            Err(permission(
                "pipe peer does not match the running SCM service",
            ))
        }
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: this value owns an SCM handle created by OpenSCManagerW/OpenServiceW.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_process(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the PID comes from the kernel, and no output pointers are used.
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    }
    .map_err(win_error)?;
    // SAFETY: OpenProcess transferred ownership of the process handle.
    Ok(unsafe { owned(process) })
}

fn ensure_running(process: &OwnedHandle) -> io::Result<()> {
    // SAFETY: process is a live handle with SYNCHRONIZE access and the wait is nonblocking.
    if unsafe { WaitForSingleObject(raw(process), 0) } != WAIT_TIMEOUT {
        return Err(permission("pipe peer process is no longer running"));
    }
    Ok(())
}

fn image_path(process: HANDLE) -> io::Result<PathBuf> {
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    // SAFETY: path has capacity for len UTF-16 code units, process is live.
    unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(path.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(win_error)?;
    Ok(PathBuf::from(OsString::from_wide(&path[..len as usize])))
}

fn creation_time(process: HANDLE) -> io::Result<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: process is live and each output points to a separate writable value.
    unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) }
        .map_err(win_error)?;
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

fn permission(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Cancels pending overlapped I/O before dropping a connection on timeout.
pub fn cancel_pipe_io(pipe: &impl std::os::windows::io::AsHandle) {
    // SAFETY: pipe supplies a live borrowed handle and NULL selects pending
    // operations on this handle. The runtime owns their buffers until completion.
    let _ = unsafe { CancelIoEx(raw(&pipe.as_handle()), None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn checks_first_instance_and_captures_kernel_client_identity() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let current = AccessToken::current_process().unwrap().identity().unwrap();
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!(
                r"\\.\pipe\NAL.Winbase.Test.{}.{timestamp}",
                std::process::id()
            );
            let sddl = format!("D:P(A;;GA;;;{})", current.user);
            let mut server = create_server(&name, &sddl, true).unwrap();
            let duplicate = create_server(&name, &sddl, true).unwrap_err();
            assert_eq!(duplicate.kind(), io::ErrorKind::PermissionDenied);

            let mut client = open_client(&name).unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                server.connect().await.unwrap();
                client.write_u8(42).await.unwrap();
                assert_eq!(server.read_u8().await.unwrap(), 42);
                let peer = PipePeer::capture(&server).unwrap();
                assert_eq!(peer.pid(), std::process::id());
                assert_eq!(peer.identity.user, current.user);
                assert_eq!(peer.identity.session_id, current.session_id);
                assert_eq!(peer.identity.logon_luid, current.logon_luid);
                assert!(peer.creation_time() > 0);
            })
            .await
            .unwrap();
            cancel_pipe_io(&server);
        });
    }
}
