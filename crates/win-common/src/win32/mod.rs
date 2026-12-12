mod acl;
mod file;
mod pipe;
mod signature;
mod token;

pub use acl::create_system_staging_dir;
pub use file::LockedFile;
pub use pipe::{cancel_pipe_io, PipeEndpoint, PipePeer, ServicePeer};
pub use signature::{Publisher, SignatureError, SignatureSource};
pub use token::{
    current_os_version, elevation_marker_sid, ensure_elevation_marker_group,
    launch_high_integrity_consent, AccessToken, ConsentLaunch, GroupSid, LogonLuid, Sid,
    TokenIdentity, ELEVATION_MARKER_GROUP,
};

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows::core::Error;
use windows::Win32::{
    Foundation::{LocalFree, HANDLE, HLOCAL},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES,
    },
};

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut utf16: Vec<_> = value.encode_wide().collect();
    if utf16.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "embedded NUL"));
    }
    utf16.push(0);
    Ok(utf16)
}

fn win_error(error: Error) -> io::Error {
    let code = error.code().0;
    if (code as u32) >> 16 == 0x8007 {
        io::Error::from_raw_os_error(code & 0xffff)
    } else {
        io::Error::other(error)
    }
}

fn raw(handle: &impl AsRawHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}

/// # Safety
/// The caller transfers ownership of a valid handle closed by CloseHandle.
unsafe fn owned(handle: HANDLE) -> OwnedHandle {
    // SAFETY: the caller transfers a valid, owned Win32 handle.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: only pointers returned by LocalAlloc-based APIs are stored.
            unsafe { LocalFree(Some(HLOCAL(self.0))) };
        }
    }
}

struct SecurityDescriptor(LocalAllocation);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl))?;
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: text is NUL terminated and sd receives a LocalFree allocation.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows::core::PCWSTR(text.as_ptr()),
                1,
                &mut sd,
                None,
            )
        }
        .map_err(win_error)?;
        Ok(Self(LocalAllocation(sd.0)))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        }
    }
}

mod command_line;
pub mod local_gpo;
mod msi;
mod service;

pub use command_line::{build_command_line, split_command_line, validate_command_line};
pub use msi::{inspect_msi, MsiCustomAction, MsiInspection};
pub use service::{
    configure_service_recovery, service_status, start_peer_if_stopped, ServiceStatus,
};
