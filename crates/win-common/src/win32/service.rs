use super::{wide, win_error};
use std::{ffi::OsStr, io, mem::size_of, slice};
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::ERROR_SERVICE_ALREADY_RUNNING,
        System::Services::{
            ChangeServiceConfig2W, CloseServiceHandle, OpenSCManagerW, OpenServiceW,
            QueryServiceStatusEx, StartServiceW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CHANGE_CONFIG,
            SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS,
            SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_PROCESS,
            SERVICE_STOPPED,
        },
    },
};

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns an SCM handle.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open(name: &str, access: u32) -> io::Result<Handle> {
    let name = wide(OsStr::new(name))?;
    // SAFETY: null machine/database arguments select the local active SCM database.
    let scm = Handle(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(win_error)?,
    );
    // SAFETY: SCM is live and name is NUL terminated.
    unsafe { OpenServiceW(scm.0, PCWSTR(name.as_ptr()), access) }
        .map(Handle)
        .map_err(win_error)
}

pub fn configure_service_recovery(name: &str) -> io::Result<()> {
    let service = open(name, SERVICE_CHANGE_CONFIG | SERVICE_START)?;
    let mut actions = [5_000, 15_000, 30_000].map(|delay| SC_ACTION {
        Type: SC_ACTION_RESTART,
        Delay: delay,
    });
    let config = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: the handle has configuration access and all configuration pointers remain live.
    unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some((&raw const config).cast()),
        )
    }
    .map_err(win_error)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceStatus {
    pub state: SERVICE_STATUS_CURRENT_STATE,
    pub process_id: u32,
}

impl ServiceStatus {
    pub fn is_running(self) -> bool {
        self.state == SERVICE_RUNNING
    }
}

fn query(service: &Handle) -> io::Result<ServiceStatus> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: the byte slice covers aligned, initialized storage for SERVICE_STATUS_PROCESS.
    unsafe {
        let bytes = slice::from_raw_parts_mut(
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>(),
        );
        QueryServiceStatusEx(service.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed)
    }
    .map_err(win_error)?;
    Ok(ServiceStatus {
        state: status.dwCurrentState,
        process_id: status.dwProcessId,
    })
}

pub fn service_status(name: &str) -> io::Result<ServiceStatus> {
    query(&open(name, SERVICE_QUERY_STATUS)?)
}

/// Requests a start only if SCM reports the peer is stopped.
pub fn start_peer_if_stopped(name: &str) -> io::Result<bool> {
    let service = open(name, SERVICE_QUERY_STATUS | SERVICE_START)?;
    if query(&service)?.state != SERVICE_STOPPED {
        return Ok(false);
    }
    // SAFETY: service is open with SERVICE_START and receives no arguments.
    match unsafe { StartServiceW(service.0, None) }.map_err(win_error) {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING.0 as i32) => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}
