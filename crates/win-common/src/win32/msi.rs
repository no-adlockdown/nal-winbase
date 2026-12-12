use super::{wide, LockedFile, Publisher, SignatureError};
use std::{io, path::Path};
use windows::{
    core::{w, PCWSTR, PWSTR},
    Win32::{
        Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
        System::ApplicationInstallationAndServicing::{
            MsiCloseHandle, MsiDatabaseIsTablePersistentW, MsiDatabaseOpenViewW, MsiOpenDatabaseW,
            MsiRecordGetInteger, MsiRecordGetStringW, MsiViewExecute, MsiViewFetch,
            MSICONDITION_NONE, MSICONDITION_TRUE, MSIHANDLE,
        },
    },
};

#[derive(Debug)]
pub struct MsiInspection {
    pub has_custom_action_table: bool,
    pub has_binary_table: bool,
    pub custom_actions: Vec<MsiCustomAction>,
    pub signature: Result<Publisher, SignatureError>,
}

#[derive(Debug)]
pub struct MsiCustomAction {
    pub name: String,
    pub action_type: i32,
    pub source: String,
    pub source_in_binary_table: bool,
}

#[derive(Default)]
struct InstallerHandle(MSIHANDLE);

impl Drop for InstallerHandle {
    fn drop(&mut self) {
        if self.0 != MSIHANDLE::default() {
            // SAFETY: the installer API transferred ownership of this handle.
            unsafe { MsiCloseHandle(self.0) };
        }
    }
}

fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS.0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn table(db: &InstallerHandle, name: PCWSTR) -> io::Result<bool> {
    // SAFETY: db is a live read-only database and name is a static UTF-16 string.
    match unsafe { MsiDatabaseIsTablePersistentW(db.0, name) } {
        MSICONDITION_TRUE => Ok(true),
        MSICONDITION_NONE => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid MSI table state",
        )),
    }
}

fn text(record: &InstallerHandle, field: u32) -> io::Result<String> {
    // MSI identifiers and Source fields in the queried tables are bounded.
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    // SAFETY: record is live and buffer has the advertised capacity.
    check(unsafe {
        MsiRecordGetStringW(
            record.0,
            field,
            Some(PWSTR(buffer.as_mut_ptr())),
            Some(&mut len),
        )
    })?;
    String::from_utf16(&buffer[..len as usize]).map_err(io::Error::other)
}

fn query(
    db: &InstallerHandle,
    sql: PCWSTR,
    mut row: impl FnMut(&InstallerHandle) -> io::Result<()>,
) -> io::Result<()> {
    let mut view = InstallerHandle::default();
    // SAFETY: database is live and SQL is a fixed NUL-terminated SELECT.
    check(unsafe { MsiDatabaseOpenViewW(db.0, sql, &mut view.0) })?;
    // SAFETY: view is live and the query has no parameters.
    check(unsafe { MsiViewExecute(view.0, MSIHANDLE::default()) })?;
    loop {
        let mut record = InstallerHandle::default();
        // SAFETY: view is live and the output slot receives an owned record.
        let status = unsafe { MsiViewFetch(view.0, &mut record.0) };
        if status == ERROR_NO_MORE_ITEMS.0 {
            return Ok(());
        }
        check(status)?;
        row(&record)?;
    }
}

/// Inspects a locked MSI database using read-only SELECTs. Signature status
/// refers to the package, distinct from the contents of individual streams.
pub fn inspect_msi(path: impl AsRef<Path>) -> io::Result<MsiInspection> {
    let mut file = LockedFile::open(path)?;
    let path = wide(file.final_path()?.as_os_str())?;
    let mut db = InstallerHandle::default();
    // SAFETY: path is NUL terminated and a null persistence argument is MSIDBOPEN_READONLY.
    check(unsafe { MsiOpenDatabaseW(PCWSTR(path.as_ptr()), PCWSTR::null(), &mut db.0) })?;
    let has_custom_action_table = table(&db, w!("CustomAction"))?;
    let has_binary_table = table(&db, w!("Binary"))?;
    let mut binaries = std::collections::HashSet::new();
    if has_binary_table && has_custom_action_table {
        query(&db, w!("SELECT `Name` FROM `Binary`"), |record| {
            if binaries.len() >= 16_384 {
                return Err(table_too_large());
            }
            binaries.insert(text(record, 1)?);
            Ok(())
        })?;
    }
    let mut custom_actions = Vec::new();
    if has_custom_action_table {
        query(
            &db,
            w!("SELECT `Action`, `Type`, `Source` FROM `CustomAction`"),
            |record| {
                if custom_actions.len() >= 16_384 {
                    return Err(table_too_large());
                }
                // SAFETY: the live record's second column is the CustomAction type.
                let action_type = unsafe { MsiRecordGetInteger(record.0, 2) };
                if action_type < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing MSI custom action type",
                    ));
                }
                let source = text(record, 3)?;
                custom_actions.push(MsiCustomAction {
                    name: text(record, 1)?,
                    action_type,
                    source_in_binary_table: action_type & 0x30 == 0 && binaries.contains(&source),
                    source,
                });
                Ok(())
            },
        )?;
    }
    Ok(MsiInspection {
        has_custom_action_table,
        has_binary_table,
        custom_actions,
        signature: file.verify_authenticode(),
    })
}

fn table_too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "MSI inspection table exceeds row limit",
    )
}
