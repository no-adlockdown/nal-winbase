use super::{acl, owned, raw, wide, win_error, AccessToken, Publisher, SignatureError};
use crate::{parse_executable_version, sha256_reader, ExecutableVersion, ExtendedFileId, FileId};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    mem::size_of,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::{GENERIC_READ, HANDLE},
        Storage::FileSystem::{
            CreateFileW, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
            GetFileType, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
            FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_SEQUENTIAL_SCAN, FILE_ID_INFO,
            FILE_NAME_NORMALIZED, FILE_SHARE_READ, FILE_TYPE_DISK, GETFINALPATHNAMEBYHANDLE_FLAGS,
            OPEN_EXISTING, VOLUME_NAME_DOS,
        },
    },
};

/// An open disk file that denies write and delete sharing while this value lives.
#[derive(Debug)]
pub struct LockedFile {
    file: File,
}

impl LockedFile {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an absolute file path",
            ));
        }
        let path = wide(path.as_os_str())?;
        // SAFETY: path is NUL terminated and no optional pointers are used.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                None,
            )
        }
        .map_err(win_error)?;
        // SAFETY: CreateFileW transferred ownership of the returned handle.
        let file = Self {
            file: File::from(unsafe { owned(handle) }),
        };
        // SAFETY: the file owns a live file handle.
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK
            || file.information()?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular disk file",
            ));
        }
        Ok(file)
    }

    /// Opens the target using the supplied client's authority.
    pub fn open_as(path: impl AsRef<Path>, client: &AccessToken) -> io::Result<Self> {
        client.as_user(|| Self::open(path))
    }

    pub fn file_id(&self) -> io::Result<FileId> {
        let info = self.information()?;
        Ok(FileId {
            volume_serial_number: info.dwVolumeSerialNumber,
            file_index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        })
    }

    /// Retrieves the 128-bit file identifier, including for ReFS volumes.
    pub fn extended_file_id(&self) -> io::Result<ExtendedFileId> {
        let mut info = FILE_ID_INFO::default();
        // SAFETY: info is writable, correctly sized storage for FileIdInfo.
        unsafe {
            GetFileInformationByHandleEx(
                self.handle(),
                FileIdInfo,
                (&raw mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        }
        .map_err(win_error)?;
        Ok(ExtendedFileId {
            volume_serial_number: info.VolumeSerialNumber,
            file_id: info.FileId.Identifier,
        })
    }

    pub fn hard_link_count(&self) -> io::Result<u32> {
        Ok(self.information()?.nNumberOfLinks)
    }

    pub fn final_path(&self) -> io::Result<PathBuf> {
        self.final_path_with(VOLUME_NAME_DOS)
    }

    pub fn sha256(&mut self) -> io::Result<[u8; 32]> {
        self.file.seek(SeekFrom::Start(0))?;
        sha256_reader(&mut self.file)
    }

    pub fn copy_to(&mut self, mut writer: impl Write) -> io::Result<u64> {
        self.file.seek(SeekFrom::Start(0))?;
        io::copy(&mut self.file, &mut writer)
    }

    /// Reads PE version metadata from the locked handle with a caller-supplied
    /// maximum image size.
    pub fn executable_version(
        &mut self,
        max_image_bytes: usize,
    ) -> io::Result<Option<ExecutableVersion>> {
        let size = self.file.metadata()?.len();
        if size > max_image_bytes as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PE image exceeds size limit",
            ));
        }
        self.file.seek(SeekFrom::Start(0))?;
        let mut image = Vec::new();
        (&mut self.file).take(size).read_to_end(&mut image)?;
        if image.len() as u64 != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        parse_executable_version(&image)
    }

    pub fn verify_authenticode(&mut self) -> Result<Publisher, SignatureError> {
        self.file.seek(SeekFrom::Start(0))?;
        let path = self.final_path()?;
        super::signature::verify(self.handle(), &path)
    }

    /// Checks the file and its normalized ancestor chain using the supplied user token.
    /// UNC paths always require staging. Treat an error as an indeterminate result.
    pub fn is_user_writable(&self, user: &AccessToken) -> io::Result<bool> {
        acl::is_user_writable(self, user)
    }

    fn information(&self) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: self owns a live handle and info is writable.
        unsafe { GetFileInformationByHandle(self.handle(), &mut info) }.map_err(win_error)?;
        Ok(info)
    }

    pub(super) fn final_path_with(
        &self,
        volume: GETFINALPATHNAMEBYHANDLE_FLAGS,
    ) -> io::Result<PathBuf> {
        let mut buffer = vec![0u16; 512];
        loop {
            // SAFETY: self owns the handle and Windows gets a writable UTF-16 slice.
            let length = unsafe {
                GetFinalPathNameByHandleW(
                    self.handle(),
                    &mut buffer,
                    GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | volume.0),
                )
            } as usize;
            if length == 0 {
                return Err(io::Error::last_os_error());
            }
            if length < buffer.len() {
                return Ok(std::ffi::OsString::from_wide(&buffer[..length]).into());
            }
            buffer.resize(length + 1, 0);
        }
    }

    pub(super) fn handle(&self) -> HANDLE {
        raw(&self.file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn locks_file_and_reads_bound_metadata() {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "nal-winbase-{}-{timestamp}.tmp",
            std::process::id()
        ));
        fs::write(&path, b"abc").unwrap();
        let mut file = LockedFile::open(&path).unwrap();
        let duplicate = LockedFile::open(file.final_path().unwrap()).unwrap();
        assert_eq!(file.file_id().unwrap(), duplicate.file_id().unwrap());
        assert_eq!(
            file.extended_file_id().unwrap(),
            duplicate.extended_file_id().unwrap()
        );
        assert_eq!(
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap_err()
                .raw_os_error(),
            Some(32)
        );
        assert_eq!(file.sha256().unwrap(), sha256_reader(&b"abc"[..]).unwrap());
        assert!(file.executable_version(2).is_err());
        assert!(file.verify_authenticode().is_err());
        let user = AccessToken::current_user().unwrap();
        assert!(file.is_user_writable(&user).unwrap());
        drop(duplicate);
        drop(file);
        fs::remove_file(path).unwrap();
    }
}
