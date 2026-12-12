#![deny(unsafe_op_in_unsafe_fn)]

use pelite::resources::{version_info::VersionInfo, FindError};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

#[cfg(windows)]
mod win32;
#[cfg(windows)]
pub use win32::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileId {
    pub volume_serial_number: u32,
    pub file_index: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtendedFileId {
    pub volume_serial_number: u64,
    pub file_id: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutableVersion {
    pub product_name: Option<String>,
    pub file_version: Option<String>,
    pub original_filename: Option<String>,
    pub fixed_file_version: Option<[u16; 4]>,
}

/// Reads VERSIONINFO from a PE file image. Uses the first advertised translation
/// and exposes the numeric version independently of the localized strings.
pub fn parse_executable_version(image: &[u8]) -> io::Result<Option<ExecutableVersion>> {
    let image = pelite::PeFile::from_bytes(image).map_err(io::Error::other)?;
    let resources = match image.resources() {
        Ok(resources) => resources,
        Err(pelite::Error::Null) => return Ok(None),
        Err(error) => return Err(io::Error::other(error)),
    };
    match resources.version_info() {
        Ok(info) => Ok(Some(executable_version(info))),
        Err(FindError::NotFound) => Ok(None),
        Err(error) => Err(io::Error::other(error)),
    }
}

fn executable_version(info: VersionInfo<'_>) -> ExecutableVersion {
    let language = info.translation().first().copied().or_else(|| {
        info.file_info()
            .strings
            .keys()
            .copied()
            .min_by_key(|lang| (lang.lang_id, lang.charset_id))
    });
    let get = |key| language.and_then(|lang| info.value(lang, key));
    ExecutableVersion {
        product_name: get("ProductName"),
        file_version: get("FileVersion"),
        original_filename: get("OriginalFilename"),
        fixed_file_version: info
            .fixed()
            .filter(|version| version.dwSignature == 0xfeef04bd)
            .map(|info| {
                let version = info.dwFileVersion;
                // VS_VERSION stores the low and high words of each DWORD in order.
                [version.Major, version.Minor, version.Patch, version.Build]
            }),
    }
}

/// Computes SHA-256 from the reader's current position through EOF.
pub fn sha256_reader(mut reader: impl Read) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    io::copy(&mut reader, &mut hash)?;
    Ok(hash.finalize().into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OsVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub workstation: bool,
}

impl OsVersion {
    pub fn is_windows_10(self) -> bool {
        self.workstation && (self.major, self.minor) == (10, 0) && self.build < 22000
    }

    pub fn is_windows_11(self) -> bool {
        self.workstation && (self.major, self.minor) == (10, 0) && self.build >= 22000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_bytes_and_propagates_read_errors() {
        assert_eq!(
            sha256_reader(&b"abc"[..]).unwrap(),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        struct BrokenReader;
        impl Read for BrokenReader {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        assert_eq!(
            sha256_reader(BrokenReader).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn extracts_versioninfo_from_pe_resource() {
        fn block(key: &str, value: &[u16], text: bool, children: &[Vec<u16>]) -> Vec<u16> {
            let mut words = vec![
                0,
                if text { value.len() } else { value.len() * 2 } as u16,
                u16::from(text),
            ];
            words.extend(key.encode_utf16().chain([0]));
            words.resize(words.len().next_multiple_of(2), 0);
            words.extend_from_slice(value);
            for child in children {
                words.resize(words.len().next_multiple_of(2), 0);
                words.extend_from_slice(child);
            }
            words[0] = (words.len() * 2) as u16;
            words
        }
        fn string(key: &str, value: &str) -> Vec<u16> {
            block(
                key,
                &value.encode_utf16().chain([0]).collect::<Vec<_>>(),
                true,
                &[],
            )
        }
        let strings = block(
            "040904B0",
            &[],
            true,
            &[
                string("ProductName", "NAL test"),
                string("FileVersion", "1.2.3.4"),
                string("OriginalFilename", "test.exe"),
            ],
        );
        let translation = block("Translation", &[0x409, 0x4b0], false, &[]);
        let mut fixed = [0u16; 26];
        fixed[..8].copy_from_slice(&[0x04bd, 0xfeef, 0, 1, 2, 1, 4, 3]);
        let versioninfo = block(
            "VS_VERSION_INFO",
            &fixed,
            false,
            &[
                block("StringFileInfo", &[], true, &[strings]),
                block("VarFileInfo", &[], true, &[translation]),
            ],
        );
        let version: Vec<u8> = versioninfo.into_iter().flat_map(u16::to_le_bytes).collect();

        // Minimal PE32+ with one resource section, containing RT_VERSION/1/0x409.
        let mut pe = vec![0u8; 0x600];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x188..0x18d].copy_from_slice(b".rsrc");
        for (offset, value) in [
            (0x84, 0x8664u16),
            (0x86, 1),
            (0x94, 0xf0),
            (0x98, 0x20b),
            (0x20e, 1),
            (0x226, 1),
            (0x23e, 1),
        ] {
            pe[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (0x3c, 0x80u32),
            (0xb8, 0x1000),
            (0xbc, 0x200),
            (0xd0, 0x2000),
            (0xd4, 0x200),
            (0x104, 16),
            (0x118, 0x1000),
            (0x11c, 0x400),
            (0x190, 0x400),
            (0x194, 0x1000),
            (0x198, 0x400),
            (0x19c, 0x200),
            (0x210, 16),
            (0x214, 0x80000018),
            (0x228, 1),
            (0x22c, 0x80000030),
            (0x240, 0x409),
            (0x244, 0x48),
            (0x248, 0x1060),
            (0x24c, version.len() as u32),
        ] {
            pe[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        pe[0x260..0x260 + version.len()].copy_from_slice(&version);

        assert_eq!(
            parse_executable_version(&pe).unwrap(),
            Some(ExecutableVersion {
                product_name: Some("NAL test".into()),
                file_version: Some("1.2.3.4".into()),
                original_filename: Some("test.exe".into()),
                fixed_file_version: Some([1, 2, 3, 4]),
            })
        );
        pe[0x118..0x120].fill(0);
        assert_eq!(parse_executable_version(&pe).unwrap(), None);
    }

    #[test]
    fn rejects_invalid_pe() {
        assert!(parse_executable_version(b"MZ").is_err());
    }

    #[test]
    fn classifies_desktop_builds_and_excludes_server() {
        let mut version = OsVersion {
            major: 10,
            minor: 0,
            build: 21999,
            workstation: true,
        };
        assert!(version.is_windows_10());
        version.build = 22000;
        assert!(version.is_windows_11());
        version.workstation = false;
        assert!(!version.is_windows_11());
        assert!(!version.is_windows_10());
    }
}
