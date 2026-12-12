use super::{wide, win_error};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{fmt, io, mem::size_of, path::Path, slice};
use windows::{
    core::{w, GUID, PCWSTR},
    Win32::{
        Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE, TRUST_E_NOSIGNATURE},
        Security::{
            Cryptography::{
                szOID_COMMON_NAME,
                Catalog::{
                    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
                    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
                    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
                },
                CertGetNameStringW, CERT_NAME_ATTR_TYPE,
            },
            WinTrust::{
                WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
                WTHelperProvDataFromStateData, WinVerifyTrust, DRIVER_ACTION_VERIFY,
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
                WINTRUST_DATA_0, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO,
                WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
                WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
            },
        },
    },
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Publisher {
    pub source: SignatureSource,
    pub common_name: Option<String>,
    pub sha256_thumbprint: [u8; 32],
    /// SHA-1 certificate identifier used by the Windows certificate UI.
    pub sha1_thumbprint: [u8; 20],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureSource {
    Embedded,
    Catalog,
}

#[derive(Debug)]
pub enum SignatureError {
    Io(io::Error),
    /// The exact WinVerifyTrust status. Only zero represents trust.
    Untrusted(i32),
    MissingSigner,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Untrusted(status) => write!(
                f,
                "WinVerifyTrust rejected the image (0x{:08x})",
                *status as u32
            ),
            Self::MissingSigner => f.write_str("WinVerifyTrust returned no signer certificate"),
        }
    }
}

impl std::error::Error for SignatureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for SignatureError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(super) fn verify(handle: HANDLE, final_path: &Path) -> Result<Publisher, SignatureError> {
    let path = wide(final_path.as_os_str())?;
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: handle,
        ..Default::default()
    };
    let trust = TrustState::new(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file });
    match trust.verify(SignatureSource::Embedded) {
        Err(SignatureError::Untrusted(status)) if status == TRUST_E_NOSIGNATURE.0 => {
            verify_catalog(handle, &path)
        }
        result => result,
    }
}

fn verify_catalog(handle: HANDLE, path: &[u16]) -> Result<Publisher, SignatureError> {
    let mut admin = CatalogAdmin(0);
    // SAFETY: admin receives an owned context, and SHA256 is a static UTF-16 name.
    unsafe {
        CryptCATAdminAcquireContext2(
            &mut admin.0,
            Some(&DRIVER_ACTION_VERIFY),
            w!("SHA256"),
            None,
            None,
        )
    }
    .map_err(win_error)?;
    let mut hash = [0u8; 32];
    let mut len = hash.len() as u32;
    // SAFETY: handle has read access; the buffer matches the requested SHA256 digest size.
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin.0,
            handle,
            &mut len,
            Some(hash.as_mut_ptr()),
            None,
        )
    }
    .map_err(win_error)?;
    if len as usize != hash.len() {
        return Err(io::Error::other("unexpected catalog digest size").into());
    }
    // SAFETY: admin is live, hash is initialized, and this starts enumeration.
    let catalog = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, &hash, None, None) };
    if catalog == 0 {
        return Err(SignatureError::Untrusted(TRUST_E_NOSIGNATURE.0));
    }
    let catalog = CatalogContext {
        admin: &admin,
        handle: catalog,
    };
    let mut info = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    // SAFETY: catalog holds an owned context and info is writable.
    unsafe { CryptCATCatalogInfoFromContext(catalog.handle, &mut info, 0) }.map_err(win_error)?;
    if !info.wszCatalogFile.contains(&0) {
        return Err(io::Error::other("unterminated catalog path").into());
    }
    let member_tag = hash
        .iter()
        .flat_map(|byte| {
            const HEX: &[u8] = b"0123456789ABCDEF";
            [
                u16::from(HEX[(byte >> 4) as usize]),
                u16::from(HEX[(byte & 15) as usize]),
            ]
        })
        .chain([0])
        .collect::<Vec<_>>();
    let mut member = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(member_tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(path.as_ptr()),
        hMemberFile: handle,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: len,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    TrustState::new(
        WTD_CHOICE_CATALOG,
        WINTRUST_DATA_0 {
            pCatalog: &mut member,
        },
    )
    .verify(SignatureSource::Catalog)
}

struct CatalogAdmin(isize);

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: self owns the context and all borrowed catalog contexts have dropped.
            let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
        }
    }
}

struct CatalogContext<'a> {
    admin: &'a CatalogAdmin,
    handle: isize,
}

impl Drop for CatalogContext<'_> {
    fn drop(&mut self) {
        // SAFETY: this context was returned by enumeration on the live admin context.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.handle, 0) };
    }
}

struct TrustState {
    action: GUID,
    data: WINTRUST_DATA,
}

impl TrustState {
    fn new(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0) -> Self {
        Self {
            action: WINTRUST_ACTION_GENERIC_VERIFY_V2,
            data: WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice: choice,
                Anonymous: subject,
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
                    | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                    | WTD_DISABLE_MD2_MD4,
                ..Default::default()
            },
        }
    }

    fn verify(mut self, source: SignatureSource) -> Result<Publisher, SignatureError> {
        let status = self.call();
        if status != 0 {
            return Err(SignatureError::Untrusted(status));
        }
        self.publisher(source)
    }

    fn call(&mut self) -> i32 {
        // SAFETY: data references a live file or catalog descriptor, its buffers, and its handles
        // through verification and state closure. INVALID_HANDLE_VALUE disallows UI.
        unsafe {
            WinVerifyTrust(
                HWND(INVALID_HANDLE_VALUE.0),
                &mut self.action,
                (&raw mut self.data).cast(),
            )
        }
    }

    fn publisher(&self, source: SignatureSource) -> Result<Publisher, SignatureError> {
        // SAFETY: these providers return pointers owned by the live trust state.
        unsafe {
            let provider = WTHelperProvDataFromStateData(self.data.hWVTStateData);
            if provider.is_null() {
                return Err(SignatureError::MissingSigner);
            }
            let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if signer.is_null() {
                return Err(SignatureError::MissingSigner);
            }
            let signer_cert = WTHelperGetProvCertFromChain(signer, 0);
            let cert = signer_cert
                .as_ref()
                .and_then(|cert| cert.pCert.as_ref())
                .ok_or(SignatureError::MissingSigner)?;
            if cert.pbCertEncoded.is_null() || cert.cbCertEncoded == 0 {
                return Err(SignatureError::MissingSigner);
            }
            let der = slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize);
            let oid = Some(szOID_COMMON_NAME.as_ptr().cast());
            let count = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, None);
            let common_name = if count > 1 {
                let mut name = vec![0u16; count as usize];
                let len = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, Some(&mut name));
                if len <= 1 || len > count {
                    return Err(SignatureError::Io(io::Error::other(
                        "could not read publisher CN",
                    )));
                }
                Some(String::from_utf16(&name[..len as usize - 1]).map_err(io::Error::other)?)
            } else {
                None
            };
            Ok(Publisher {
                source,
                common_name,
                sha256_thumbprint: Sha256::digest(der).into(),
                sha1_thumbprint: Sha1::digest(der).into(),
            })
        }
    }
}

impl Drop for TrustState {
    fn drop(&mut self) {
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        self.call();
    }
}
