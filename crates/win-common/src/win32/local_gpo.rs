//! Native local machine AppLocker policy adapter.
use super::{wide, win_error};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io,
    time::{Duration, Instant},
};
use windows::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
            WIN32_ERROR,
        },
        System::{
            Com::{
                CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
                COINIT_APARTMENTTHREADED,
            },
            GroupPolicy::{
                CLSID_GPESnapIn, CLSID_GroupPolicyObject, IGroupPolicyObject, RefreshPolicyEx,
                GPO_OPEN_LOAD_REGISTRY, GPO_SECTION_MACHINE, REGISTRY_EXTENSION_GUID, RP_FORCE,
            },
            Registry::{
                RegCloseKey, RegDeleteTreeW, RegEnumKeyW, RegOpenKeyExW, RegQueryValueExW,
                RegSetKeyValueW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD,
                REG_SZ, REG_VALUE_TYPE,
            },
        },
    },
};

const SRP: &str = "Software\\Policies\\Microsoft\\Windows\\SrpV2";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Collection {
    Exe,
    Msi,
    Script,
    Dll,
    Appx,
}

impl Collection {
    fn name(self) -> &'static str {
        match self {
            Self::Exe => "Exe",
            Self::Msi => "Msi",
            Self::Script => "Script",
            Self::Dll => "Dll",
            Self::Appx => "Appx",
        }
    }

    fn key(self) -> String {
        format!("{SRP}\\{}", self.name())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Audit,
    Enforce,
}

impl Mode {
    fn value(self) -> u32 {
        match self {
            Self::Audit => 0,
            Self::Enforce => 1,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    pub enforcement_mode: Option<u32>,
    pub rules: BTreeMap<String, String>,
}

struct Com;

impl Com {
    fn initialize() -> io::Result<Self> {
        // SAFETY: this enters an STA on the current thread, paired with CoUninitialize.
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
            .ok()
            .map_err(win_error)?;
        Ok(Self)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: this guard is private to the initializing synchronous call.
        unsafe { CoUninitialize() };
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: this is an owned registry key.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

struct MachineGpo {
    key: Key,
    object: IGroupPolicyObject,
    _com: Com,
}

impl MachineGpo {
    fn open() -> io::Result<Self> {
        let com = Com::initialize()?;
        // SAFETY: COM is initialized and the class implements IGroupPolicyObject.
        let object: IGroupPolicyObject =
            unsafe { CoCreateInstance(&CLSID_GroupPolicyObject, None, CLSCTX_INPROC_SERVER) }
                .map_err(win_error)?;
        let mut key = HKEY::default();
        // SAFETY: object is live and machine key receives an owned registry handle.
        unsafe {
            object
                .OpenLocalMachineGPO(GPO_OPEN_LOAD_REGISTRY)
                .map_err(win_error)?;
            object
                .GetRegistryKey(GPO_SECTION_MACHINE, &mut key)
                .map_err(win_error)?;
        }
        Ok(Self {
            key: Key(key),
            object,
            _com: com,
        })
    }

    fn save(&self) -> io::Result<()> {
        let mut extension = REGISTRY_EXTENSION_GUID;
        let mut snapin = CLSID_GPESnapIn;
        // SAFETY: object is live and GUIDs describe the registry policy extension.
        unsafe {
            self.object
                .Save(true, true, &mut extension, &mut snapin)
                .map_err(win_error)?;
            RefreshPolicyEx(true, RP_FORCE).map_err(win_error)
        }
    }
}

fn winreg(status: WIN32_ERROR) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status.0 as i32))
    }
}

fn missing(status: WIN32_ERROR) -> bool {
    status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND
}

fn open(parent: HKEY, path: &str) -> io::Result<Option<Key>> {
    let path = wide(OsStr::new(path))?;
    let mut key = HKEY::default();
    // SAFETY: path is NUL-terminated and the output receives an owned handle.
    let result = unsafe {
        RegOpenKeyExW(
            parent,
            PCWSTR(path.as_ptr()),
            None,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if missing(result) {
        return Ok(None);
    }
    winreg(result)?;
    Ok(Some(Key(key)))
}

fn value(key: HKEY, name: PCWSTR, kind: REG_VALUE_TYPE) -> io::Result<Option<Vec<u8>>> {
    let mut data_type = REG_VALUE_TYPE::default();
    let mut len = 0;
    // SAFETY: key and name are valid, and this probes the length and type only.
    let result =
        unsafe { RegQueryValueExW(key, name, None, Some(&mut data_type), None, Some(&mut len)) };
    if missing(result) {
        return Ok(None);
    }
    winreg(result)?;
    if data_type != kind || len > 1024 * 1024 {
        return Err(invalid("unexpected SrpV2 registry value"));
    }
    let mut data = vec![0; len as usize];
    // SAFETY: data has the advertised capacity and the same output metadata remains valid.
    winreg(unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut data_type),
            Some(data.as_mut_ptr()),
            Some(&mut len),
        )
    })?;
    if data_type != kind {
        return Err(invalid("SrpV2 registry value changed type"));
    }
    data.truncate(len as usize);
    Ok(Some(data))
}

fn read(root: HKEY, collection: Collection) -> io::Result<Snapshot> {
    let Some(key) = open(root, &collection.key())? else {
        return Ok(Snapshot::default());
    };
    let enforcement_mode = value(key.0, w!("EnforcementMode"), REG_DWORD)?
        .map(|bytes| {
            bytes
                .try_into()
                .map(u32::from_le_bytes)
                .map_err(|_| invalid("invalid enforcement mode length"))
        })
        .transpose()?;
    let mut rules = BTreeMap::new();
    for index in 0.. {
        let mut name = [0u16; 256];
        // SAFETY: key is live and name is writable.
        let status = unsafe { RegEnumKeyW(key.0, index, Some(&mut name)) };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        winreg(status)?;
        let name = String::from_utf16(
            &name[..name
                .iter()
                .position(|&u| u == 0)
                .ok_or_else(|| invalid("invalid key name"))?],
        )
        .map_err(io::Error::other)?;
        let entry = open(key.0, &name)?.ok_or_else(|| conflict("SrpV2 changed during readback"))?;
        let data = value(entry.0, w!("Value"), REG_SZ)?
            .ok_or_else(|| conflict("unmanaged SrpV2 subkey"))?;
        let mut text: Vec<_> = data
            .chunks_exact(2)
            .map(|x| u16::from_le_bytes([x[0], x[1]]))
            .collect();
        if data.len() % 2 != 0 || text.pop() != Some(0) || text.contains(&0) {
            return Err(invalid("invalid AppLocker rule string"));
        }
        rules.insert(
            name.to_ascii_lowercase(),
            String::from_utf16(&text).map_err(io::Error::other)?,
        );
    }
    Ok(Snapshot {
        enforcement_mode,
        rules,
    })
}

pub fn read_local(collection: Collection) -> io::Result<Snapshot> {
    read(MachineGpo::open()?.key.0, collection)
}

pub fn read_effective(collection: Collection) -> io::Result<Snapshot> {
    read(HKEY_LOCAL_MACHINE, collection)
}

pub struct Delta<'a> {
    pub collection: Collection,
    /// The caller's previously observed snapshot from its protected policy journal.
    pub expected: &'a Snapshot,
    pub managed_rule_ids: &'a BTreeSet<String>,
    pub owns_mode: bool,
    pub mode: Option<Mode>,
    /// Canonical, independently validated AppLocker rule elements keyed by lowercase GUID.
    pub rules: &'a BTreeMap<String, Option<String>>,
}

/// Saves only the caller's managed rule delta. An effective/local mismatch is
/// treated as external policy ownership. The caller serializes policy writers.
pub fn apply(delta: &Delta<'_>, wait: Duration) -> io::Result<Snapshot> {
    let mut desired = delta.expected.clone();
    for (id, xml) in delta.rules {
        if !valid_guid(id) || !delta.managed_rule_ids.contains(id) {
            return Err(conflict("rule GUID is outside the managed set"));
        }
        match xml {
            Some(xml) => {
                if xml.len() > 512 * 1024 || xml.is_empty() || xml.contains('\0') {
                    return Err(invalid("invalid AppLocker rule value"));
                }
                desired.rules.insert(id.clone(), xml.clone());
            }
            None => {
                desired.rules.remove(id);
            }
        }
    }
    if let Some(mode) = delta.mode {
        if !delta.owns_mode {
            return Err(conflict("collection mode is outside the managed set"));
        }
        desired.enforcement_mode = Some(mode.value());
    }
    let gpo = MachineGpo::open()?;
    if &read(gpo.key.0, delta.collection)? != delta.expected
        || &read_effective(delta.collection)? != delta.expected
    {
        return Err(conflict(
            "local or effective SrpV2 differs from expected policy",
        ));
    }
    let collection = delta.collection.key();
    if let Some(mode) = delta.mode {
        set(
            gpo.key.0,
            &collection,
            w!("EnforcementMode"),
            REG_DWORD,
            &mode.value().to_le_bytes(),
        )?;
    }
    for (id, xml) in delta.rules {
        let path = format!("{collection}\\{id}");
        match xml {
            Some(xml) => {
                let bytes: Vec<_> = xml
                    .encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect();
                set(gpo.key.0, &path, w!("Value"), REG_SZ, &bytes)?;
            }
            None => {
                let path = wide(OsStr::new(&path))?;
                // SAFETY: the root is live and this is the validated managed GUID subkey.
                let status = unsafe { RegDeleteTreeW(gpo.key.0, PCWSTR(path.as_ptr())) };
                if !missing(status) {
                    winreg(status)?;
                }
            }
        }
    }
    gpo.save()?;
    drop(gpo);
    if read_local(delta.collection)? != desired {
        return Err(conflict("local SrpV2 write did not persist"));
    }
    let start = Instant::now();
    while read_effective(delta.collection)? != desired {
        if start.elapsed() >= wait {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "effective SrpV2 did not match saved local policy",
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(desired)
}

pub fn restore_audit(
    collection: Collection,
    expected: &Snapshot,
    wait: Duration,
) -> io::Result<Snapshot> {
    apply(
        &Delta {
            collection,
            expected,
            owns_mode: true,
            mode: Some(Mode::Audit),
            managed_rule_ids: &BTreeSet::new(),
            rules: &BTreeMap::new(),
        },
        wait,
    )
}

fn set(key: HKEY, path: &str, name: PCWSTR, kind: REG_VALUE_TYPE, bytes: &[u8]) -> io::Result<()> {
    let path = wide(OsStr::new(path))?;
    // SAFETY: key is live, path and name are terminated, and bytes contains the advertised data.
    winreg(unsafe {
        RegSetKeyValueW(
            key,
            PCWSTR(path.as_ptr()),
            name,
            kind.0,
            Some(bytes.as_ptr().cast()),
            bytes.len() as u32,
        )
    })
}

fn valid_guid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

fn conflict(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}
fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
