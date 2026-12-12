use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use win_acl::{
    grant_aces, owner_rights_baseline, Contribution, Location, ManagedObject, PinnedPath, Scope,
    Sid, INHERITED, MODIFY, OWNER_RIGHTS, READ,
};
use win_common::{
    local_gpo::{self, Collection, Delta, Mode},
    AccessToken,
};
use windows::{
    core::{w, PCWSTR},
    Win32::{
        Foundation::{LocalFree, HANDLE, HLOCAL},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ImpersonateLoggedOnUser, LogonUserW, RevertToSelf, LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ,
            FILE_SHARE_WRITE, OPEN_EXISTING, WRITE_DAC,
        },
    },
};

pub fn run() -> io::Result<()> {
    if !AccessToken::current_user()?
        .identity()?
        .user
        .is_local_system()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "requires SYSTEM",
        ));
    }
    match std::env::args().nth(1).as_deref() {
        Some("acl") => acl(),
        Some("gpo") => gpo(),
        Some("command-line") => command_line(),
        Some("msi") => msi(),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "choose acl, gpo, command-line, or msi",
        )),
    }
}

fn command_line() -> io::Result<()> {
    let image = Path::new(r"C:\Program Files\NAL\app.exe");
    let no_args = win_common::validate_command_line(image.as_os_str(), &[])?;
    let empty = win_common::validate_command_line(image.as_os_str(), &[OsString::new()])?;
    require(
        no_args != empty,
        "zero and empty-string arguments are distinct",
    )?;
    win_common::validate_command_line(
        Path::new(r"C:\Windows\System32\msiexec.exe").as_os_str(),
        &["/i".into(), r"C:\Program Files\NAL\패키지.msi".into()],
    )?;
    win_common::validate_command_line(
        image.as_os_str(),
        &[r#"a\\"b\ "#.into(), r#"C:\a b\"#.into()],
    )?;
    println!("CommandLineToArgvW: EXE zero/empty, quoted and Unicode args, fixed MSI /i PASS");
    Ok(())
}

fn msi() -> io::Result<()> {
    let mut inspected = 0;
    let mut with_custom_actions = 0;
    let mut trusted = 0;
    for result in fs::read_dir(r"C:\Windows\Installer")? {
        let path = result?.path();
        if path
            .extension()
            .is_none_or(|ext| !ext.eq_ignore_ascii_case("msi"))
        {
            continue;
        }
        let information = win_common::inspect_msi(&path)?;
        inspected += 1;
        with_custom_actions += usize::from(!information.custom_actions.is_empty());
        trusted += usize::from(information.signature.is_ok());
        if inspected == 5 {
            break;
        }
    }
    require(inspected > 0, "Windows Installer cache contains an MSI")?;
    println!("MSI read-only inventory: inspected={inspected}; custom actions={with_custom_actions}; trusted package signatures={trusted}");
    Ok(())
}

const FIXTURE_ID: &str = "baf59764-5dcb-48ea-91b5-bac5b4f8414c";

fn gpo() -> io::Result<()> {
    let collection = Collection::Exe;
    let original = local_gpo::read_local(collection)?;
    require(
        original == local_gpo::read_effective(collection)?,
        "local/effective baseline match",
    )?;
    require(
        original.enforcement_mode == Some(0) && !original.rules.contains_key(FIXTURE_ID),
        "existing EXE Audit baseline",
    )?;
    println!(
        "GPO before: Audit, {} rules, local/effective match",
        original.rules.len()
    );
    let managed = BTreeSet::from([FIXTURE_ID.to_owned()]);
    let xml = format!(
        r#"<FilePathRule Id="{FIXTURE_ID}" Name="NAL Winbase spike" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%WINDIR%\System32\nal-winbase-never-installed.exe" /></Conditions></FilePathRule>"#
    );
    let add = local_gpo::apply(
        &Delta {
            collection,
            expected: &original,
            managed_rule_ids: &managed,
            owns_mode: true,
            mode: Some(Mode::Audit),
            rules: &BTreeMap::from([(FIXTURE_ID.to_owned(), Some(xml.clone()))]),
        },
        Duration::from_secs(15),
    );
    // Attempt cleanup even if Save succeeded but the effective readback failed.
    let local = local_gpo::read_local(collection)?;
    let cleanup = if local.rules.get(FIXTURE_ID) == Some(&xml) {
        local_gpo::apply(
            &Delta {
                collection,
                expected: &local,
                managed_rule_ids: &managed,
                owns_mode: true,
                mode: Some(Mode::Audit),
                rules: &BTreeMap::from([(FIXTURE_ID.to_owned(), None)]),
            },
            Duration::from_secs(15),
        )
    } else {
        Ok(local)
    };
    let final_state = cleanup?;
    require(final_state == original, "original Audit rules restored")?;
    require(
        local_gpo::restore_audit(collection, &original, Duration::from_secs(15))? == original,
        "independent native Audit recovery readback",
    )?;
    let added = add?;
    require(
        added.rules.get(FIXTURE_ID) == Some(&xml),
        "native rule write/readback",
    )?;
    println!(
        "GPO add/read/delete/Audit recovery: {} -> {} -> {} rules, baseline restored",
        original.rules.len(),
        added.rules.len(),
        final_state.rules.len()
    );
    Ok(())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("fixture cleanup failed: {error}");
        }
    }
}

fn acl() -> io::Result<()> {
    let user = test_user()?;
    let sid: Sid = as_user(&user, || {
        AccessToken::current_user()?
            .identity()?
            .user
            .as_str()
            .parse()
    })?;
    let path = PathBuf::from(format!(r"C:\NAL-winbase-spike-{}", std::process::id()));
    create_protected(&path)?;
    let scratch = Scratch(path);
    // Enable modern inheritance as part of initial lab provisioning, before
    // any children exist. Grant application below uses NtSetSecurityObject only.
    let setup = Command::new(r"C:\Windows\System32\icacls.exe")
        .arg(&scratch.0)
        .args(["/grant:r", "*S-1-5-32-544:(OI)(CI)F"])
        .output()?;
    require(
        setup.status.success(),
        "initialize scratch auto-inheritance",
    )?;
    let root = scratch.0.join("managed");
    fs::create_dir(&root)?;
    let old_path = root.join("existing.txt");
    fs::write(&old_path, b"before")?;
    let protected = root.join("excluded");
    create_protected(&protected)?;
    let outside = scratch.0.join("outside");
    fs::create_dir(&outside)?;
    let output = Command::new(r"C:\Windows\System32\cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(root.join("junction"))
        .arg(&outside)
        .output()?;
    require(output.status.success(), "fixture junction created")?;
    fs::hard_link(&old_path, scratch.0.join("alias.txt"))?;
    require(
        PinnedPath::open(&old_path, &[]).is_err(),
        "hard-link rejected",
    )?;
    fs::remove_file(scratch.0.join("alias.txt"))?;
    require(
        PinnedPath::open(&root.join("junction"), &[]).is_err(),
        "junction rejected",
    )?;

    let sentinel = PinnedPath::open(&old_path, &[])?;
    let excluded = PinnedPath::open(&protected, &[])?;
    let outside_pin = PinnedPath::open(&outside, &[])?;
    let sentinel_before = sentinel.target().snapshot()?;
    let mut replaced = sentinel_before.identity;
    replaced.file_id[0] ^= 1;
    require(
        PinnedPath::open_registered(&old_path, replaced, &[]).is_err(),
        "changed recorded file ID rejected",
    )?;
    require(
        fs::rename(&old_path, root.join("moved.txt")).is_err(),
        "pinned file cannot be renamed",
    )?;
    let excluded_before = excluded.target().snapshot()?;
    let outside_before = outside_pin.target().snapshot()?;
    let pin = PinnedPath::open(&root, &[])?;
    let target = pin.target();
    // The scratch parent admits only SYSTEM and administrators, there are no
    // other writers during this single-engine phase, and target IDs are pinned.
    let authority = unsafe { ManagedObject::attest(target.identity()) };
    let initial = target.snapshot()?;
    let self_grant = grant_aces(Scope::SelfOnly, Location::TargetDirectory, sid, READ)?;
    let office = File::open(&old_path)?;
    let applied = target.write_dacl(
        authority,
        &initial,
        &initial.dacl.recompose(&initial.dacl, &[], &self_grant)?,
    )?;
    require(
        sentinel.target().snapshot()? == sentinel_before,
        "Self left existing child SD equal",
    )?;
    let registered = initial
        .dacl
        .recompose(&initial.dacl, &[], &[owner_rights_baseline()])?;
    let baseline = target.write_dacl(authority, &applied, &registered)?;
    let tree = grant_aces(Scope::Tree, Location::TargetDirectory, sid, MODIFY)?;
    let active = target.write_dacl(
        authority,
        &baseline,
        &baseline.dacl.recompose(&baseline.dacl, &[], &tree)?,
    )?;
    require(
        active
            .dacl
            .allow_aces()
            .filter(|ace| ace.sid == sid)
            .collect::<Vec<_>>()
            == tree,
        "root Modify ACEs exactly match 0/0x0B",
    )?;
    require(
        sentinel.target().snapshot()? == sentinel_before,
        "Tree root write left unvisited child SD equal",
    )?;
    println!("T10 Self and Tree root writes preserve unvisited child SD; shared existing handle remains open");

    let old = sentinel.target();
    // The pinned existing file is SYSTEM-owned and the fixture owns its security writer.
    let old_auth = unsafe { ManagedObject::attest(old.identity()) };
    let descendant = grant_aces(Scope::Tree, Location::DescendantFile, sid, MODIFY)?;
    let self_file = grant_aces(Scope::SelfOnly, Location::TargetFile, sid, READ)?;
    let self_applied = old.write_dacl(
        old_auth,
        &sentinel_before,
        &sentinel_before
            .dacl
            .recompose(&sentinel_before.dacl, &[], &self_file)?,
    )?;
    let mut old_contributions = descendant.clone();
    old_contributions.extend(self_file.clone());
    let old_active = old.write_dacl(
        old_auth,
        &self_applied,
        &self_applied
            .dacl
            .recompose(&sentinel_before.dacl, &self_file, &old_contributions)?,
    )?;
    let created_dir = root.join("created");
    let created_path = created_dir.join("created.txt");
    let mut old_user = as_user(&user, || {
        OpenOptions::new().read(true).write(true).open(&old_path)
    })?;
    as_user(&user, || {
        fs::create_dir(&created_dir)?;
        fs::write(&created_path, b"team save")?;
        let text: Vec<u16> = created_path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: path is NUL-terminated and the return is closed if successful.
        let opened = unsafe {
            CreateFileW(
                PCWSTR(text.as_ptr()),
                WRITE_DAC.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        };
        require(
            opened
                .as_ref()
                .err()
                .is_some_and(|error| error.code().0 == 0x80070005u32 as i32),
            "owner WRITE_DAC denied",
        )?;
        Ok(())
    })?;
    let created_pin = PinnedPath::open(&created_path, &[])?;
    let created = created_pin.target();
    let created_active = created.snapshot()?;
    println!("inheritance controls root={:#06x}, file={:#06x}; trustee ACEs={:?}; OWNER RIGHTS entries={:?}",
        active.control, created_active.control,
        created_active.dacl.allow_aces().filter(|a| a.sid == sid).map(|a| (a.flags, a.mask)).collect::<Vec<_>>(),
        created_active.dacl.allow_aces().filter(|a| a.sid == OWNER_RIGHTS).map(|a| (a.flags, a.mask)).collect::<Vec<_>>());
    let inherited = Contribution {
        sid,
        flags: INHERITED,
        mask: MODIFY,
    };
    require(
        created_active
            .dacl
            .allow_aces()
            .filter(|ace| ace.sid == sid)
            .collect::<Vec<_>>()
            == [inherited],
        "new file inherited exactly one full Modify ACE",
    )?;
    require(
        created_active.owner == sid
            && created_active
                .dacl
                .allow_aces()
                .any(|ace| ace.sid == OWNER_RIGHTS),
        "new file has OWNER RIGHTS and standard user owner",
    )?;
    println!("T11/T23 root masks and flags match; existing child Modify works; new file inherits one Modify ACE and OWNER RIGHTS; owner WRITE_DAC denied");

    let mut excluded_count = 0;
    target.visit_children(|_, child| {
        if child.is_err() {
            excluded_count += 1;
        }
        Ok(())
    })?;
    require(
        excluded_count == 2,
        "junction and protected subtree excluded",
    )?;
    target.write_dacl(authority, &active, &baseline.dacl)?;
    let residual = old.write_dacl(
        old_auth,
        &old_active,
        &old_active
            .dacl
            .recompose(&sentinel_before.dacl, &old_contributions, &self_file)?,
    )?;
    as_user(&user, || {
        File::open(&old_path)?;
        require(
            OpenOptions::new()
                .write(true)
                .open(&old_path)
                .err()
                .and_then(|e| e.raw_os_error())
                == Some(5),
            "overlapping Read grant survives but Modify does not",
        )
    })?;
    old.write_dacl(
        old_auth,
        &residual,
        &residual
            .dacl
            .recompose(&sentinel_before.dacl, &self_file, &[])?,
    )?;
    // User operations above have reverted. No user process uses this scratch
    // path and identity and inheritance were verified at creation.
    let created_auth = unsafe { ManagedObject::attest(created.identity()) };
    require(
        created_active
            .dacl
            .allow_aces()
            .filter(|ace| *ace == inherited)
            .count()
            == 1,
        "verified inherited fixture contribution",
    )?;
    let created_base = created_active
        .dacl
        .recompose_without_created_inheritance(inherited)?;
    created.write_dacl(created_auth, &created_active, &created_base)?;
    as_user(&user, || {
        for file in [&old_path, &created_path] {
            for write in [false, true] {
                require(
                    OpenOptions::new()
                        .read(!write)
                        .write(write)
                        .open(file)
                        .err()
                        .and_then(|e| e.raw_os_error())
                        == Some(5),
                    "fresh handle access denied after revoke",
                )?;
            }
        }
        old_user.write_all(b"retained")?;
        Ok(())
    })?;
    require(
        excluded.target().snapshot()? == excluded_before
            && outside_pin.target().snapshot()? == outside_before,
        "protected and outside security descriptors unchanged",
    )?;
    drop(office);
    println!("T12/T23 fresh read/write denied for both files; pre-revoke open handle still writes; overlapping independent Read grant retained; protected exclusions=1; junction exclusions=1; external SD unchanged");
    Ok(())
}

fn test_user() -> io::Result<OwnedHandle> {
    let mut password = String::new();
    io::stdin().read_line(&mut password)?;
    let mut wide: Vec<_> = password
        .trim_end_matches(['\r', '\n'])
        .encode_utf16()
        .chain([0])
        .collect();
    let mut token = HANDLE::default();
    // SAFETY: all strings are NUL-terminated and token is writable.
    let result = unsafe {
        LogonUserW(
            w!("testuser1"),
            w!("NOADLAB"),
            PCWSTR(wide.as_ptr()),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    }
    .map_err(io::Error::other);
    for unit in &mut wide {
        // SAFETY: unit points to writable, initialized storage.
        unsafe { std::ptr::write_volatile(unit, 0) };
    }
    // SAFETY: overwriting UTF-8 with NUL preserves validity.
    for byte in unsafe { password.as_bytes_mut() } {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    result?;
    // SAFETY: successful LogonUserW transferred token ownership.
    Ok(unsafe { OwnedHandle::from_raw_handle(token.0) })
}

fn as_user<T>(token: &OwnedHandle, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            if unsafe { RevertToSelf() }.is_err() {
                std::process::abort();
            }
        }
    }
    // SAFETY: token is a live interactive logon token.
    unsafe { ImpersonateLoggedOnUser(HANDLE(token.as_raw_handle())) }.map_err(io::Error::other)?;
    let _revert = Revert;
    operation()
}

fn create_protected(path: &Path) -> io::Result<()> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let text: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: string is valid SDDL and output receives a LocalFree allocation.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            1,
            &mut descriptor,
            None,
        )
    }
    .map_err(io::Error::other)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    // SAFETY: path is terminated and descriptor is live until after this call.
    let result =
        unsafe { CreateDirectoryW(PCWSTR(text.as_ptr()), Some(&attrs)) }.map_err(io::Error::other);
    unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    result
}

fn require(condition: bool, check: &'static str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(check))
    }
}
