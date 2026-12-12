# nal-winbase

Windows file, token, ACL and named pipe libraries for `nal-agent`, `nal-broker` and their clients. On the local development machine, pin the crates to the same tag.

```toml
win-acl = { git = "https://github.com/no-adlockdown/nal-winbase.git", tag = "v0.3.0" }
win-common = { git = "https://github.com/no-adlockdown/nal-winbase.git", tag = "v0.3.0" }
win-ipc = { git = "https://github.com/no-adlockdown/nal-winbase.git", tag = "v0.3.0" }
```

## win-common

- Open requested executables with `LockedFile::open_as(path, &peer.token)` to apply the authenticated caller's permissions. The handle denies write and delete sharing. Use it for SHA-256, VERSIONINFO, Authenticode, final path, hard-link count and file ID. Use `extended_file_id` for post-launch comparison, including on ReFS. Keep the handle through process creation and suspended-image identity verification.
- `LockedFile::is_user_writable` checks the caller's effective DACL rights on the file and its ancestors. Treat `true` and indeterminate results as requiring protected staging or rejection. Create a fresh directory beneath an installer-controlled local root with `create_system_staging_dir`. It assigns SYSTEM ownership and a protected SYSTEM-only DACL as part of creation. Copy from the locked handle and validate the staged copy. The broker owns any later per-request read/execute grant required for process launch.
- `verify_authenticode` uses WinVerifyTrust with cached revocation information. It checks embedded Authenticode first and tries the first matching registered SHA-256 catalog when WinVerifyTrust reports no embedded signature. Its result includes the signer CN when present and SHA-256 and Windows SHA-1 certificate thumbprints. Publisher allowlisting remains part of broker policy.
- Use `current_os_version` for the native build and Windows 10/11 workstation classification. `AccessToken::current_process` and `current_user` expose user and group SIDs, session ID, logon LUID and logon SID. Provision the empty `NAL Elevated Context` group with `ensure_elevation_marker_group` at install time and resolve its machine-specific SID with `elevation_marker_sid`.

- Use `validate_command_line` to obtain the complete NUL-terminated Windows command line after a `CommandLineToArgvW` round trip. Pass the actual image and arguments, including the fixed `/i` argument for the MSI launch template.
- Call `launch_high_integrity_consent` on a blocking thread with the verified interactive token, protected UI and working directory, trusted environment block entries, and process and thread security descriptors.
- Use `configure_service_recovery` at installation. Authorize each watchdog restart with the service's maintenance state before calling `start_peer_if_stopped`. `service_status` exposes the SCM state and PID.
- Use `local_gpo::read_local`, `read_effective`, `apply`, and `restore_audit` on a synchronous policy worker. Supply the protected policy journal's expected collection, managed rule IDs, and collection-mode ownership. Check AppIDSvc events after effective readback.
- Use `inspect_msi` on a package in a protected directory. It reads the CustomAction and Binary tables and reports package signature status. The result distinguishes a binary-table reference from the trust status of the package containing it.

## win-acl

Use `PinnedPath::open_registered` and `open_beneath` with the file identities from the registered root and approved target. `visit_scope` reports pinned eligible objects and excluded children. `grant_aces` plans the explicit Self or Tree entries, and `owner_rights_baseline` supplies the permanent OWNER RIGHTS entry for registered directory baselines. Register Tree roots with automatic DACL inheritance and provision the permanent baseline before grants. Preserve the returned owner, creation identity, control bits, and original DACL in the agent journal.

Compute changes with `Dacl::recompose`. Commit the prepared mutation to the journal, then call `Object::write_dacl` with the expected snapshot and verified management authority. Verify the source of a newly observed child's inherited entries before reconstructing its baseline. Establish strict coverage before starting any writes. Record excluded, moved, or unproven children as incomplete coverage and confirm revocation with fresh access attempts.

## win-ipc

Run listeners under LocalSystem with a Tokio runtime that enables I/O and timers.

| Channel | Broker | Client |
| --- | --- | --- |
| `\\.\pipe\NAL.Broker.v1` | `PipeListener::bind_broker()` | `PipeClient::broker()` |
| `\\.\pipe\NAL.Internal.v1` | `PipeListener::bind_internal(agent_image)` | `PipeClient::internal(broker_image)` |
| `\\.\pipe\NAL.Internal.v2` | `PipeListener::bind_internal_v2(agent_image)` | `PipeClient::internal_v2(broker_image)` |

The internal channel expects absolute, installer-controlled paths to the `NalAgent` and `NalBroker` own-process services. User clients require permission to query `NalBroker`'s SCM status. On the broker side, use `accept(deadline)`, `receive(deadline)`, then `respond(&frame, deadline)`. The peer's PID, process creation time and token are available after `receive` succeeds. On the client side, call `exchange(&frame, deadline)`. The client verifies the server before its first write. The broker must apply request authorization, session and nonce binding for approval UI, and per-user rate limits.

Each connection carries one request and one response. Each frame contains a little-endian `u32` body length, a version byte (`1`), a codec byte (`1` for Protobuf or `2` for JSON), and the payload. The v1 body limit is 64 KiB including the two header bytes. Internal.v2 selects version 2 and Protobuf only. It accepts a 4 MiB + 1 KiB body and a 4 MiB serialized signed envelope. Construct and decode its operations with `Frame::internal_v2` and `Frame::decode_internal_v2`. Both directions use the request codec. The client sends a single `0x06` delivery acknowledgement after receiving a valid response frame. Construct and decode frames with `Frame::protobuf` / `Frame::decode_protobuf` or `Frame::json` / `Frame::decode_json`. The workspace pins `nal-common` v0.3.0 for the Internal.v2 operation types. Consumers supply the message schema and request ID.

## Verification

Install `protoc` before building. Run from this repository.

```sh
cargo test --locked
cargo xwin check --target x86_64-pc-windows-msvc --locked
CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS='-C target-feature=+crt-static' \
  cargo xwin build --release --target x86_64-pc-windows-msvc --locked
cargo xwin test --no-run --target x86_64-pc-windows-msvc --locked
```
