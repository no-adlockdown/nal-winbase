use super::{wide, LocalAllocation};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    slice,
};
use windows::{core::PCWSTR, Win32::UI::Shell::CommandLineToArgvW};

/// Builds the exact command line for a separately supplied lpApplicationName.
pub fn build_command_line(exec_image: &OsStr, exec_argv: &[OsString]) -> io::Result<Vec<u16>> {
    let image: Vec<_> = exec_image.encode_wide().collect();
    let quote = u16::from(b'"');
    if image.is_empty() || image.contains(&quote) || exec_argv.len() > 128 {
        return Err(invalid());
    }
    let mut command = Vec::with_capacity(image.len() + 2);
    // Windows parses argv[0] as a filename using different quoting rules.
    command.push(quote);
    command.extend(image);
    command.push(quote);
    for argument in exec_argv {
        command.push(u16::from(b' '));
        command.push(quote);
        let mut backslashes = 0;
        for unit in argument.encode_wide() {
            if unit == u16::from(b'\\') {
                backslashes += 1;
                continue;
            }
            let escapes = if unit == quote {
                backslashes * 2 + 1
            } else {
                backslashes
            };
            command.extend(std::iter::repeat_n(u16::from(b'\\'), escapes));
            backslashes = 0;
            command.push(unit);
        }
        command.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes * 2));
        command.push(quote);
    }
    if command.len() >= 30_000
        || command
            .iter()
            .any(|&unit| char::from_u32(u32::from(unit)).is_some_and(char::is_control))
    {
        return Err(invalid());
    }
    command.push(0);
    Ok(command)
}

pub fn split_command_line(command: &OsStr) -> io::Result<Vec<OsString>> {
    parse(&wide(command)?)
}

fn parse(command: &[u16]) -> io::Result<Vec<OsString>> {
    let mut count = 0;
    // SAFETY: callers supply a NUL-terminated string and count is writable.
    let args = unsafe { CommandLineToArgvW(PCWSTR(command.as_ptr()), &mut count) };
    if args.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _allocation = LocalAllocation(args.cast());
    // SAFETY: the successful call returns count UTF-16 string pointers, owned together.
    Ok(unsafe { slice::from_raw_parts(args, count as usize) }
        .iter()
        .map(|arg| OsString::from_wide(unsafe { arg.as_wide() }))
        .collect())
}

/// Returns the validated, NUL-terminated command line for CreateProcessAsUserW.
pub fn validate_command_line(exec_image: &OsStr, exec_argv: &[OsString]) -> io::Result<Vec<u16>> {
    let command = build_command_line(exec_image, exec_argv)?;
    let parsed = parse(&command)?;
    if parsed.len() != 1 + exec_argv.len() || parsed[0] != exec_image || parsed[1..] != *exec_argv {
        return Err(invalid());
    }
    Ok(command)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid Windows execution command line",
    )
}
