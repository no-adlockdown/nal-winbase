#[cfg(windows)]
mod windows_spike;

#[cfg(windows)]
fn main() {
    if let Err(error) = windows_spike::run() {
        eprintln!("spike failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("winbase-spike requires Windows");
}
