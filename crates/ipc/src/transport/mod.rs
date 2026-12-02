//! Platform endpoints shared by the daemon and its clients.

#[cfg(unix)]
use std::path::PathBuf;

/// Unix socket selected by `AZVPND_SOCKET` or the system-wide default.
#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    std::env::var_os("AZVPND_SOCKET").map_or_else(
        || PathBuf::from("/var/run/azvpn/azvpnd.sock"),
        PathBuf::from,
    )
}

#[cfg(target_os = "windows")]
pub mod windows;
