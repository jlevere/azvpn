//! Single unified error type for the `azvpn` CLI binary.
//!
//! Per-subcommand `Error` enums were the previous shape — they meant callers
//! couldn't write a unified handler and every new subcommand reinvented its
//! own variants. The ecosystem consensus (tokio, hyper, Mullvad's `talpid-*`
//! crates) is one error type per crate, with library crates exposing their
//! own enums that this one wraps via `#[from]`.
//!
//! Library-crate errors come in via `#[from]`; subcommand-local failure
//! modes are first-class variants with the context the caller needs.

use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    // ---------- library / core errors (wrapped via #[from]) ----------
    /// Everything orchestration-related — profile parsing, openvpn,
    /// session state, DNS apply, the connect lifecycle. Wraps the unified
    /// core error so the CLI doesn't have to enumerate every leaf.
    #[error("{0}")]
    Core(#[from] azvpn_core::Error),
    /// AAD / Graph / ARM calls (used directly by the cloud subcommands
    /// `me`, `groups`, `manager`, `org`, `whoami`).
    #[error("auth: {0}")]
    Auth(#[from] azvpn_auth::Error),
    /// Profile XML parsing — surfaced from `VpnProfile::from_file`
    /// at the CLI's auth-resolution boundary.
    #[error("profile: {0}")]
    Profile(#[from] azvpn_profile::Error),
    /// Profile store — registry/import/list/remove failures.
    #[error("{0}")]
    ProfileStore(#[from] crate::profile_store::Error),

    // ---------- shared infrastructure ----------
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("dns resolver: {0}")]
    DnsResolver(#[from] hickory_resolver::net::NetError),

    /// Linux `install-daemon` talks to `org.freedesktop.systemd1` over
    /// D-Bus to write + start the unit. `#[from]` so each call site
    /// can just `?` rather than wrap with `other(format!(...))`.
    #[cfg(target_os = "linux")]
    #[error("dbus: {0}")]
    Dbus(#[from] zbus::Error),

    // ---------- daemon IPC ----------
    #[error(transparent)]
    Client(#[from] azvpn_client::Error),

    // ---------- CLI-local failure modes ----------
    #[error("no gateway push received for the current session")]
    NoPushReply,

    /// `whoami` got a cache miss — no entry in the keyring (or 0600
    /// file on platforms without one).
    #[error("no cached token — run `azvpn login` to sign in")]
    NoCachedToken,

    /// JWT layout / claim extraction failed (used by `whoami`).
    #[error("malformed JWT: missing {0}")]
    MalformedJwt(&'static str),

    /// `dns lookup` got an unparseable `--via` arg.
    #[error("invalid nameserver `{0}` (expected IP or IP:port)")]
    BadNameserver(String),

    /// `dns lookup` got no A/AAAA records for the host.
    #[error("no answer for {host}")]
    NoDnsAnswer { host: String },
}

/// Crate-wide `Result` type. Subcommand modules return `crate::Result<()>`.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn hint(&self) -> Option<&'static str> {
        match self {
            Self::Client(azvpn_client::Error::Unavailable { .. }) => {
                #[cfg(unix)]
                {
                    Some(
                        "start the daemon with `sudo azvpn install-daemon`, or check AZVPND_SOCKET",
                    )
                }
                #[cfg(windows)]
                {
                    Some("run `azvpn install-daemon` as Administrator")
                }
            }
            Self::Client(azvpn_client::Error::IncompatibleVersion { .. }) => {
                Some("reinstall the matching daemon with `azvpn install-daemon`")
            }
            _ => None,
        }
    }
}
