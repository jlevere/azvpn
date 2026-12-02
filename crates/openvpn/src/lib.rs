//! `OpenVPN` data-plane wrapper.
//!
//! We don't implement the `OpenVPN` protocol ourselves — we shell out to
//! reference `openvpn` 2.x and drive it through its TCP management
//! interface. This crate owns:
//!
//! - [`ConfigBuilder`] — turns an Azure profile + options into an `.ovpn`
//!   the child process reads on startup.
//! - [`OpenVpnProcess`] — start the child, authenticate its management connection,
//!   and reap it during shutdown.
//! - [`ManagementClient`] — async reader/writer over the mgmt TCP socket,
//!   parsing the prefix-tagged log lines into typed [`Event`] values
//!   (state transitions, push-reply payloads, byte counts).

mod config;
mod management;
mod process;

pub use config::{ConfigBuilder, bundled_root_ca_sha1};
pub use management::{
    AddrFamily, Compression, Event, Ifconfig, LogLevel, ManagementClient, PushOptions, PushedRoute,
    Realm, RedirectGateway, VpnState, ipv4_mask_to_prefix, ipv4_prefix_to_mask,
};
pub use process::{ManagementEndpoint, OpenVpnProcess};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("openvpn process failed to start: {0}")]
    ProcessStart(#[source] std::io::Error),
    #[error("management interface error: {0}")]
    Management(String),
    #[error("openvpn exited unexpectedly: code {0:?}")]
    UnexpectedExit(Option<i32>),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}
