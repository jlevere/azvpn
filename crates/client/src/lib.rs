//! Control a running `azvpnd` from a Tokio application. The daemon owns
//! the tunnel and enforces the caller's operating-system permissions.
//! Dropping a client closes its handle and leaves the tunnel running.
//!
//! ```no_run
//! use azvpn_client::{Client, Error};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Error> {
//!     let client = Client::connect().await?;
//!     if let Some(session) = client.status().await? {
//!         println!("{}: {:?}", session.server_fqdn, session.state);
//!     }
//!     Ok(())
//! }
//! ```

use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[cfg(unix)]
pub use azvpn_ipc::transport::socket_path;
pub use azvpn_ipc::{
    AddrFamily, ByteCount, DisconnectOutcome, DownRequest, Ifconfig, InfoReport, IpcError,
    PushOptions, PushedRoute, StatusReport, Throughput, TunnelRoute, UpRequest, VpnProfile,
    VpnState,
};
use azvpn_ipc::{AzvpnApiClient, WIRE_VERSION};
use tarpc::client::{Config, RpcError};
use tarpc::context;
use tarpc::serde_transport;
use tarpc::tokio_serde::formats::Bincode;
use tarpc::tokio_util::codec::length_delimited::LengthDelimitedCodec;
use tokio::io::{AsyncRead, AsyncWrite};

/// Failure to reach a compatible daemon or complete a daemon operation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("daemon at {endpoint} isn't accepting connections")]
    Unavailable {
        endpoint: PathBuf,
        source: io::Error,
    },
    #[error("could not open daemon endpoint {endpoint}")]
    Connect {
        endpoint: PathBuf,
        source: io::Error,
    },
    #[error("wire version mismatch: client {client}, daemon {daemon}")]
    IncompatibleVersion { client: u32, daemon: u32 },
    #[error("daemon wire-version handshake failed: {0}")]
    Handshake(#[source] RpcError),
    #[error("daemon rpc: {0}")]
    Rpc(#[from] RpcError),
    #[error("daemon: {0}")]
    Daemon(#[from] IpcError),
}

/// A wire-version-checked connection. Clones share the same transport.
#[derive(Clone, Debug)]
pub struct Client {
    rpc: AzvpnApiClient,
}

impl Client {
    /// Open the local daemon's Unix socket (`AZVPND_SOCKET` overrides the
    /// default) or its protected Windows named pipe. Requires a Tokio runtime.
    pub async fn connect() -> Result<Self, Error> {
        #[cfg(unix)]
        {
            Self::connect_to(socket_path()).await
        }
        #[cfg(windows)]
        {
            use azvpn_ipc::transport::windows::{PIPE_PATH, connect_client};
            let pipe = connect_client().map_err(|source| {
                let endpoint = PathBuf::from(PIPE_PATH);
                // ERROR_PIPE_BUSY (231) also means the pipe cannot accept a client.
                if source.kind() == io::ErrorKind::NotFound || source.raw_os_error() == Some(231) {
                    Error::Unavailable { endpoint, source }
                } else {
                    Error::Connect { endpoint, source }
                }
            })?;
            Self::handshake(pipe).await
        }
    }

    /// Open an explicitly selected Unix daemon socket.
    #[cfg(unix)]
    pub async fn connect_to(path: impl AsRef<std::path::Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let socket = tokio::net::UnixStream::connect(path)
            .await
            .map_err(|source| {
                let endpoint = path.to_owned();
                match source.kind() {
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                        Error::Unavailable { endpoint, source }
                    }
                    _ => Error::Connect { endpoint, source },
                }
            })?;
        Self::handshake(socket).await
    }

    async fn handshake(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> Result<Self, Error> {
        let framed = LengthDelimitedCodec::builder().new_framed(stream);
        let transport = serde_transport::new(framed, Bincode::default());
        let rpc = AzvpnApiClient::new(Config::default(), transport).spawn();
        let daemon = rpc
            .wire_version(with_timeout(Duration::from_secs(3)))
            .await
            .map_err(Error::Handshake)?;
        if daemon != WIRE_VERSION {
            return Err(Error::IncompatibleVersion {
                client: WIRE_VERSION,
                daemon,
            });
        }
        Ok(Self { rpc })
    }

    /// Bring up a tunnel and wait for readiness. Supply the parsed profile
    /// and any credentials acquired in the calling user's session. Once
    /// the daemon starts the tunnel, dropping this future only stops waiting.
    /// Use [`Client::down`] to stop the tunnel.
    pub async fn up(&self, request: UpRequest) -> Result<(), Error> {
        Ok(self.rpc.up(tunnel_context(), request).await??)
    }

    /// Wait for host cleanup and child exit, or report that the daemon was idle.
    pub async fn down(&self, request: DownRequest) -> Result<DisconnectOutcome, Error> {
        Ok(self.rpc.down(tunnel_context(), request).await??)
    }

    /// Return the active session, including its current connection state.
    pub async fn status(&self) -> Result<Option<StatusReport>, Error> {
        Ok(self.rpc.status(context::current()).await??)
    }

    /// Read the session and its tunnel routes.
    pub async fn info(&self) -> Result<InfoReport, Error> {
        Ok(self.rpc.info(context::current()).await??)
    }

    /// Read the last gateway push, if one has arrived for this connection.
    /// Its options can contain an OpenVPN authentication token.
    pub async fn pushed(&self) -> Result<Option<PushOptions>, Error> {
        Ok(self.rpc.pushed(context::current()).await??)
    }

    /// Return the daemon's package version.
    pub async fn version(&self) -> Result<String, Error> {
        Ok(self.rpc.version(context::current()).await?)
    }
}

fn with_timeout(timeout: Duration) -> context::Context {
    let mut ctx = context::current();
    ctx.deadline = Instant::now() + timeout;
    ctx
}

// Tunnel setup and cleanup can both outlast the ordinary query deadline.
fn tunnel_context() -> context::Context {
    with_timeout(Duration::from_mins(3))
}

#[cfg(test)]
mod tests {
    use super::*;
    use azvpn_ipc::{AzvpnApiRequest, AzvpnApiResponse};
    use futures::StreamExt;
    use tarpc::server::{BaseChannel, Channel, serve};

    #[tokio::test]
    async fn incompatible_daemon_is_rejected_before_returning_a_client() {
        let (stream, peer) = tokio::io::duplex(4096);
        let framed = LengthDelimitedCodec::builder().new_framed(peer);
        let transport = serde_transport::new(framed, Bincode::default());
        let old_version = WIRE_VERSION - 1;
        let daemon = BaseChannel::with_defaults(transport)
            .execute(serve(move |_, req| async move {
                assert!(matches!(req, AzvpnApiRequest::WireVersion {}));
                Ok(AzvpnApiResponse::WireVersion(old_version))
            }))
            .for_each_concurrent(None, |response| response);
        let server = tokio::spawn(daemon);
        let result = Client::handshake(stream).await;
        assert!(
            matches!(result, Err(Error::IncompatibleVersion { client: WIRE_VERSION, daemon }) if daemon == old_version)
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn disconnected_peer_is_a_handshake_failure() {
        let (stream, peer) = tokio::io::duplex(4096);
        drop(peer);
        assert!(matches!(
            Client::handshake(stream).await,
            Err(Error::Handshake(_))
        ));
    }
}
