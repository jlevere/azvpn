//! Platform-agnostic DNS management interface.

use std::net::IpAddr;

use async_trait::async_trait;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Platform impl failed to apply the settings. Body is a platform-
    /// specific string; the caller treats it as opaque.
    #[error("dns: {0}")]
    Operation(String),

    /// DNS management is unavailable on this platform.
    #[error("dns: not implemented for this platform")]
    NotImplemented,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Linux uses the tunnel-local IP to identify the link for systemd-resolved.
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsApplyCtx {
    pub tunnel_local: Option<IpAddr>,
}

/// Manage the session's split DNS settings. The supervisor explicitly awaits
/// `clear` so it can report any teardown error to the caller.
#[async_trait]
pub trait DnsManager: Send {
    /// Install or replace the active DNS settings.
    ///
    /// `suffixes` are split-horizon match domains (e.g.
    /// `["corp.example.com", "internal.example.net"]`); a name matching
    /// any of them resolves via `servers`. Empty inputs are treated as
    /// "no settings to apply" — the implementation may keep prior
    /// state in place or clear it; callers should explicitly call
    /// [`clear`](Self::clear) for a teardown.
    async fn apply(
        &mut self,
        suffixes: &[&str],
        servers: &[IpAddr],
        ctx: &DnsApplyCtx,
    ) -> Result<()>;

    /// Remove any live DNS settings this manager owns. Idempotent.
    async fn clear(&mut self) -> Result<()>;
}

/// Return the platform-appropriate [`DnsManager`] impl. Each platform
/// supplies a concrete type in its `tunnel-*` crate; the trait impls
/// live here so platform crates stay as leaf nodes without a dependency
/// on `core`.
#[cfg(target_os = "macos")]
pub fn new_manager() -> Box<dyn DnsManager> {
    Box::new(azvpn_tunnel_darwin::DnsGuard::new())
}

#[cfg(target_os = "macos")]
#[async_trait]
impl DnsManager for azvpn_tunnel_darwin::DnsGuard {
    async fn apply(
        &mut self,
        suffixes: &[&str],
        servers: &[IpAddr],
        _ctx: &DnsApplyCtx,
    ) -> Result<()> {
        self.update(suffixes, servers)
            .map_err(|e| Error::Operation(e.to_string()))
    }
    async fn clear(&mut self) -> Result<()> {
        self.remove().map_err(|e| Error::Operation(e.to_string()))
    }
}

#[cfg(target_os = "linux")]
pub fn new_manager() -> Box<dyn DnsManager> {
    Box::new(azvpn_tunnel_linux::DnsManager::new())
}

#[cfg(target_os = "linux")]
#[async_trait]
impl DnsManager for azvpn_tunnel_linux::DnsManager {
    async fn apply(
        &mut self,
        suffixes: &[&str],
        servers: &[IpAddr],
        ctx: &DnsApplyCtx,
    ) -> Result<()> {
        self.install(suffixes, servers, ctx.tunnel_local)
            .await
            .map_err(|e| Error::Operation(e.to_string()))
    }
    async fn clear(&mut self) -> Result<()> {
        self.revert()
            .await
            .map_err(|e| Error::Operation(e.to_string()))
    }
}

#[cfg(target_os = "windows")]
pub fn new_manager() -> Box<dyn DnsManager> {
    Box::new(azvpn_tunnel_windows::DnsManager::new())
}

#[cfg(target_os = "windows")]
#[async_trait]
impl DnsManager for azvpn_tunnel_windows::DnsManager {
    async fn apply(
        &mut self,
        suffixes: &[&str],
        servers: &[IpAddr],
        _ctx: &DnsApplyCtx,
    ) -> Result<()> {
        // NRPT writes are synchronous (winreg + a handful of
        // `RegSet*` calls per rule, ~ms-scale). Wrap in the async
        // signature; no spawn_blocking needed at this scale.
        self.install(suffixes, servers)
            .map_err(|e| Error::Operation(e.to_string()))
    }
    async fn clear(&mut self) -> Result<()> {
        self.revert().map_err(|e| Error::Operation(e.to_string()))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub fn new_manager() -> Box<dyn DnsManager> {
    Box::new(NoopManager)
}

/// Last-resort impl for unsupported platforms — exists so the build
/// succeeds even on, say, FreeBSD. All operations return
/// `Error::NotImplemented`.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub struct NoopManager;

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
#[async_trait]
impl DnsManager for NoopManager {
    async fn apply(&mut self, _: &[&str], _: &[IpAddr], _: &DnsApplyCtx) -> Result<()> {
        Err(Error::NotImplemented)
    }
    async fn clear(&mut self) -> Result<()> {
        Ok(())
    }
}
