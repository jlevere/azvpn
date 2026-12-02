//! Linux DNS management. Two backends, picked at first-apply time:
//!
//! 1. **systemd-resolved over D-Bus** — modern Debian 12 / Ubuntu 22+ /
//!    Fedora / Amazon Linux 2023 / Azure Linux / NixOS-with-default-
//!    networking. We call `org.freedesktop.resolve1.Manager.SetLinkDNS`
//!    + `SetLinkDomains` keyed on our tun interface index. Split-DNS
//!    only — the pushed servers handle `*.<suffix>`, the rest of the
//!    host's traffic uses whatever DNS it had before. `RevertLink` on
//!    disconnect restores the kernel's view to defaults.
//!
//! 2. **Direct `/etc/resolv.conf`** — last-resort fallback for systems
//!    where resolved is absent (Amazon Linux 2, ancient containers,
//!    minimalist Alpine). We snapshot the existing `resolv.conf` to
//!    `/var/run/azvpn/resolv.conf.bak`, write a new one with `search` +
//!    `nameserver` lines, and restore on disconnect. *Global* DNS, not
//!    split — but on the corporate networks azvpn targets, the pushed
//!    DNS server typically handles public names too.
//!
//! Both backends are sync-or-async respectively but funnel through the
//! same `DnsManager::apply` / `clear` entry points so the connect loop
//! doesn't care which is live. We never shell out to `resolvectl` /
//! `systemctl` / `nmcli` etc. (see `feedback-no-shelling-out`).

#![cfg(target_os = "linux")]

use std::fs;
use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use tracing::{info, warn};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("dbus: {0}")]
    Dbus(#[from] zbus::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("couldn't find network interface bound to tunnel IP {0}")]
    InterfaceNotFound(IpAddr),
    #[error("multiple network interfaces have tunnel IP {0}; cannot safely assign DNS")]
    AmbiguousInterface(IpAddr),
    #[error("apply called without a tunnel-local IP — Linux needs one to scope SetLinkDNS")]
    MissingTunnelLocal,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Backend-dispatching DNS manager. Lazy-detects which backend the host
/// uses on the first `apply` call so the daemon doesn't pay for a D-Bus
/// connection it never needs (e.g. when the daemon runs but no connect
/// has been attempted).
pub struct DnsManager {
    backend: Option<Backend>,
}

impl Default for DnsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsManager {
    #[must_use]
    pub const fn new() -> Self {
        Self { backend: None }
    }

    /// Install or replace DNS settings. `tunnel_local` is required for
    /// the systemd-resolved backend (it scopes settings to the tun's
    /// ifindex). The direct-file backend ignores it.
    ///
    /// Named `install` rather than `apply` so the `DnsManager` trait
    /// impl in `azvpn-core::dns` can call `self.install(...)` without
    /// the inherent-vs-trait-method ambiguity Rust resolves silently
    /// in one direction (and surprises future readers in the other).
    ///
    /// # Panics
    /// `self.backend` is guaranteed `Some(_)` after the
    /// `is_none()` check + assignment above; the subsequent
    /// `.expect()` is therefore structurally unreachable.
    pub async fn install(
        &mut self,
        suffixes: &[&str],
        servers: &[IpAddr],
        tunnel_local: Option<IpAddr>,
    ) -> Result<()> {
        if self.backend.is_none() {
            self.backend = Some(detect_backend().await);
        }
        match self.backend.as_mut().expect("just set above") {
            Backend::Resolved(b) => {
                let tunnel_local = tunnel_local.ok_or(Error::MissingTunnelLocal)?;
                b.apply(suffixes, servers, tunnel_local).await
            }
            Backend::Direct(b) => b.apply(suffixes, servers),
        }
    }

    /// Restore the host settings owned by this connection.
    pub async fn revert(&mut self) -> Result<()> {
        match self.backend.as_mut() {
            None => Ok(()),
            Some(Backend::Resolved(b)) => b.clear().await,
            Some(Backend::Direct(b)) => b.clear(),
        }
    }
}

enum Backend {
    Resolved(ResolvedBackend),
    Direct(DirectBackend),
}

/// Pick a backend per Tailscale's "Sisyphean DNS in Linux" logic
/// (`net/dns/manager_linux.go` in `tailscale/tailscale`, function
/// `dnsMode`). The owner of `/etc/resolv.conf` is the primary signal;
/// who *should* manage DNS for our tun depends on what that owner is
/// doing with theirs.
///
/// 1. Ping resolved on D-Bus first — if installed, this wakes it up
///    and makes it (re)write `/etc/resolv.conf` before the read below.
/// 2. Read the resolv.conf owner from the magic comment.
/// 3. Branch:
///    - **resolved owner**: verify it's actually the resolver (i.e.
///      `nameserver 127.0.0.53`). If so → resolved backend.
///    - **NetworkManager owner**: if NM is configured to delegate DNS
///      to resolved → resolved backend (modern NM ≥ 1.26.6 programs
///      resolved correctly). Otherwise → direct backend; NM's
///      per-link DNS API has a long-standing IPv6 bug (Tailscale
///      issue #1699) and racing NM's writer to resolv.conf is the
///      lesser evil.
///    - **resolvconf owner** or **unknown**: direct backend.
async fn detect_backend() -> Backend {
    // Connect-and-introspect up-front so a daemon that's installed-but-
    // idle wakes up and writes its resolv.conf header before we sample.
    // The connection doubles as the resolved backend we'd return — no
    // second probe needed downstream.
    let resolved_probe = ResolvedBackend::try_connect().await.ok();
    let resolv = fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    let signal = fingerprint(&resolv);

    let resolved_ok = |reason: &str, b: ResolvedBackend| {
        info!(backend = "systemd-resolved", fingerprint = ?signal, reason, "DNS backend selected");
        Backend::Resolved(b)
    };

    match (signal, resolved_probe) {
        (ResolvSignal::SystemdResolved, Some(b)) if resolv_points_at_resolved(&resolv) => {
            return resolved_ok("owner=resolved + points at 127.0.0.53", b);
        }
        (ResolvSignal::NetworkManager, Some(b)) if nm_is_using_resolved().await => {
            return resolved_ok("owner=NM, NM delegates DNS to resolved", b);
        }
        (ResolvSignal::Unknown, Some(b)) if resolv_points_at_resolved(&resolv) => {
            return resolved_ok("no magic comment but resolv.conf points at 127.0.0.53", b);
        }
        (ResolvSignal::NetworkManager, _) => {
            // NM owns resolv.conf and isn't delegating. Tailscale chose
            // `direct` here for two compounding reasons: NM's per-link
            // DNS API (Reapply) loses IPv6 config (issue #1699) and
            // NM ≥ 1.26.6 silently rejects DNS settings on unmanaged
            // devices, which is exactly what an externally-created
            // openvpn tun looks like. Empirically verified: NM Reapply
            // also strips our netlink-installed routes. Fall to direct
            // and accept the (rare) NM-wins-the-race-to-rewrite risk.
            warn!(
                "/etc/resolv.conf is managed by NetworkManager and NM is not \
                 delegating DNS to systemd-resolved — falling back to direct \
                 file. Subsequent NetworkManager changes take precedence."
            );
        }
        (ResolvSignal::Resolvconf, _) => {
            warn!(
                "/etc/resolv.conf is managed by resolvconf — proper resolvconf \
                 integration isn't wired yet; falling back to direct file."
            );
        }
        _ => {}
    }

    info!(backend = "direct-resolv.conf", fingerprint = ?signal, "DNS backend selected");
    Backend::Direct(DirectBackend::new())
}

/// True if `/etc/resolv.conf` has at least one nameserver line and
/// every nameserver is `127.0.0.53` (systemd-resolved's stub).
/// Tailscale's `resolvedIsActuallyResolver` — a resolv.conf that says
/// `# Generated by systemd-resolved` but points elsewhere is a
/// broken-config case we mustn't try to program resolved for.
fn resolv_points_at_resolved(resolv: &str) -> bool {
    let mut saw_any = false;
    for line in resolv.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            saw_any = true;
            let ip = rest.trim();
            if ip != "127.0.0.53" {
                return false;
            }
        }
    }
    saw_any
}

/// Ask NetworkManager what its DNS plugin mode is. Returns true if
/// `Mode == "systemd-resolved"`, i.e. NM hands DNS to resolved
/// instead of writing resolv.conf directly. Cheap D-Bus call (just a
/// property read); failure → assume NM isn't running and return false.
async fn nm_is_using_resolved() -> bool {
    let Ok(conn) = zbus::Connection::system().await else {
        return false;
    };
    let Ok(proxy) = NMDnsManagerProxy::new(&conn).await else {
        return false;
    };
    matches!(proxy.mode().await.as_deref(), Ok("systemd-resolved"))
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.DnsManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager/DnsManager"
)]
trait NMDnsManager {
    #[zbus(property)]
    fn mode(&self) -> zbus::Result<String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvSignal {
    SystemdResolved,
    NetworkManager,
    Resolvconf,
    Unknown,
}

/// Fingerprint `/etc/resolv.conf` by its self-identifying magic
/// comment (the one each manager prepends on write). We scan the
/// header rather than parse — comments can move, only their substrings
/// are stable.
fn fingerprint(resolv_conf: &str) -> ResolvSignal {
    // Look at the first few lines only — the manager always announces
    // itself in the header, and matching deeper would risk false hits
    // from user-added comments.
    let header: String = resolv_conf.lines().take(8).collect::<Vec<_>>().join("\n");
    if header.contains("systemd-resolved") {
        ResolvSignal::SystemdResolved
    } else if header.contains("NetworkManager") {
        ResolvSignal::NetworkManager
    } else if header.contains("resolvconf") {
        ResolvSignal::Resolvconf
    } else {
        ResolvSignal::Unknown
    }
}

// ─── systemd-resolved backend ───────────────────────────────────────

/// Generated client proxy for `org.freedesktop.resolve1.Manager`. The
/// method signatures here mirror the interface XML at
/// `man org.freedesktop.resolve1`. We list only the calls we use; if
/// later work needs `SetLinkDNSEx`, `SetLinkDNSOverTLS`, etc., add
/// them here.
#[zbus::proxy(
    interface = "org.freedesktop.resolve1.Manager",
    default_service = "org.freedesktop.resolve1",
    default_path = "/org/freedesktop/resolve1"
)]
trait Resolved {
    /// Set the DNS servers for a network link.
    ///
    /// `addresses` is `a(iay)` — array of (address-family, raw-bytes)
    /// tuples. `AF_INET` gets 4 bytes, `AF_INET6` 16 bytes.
    #[zbus(name = "SetLinkDNS")]
    fn set_link_dns(&self, ifindex: i32, addresses: Vec<(i32, Vec<u8>)>) -> zbus::Result<()>;

    /// Set the search/route-only domains for a link.
    ///
    /// Each tuple is (domain, route-only-flag). With
    /// `route_only = true`, queries for that domain are sent to this
    /// link's DNS *and the link's DNS is not consulted for unrelated
    /// names* — i.e. split-DNS. That's what we want for VPN suffixes.
    fn set_link_domains(&self, ifindex: i32, domains: Vec<(String, bool)>) -> zbus::Result<()>;

    /// Restore the link's DNS configuration to whatever resolved had
    /// before our overrides. Idempotent for already-default links.
    fn revert_link(&self, ifindex: i32) -> zbus::Result<()>;
}

struct ResolvedBackend {
    conn: zbus::Connection,
    /// `ifindex` set on apply, used by `clear` to call `RevertLink` on
    /// the right link. `None` between construction and first apply.
    last_ifindex: Option<i32>,
}

impl ResolvedBackend {
    async fn try_connect() -> Result<Self> {
        let conn = zbus::Connection::system().await?;
        // Bus connection alone doesn't prove resolved is alive — the
        // dbus daemon answers on every system. Construct the proxy
        // and do a cheap introspection call to confirm the well-known
        // name is owned by *someone*. The introspect call returns
        // `zbus::fdo::Error` for protocol-level failures (no owner,
        // service not running, etc.) — funnel into our `Dbus`
        // variant via the lossless `From<zbus::fdo::Error> for
        // zbus::Error` impl rather than carrying a second error type.
        let proxy = ResolvedProxy::new(&conn).await?;
        proxy.0.introspect().await.map_err(zbus::Error::from)?;
        Ok(Self {
            conn,
            last_ifindex: None,
        })
    }

    async fn apply(
        &mut self,
        suffixes: &[&str],
        servers: &[IpAddr],
        tunnel_local: IpAddr,
    ) -> Result<()> {
        let ifindex = find_ifindex_by_local_ip(tunnel_local)?;
        let proxy = ResolvedProxy::new(&self.conn).await?;

        // SetLinkDNS first so resolved already has the servers when
        // the SetLinkDomains call ties suffixes to this link. The
        // other order would briefly serve "we know this suffix
        // belongs to this link, which has no DNS — drop the query"
        // for the gap between calls.
        let addrs: Vec<(i32, Vec<u8>)> = servers
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(v4) => (libc::AF_INET, v4.octets().to_vec()),
                IpAddr::V6(v6) => (libc::AF_INET6, v6.octets().to_vec()),
            })
            .collect();
        proxy.set_link_dns(ifindex, addrs).await?;
        self.last_ifindex = Some(ifindex);

        let domains: Vec<(String, bool)> = suffixes
            .iter()
            .map(|s| (s.trim_start_matches('.').to_string(), true))
            .collect();
        proxy.set_link_domains(ifindex, domains).await?;

        info!(
            ifindex,
            tunnel_local = %tunnel_local,
            suffixes = ?suffixes,
            servers = ?servers,
            "applied DNS via systemd-resolved"
        );
        Ok(())
    }

    async fn clear(&mut self) -> Result<()> {
        let Some(ifindex) = self.last_ifindex else {
            return Ok(());
        };
        let proxy = ResolvedProxy::new(&self.conn).await?;
        match proxy.revert_link(ifindex).await {
            Ok(()) => {}
            // resolved already released its per-link settings when the tun disappeared.
            Err(zbus::Error::MethodError(name, ..))
                if name.as_str() == "org.freedesktop.resolve1.NoSuchLink" => {}
            Err(e) => return Err(e.into()),
        }
        self.last_ifindex = None;
        info!(ifindex, "reverted resolved link to defaults");
        Ok(())
    }
}

/// Two VPNs may assign the same local IP. Only configure a link when
/// the address from OpenVPN identifies it unambiguously.
fn find_ifindex_by_local_ip(addr: IpAddr) -> Result<i32> {
    let interfaces = if_addrs::get_if_addrs()?;
    let mut matches = interfaces.iter().filter(|iface| iface.ip() == addr);
    let first = matches.next().ok_or(Error::InterfaceNotFound(addr))?;
    if matches.any(|other| other.name != first.name) {
        return Err(Error::AmbiguousInterface(addr));
    }
    first
        .index
        .and_then(|index| i32::try_from(index).ok())
        .ok_or(Error::InterfaceNotFound(addr))
}

// ─── direct /etc/resolv.conf backend ────────────────────────────────

const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLV_CONF_BAK: &str = "/var/run/azvpn/resolv.conf.bak";

struct DirectBackend {
    edit: Option<ResolvConfEdit>,
    /// Paths are pinned in fields so the test suite can swap them
    /// for tempfile-based ones. Production code uses `default()`
    /// which fills in the system paths above.
    resolv_path: PathBuf,
    backup_path: PathBuf,
}

/// The fallback edits a single global resolver file. Keep the exact target
/// and bytes we installed so a subsequent writer can take ownership.
struct ResolvConfEdit {
    path: PathBuf,
    original: Option<Vec<u8>>,
    installed: Vec<u8>,
}

fn resolver_target(path: &Path) -> std::io::Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(_) => fs::canonicalize(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path.to_owned()),
        Err(e) => Err(e),
    }
}

fn read_if_present(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(body) => Ok(Some(body)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl DirectBackend {
    fn new() -> Self {
        Self {
            edit: None,
            resolv_path: PathBuf::from(RESOLV_CONF),
            backup_path: PathBuf::from(RESOLV_CONF_BAK),
        }
    }

    fn apply(&mut self, suffixes: &[&str], servers: &[IpAddr]) -> Result<()> {
        let path = resolver_target(&self.resolv_path)?;
        let current = read_if_present(&path)?;
        let body = render_resolv_conf(suffixes, servers).into_bytes();
        if let Some(edit) = &mut self.edit {
            if edit.path != path || current.as_ref() != Some(&edit.installed) {
                return Err(std::io::Error::other(
                    "another DNS manager changed resolv.conf during the VPN session",
                )
                .into());
            }
            write_atomic(&path, &body)?;
            edit.installed = body;
        } else {
            if let Some(parent) = self.backup_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&self.backup_path, current.as_deref().unwrap_or_default())?;
            write_atomic(&path, &body)?;
            self.edit = Some(ResolvConfEdit {
                path,
                original: current,
                installed: body,
            });
        }
        info!(
            path = %self.resolv_path.display(),
            suffixes = ?suffixes,
            servers = ?servers,
            "wrote /etc/resolv.conf (direct backend)"
        );
        Ok(())
    }

    fn clear(&mut self) -> Result<()> {
        let Some(edit) = &self.edit else {
            return Ok(());
        };
        // A manager may have replaced our former target with a symlink or
        // another file, or removed it. Leave its replacement in place.
        let regular_file = match fs::symlink_metadata(&edit.path) {
            Ok(meta) => meta.is_file(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        if regular_file && read_if_present(&edit.path)?.as_ref() == Some(&edit.installed) {
            if let Some(original) = &edit.original {
                write_atomic(&edit.path, original)?;
            } else {
                fs::remove_file(&edit.path)?;
            }
            info!(path = %edit.path.display(), "restored resolver configuration");
        } else {
            info!(path = %edit.path.display(), "preserving external resolver change");
        }
        self.edit = None;
        let _ = fs::remove_file(&self.backup_path);
        Ok(())
    }
}

fn render_resolv_conf(suffixes: &[&str], servers: &[IpAddr]) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("# Written by azvpnd — restored on disconnect.\n");
    if !suffixes.is_empty() {
        out.push_str("search ");
        out.push_str(
            &suffixes
                .iter()
                .map(|s| s.trim_start_matches('.'))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
        );
        out.push('\n');
    }
    for s in servers {
        // resolv.conf only handles IPv4 + IPv6 syntactically; the kernel
        // resolver decides whether it can actually route the family.
        out.push_str(&format!("nameserver {s}\n"));
    }
    out
}

/// Write `bytes` to `path` atomically: tempfile in the same directory,
/// `rename`. Avoids exposing a half-written `/etc/resolv.conf` if the
/// process dies mid-write — at worst the previous content stays.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(".azvpn-resolv-")
        .permissions(fs::Permissions::from_mode(0o644))
        .tempfile_in(parent)?;
    match fs::metadata(path) {
        Ok(meta) => {
            // A manager-owned symlink target must remain writable by its owner.
            tmp.as_file().set_permissions(meta.permissions())?;
            std::os::unix::fs::fchown(tmp.as_file(), Some(meta.uid()), Some(meta.gid()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    #[ignore = "requires systemd-resolved and a disposable interface with AZVPN_TEST_RESOLVED_IP"]
    async fn resolved_installs_and_reverts_link_dns() {
        let local = ip(&std::env::var("AZVPN_TEST_RESOLVED_IP").unwrap());
        let index = find_ifindex_by_local_ip(local).unwrap();
        let mut backend = ResolvedBackend::try_connect().await.unwrap();
        let manager = ResolvedProxy::new(&backend.conn).await.unwrap();
        let path: zbus::OwnedObjectPath = manager.inner().call("GetLink", &(index,)).await.unwrap();
        let link: zbus::Proxy<'_> = zbus::proxy::Builder::new(&backend.conn)
            .destination("org.freedesktop.resolve1")
            .path(path)
            .interface("org.freedesktop.resolve1.Link")
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .unwrap();
        let read_dns = || link.get_property::<Vec<(i32, Vec<u8>)>>("DNS");
        let read_domains = || link.get_property::<Vec<(String, bool)>>("Domains");
        assert_eq!(read_dns().await.unwrap(), []);
        assert_eq!(read_domains().await.unwrap(), []);
        backend
            .apply(&[".vpn.example"], &[ip("192.0.2.53")], local)
            .await
            .unwrap();
        let active_dns = read_dns().await.unwrap();
        let domains = read_domains().await.unwrap();
        backend.clear().await.unwrap();
        assert_eq!(active_dns, [(libc::AF_INET, vec![192, 0, 2, 53])]);
        assert_eq!(domains, [("vpn.example".to_string(), true)]);
        assert_eq!(read_dns().await.unwrap(), []);
        assert_eq!(read_domains().await.unwrap(), []);
    }

    #[test]
    fn render_resolv_conf_basic() {
        let out = render_resolv_conf(&["corp.example.com"], &[ip("10.0.0.36")]);
        assert!(out.contains("search corp.example.com"));
        assert!(out.contains("nameserver 10.0.0.36"));
    }

    #[test]
    fn render_resolv_conf_strips_leading_dots() {
        let out = render_resolv_conf(&[".corp.example.com", "internal.net"], &[ip("10.0.0.36")]);
        assert!(out.contains("search corp.example.com internal.net"));
    }

    #[test]
    fn render_resolv_conf_drops_empty_after_strip() {
        let out = render_resolv_conf(&[".", "corp.example.com"], &[ip("10.0.0.36")]);
        assert!(out.contains("search corp.example.com\n"));
    }

    #[test]
    fn render_resolv_conf_no_suffixes_omits_search_line() {
        let out = render_resolv_conf(&[], &[ip("10.0.0.36")]);
        assert!(!out.contains("search"));
        assert!(out.contains("nameserver 10.0.0.36"));
    }

    #[test]
    fn direct_backend_apply_and_restore_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        let backup = dir.path().join("resolv.conf.bak");
        let original = b"# original\nnameserver 1.1.1.1\n";
        fs::write(&resolv, original).unwrap();

        let mut be = DirectBackend {
            edit: None,
            resolv_path: resolv.clone(),
            backup_path: backup.clone(),
        };
        be.apply(&["corp.example.com"], &[ip("10.0.0.36")]).unwrap();

        let written = fs::read(&resolv).unwrap();
        assert!(
            written
                .windows(b"10.0.0.36".len())
                .any(|w| w == b"10.0.0.36")
        );
        assert_eq!(fs::read(&backup).unwrap(), original);

        be.clear().unwrap();
        assert_eq!(fs::read(&resolv).unwrap(), original);
        assert!(!backup.exists(), "backup file should be removed on restore");
    }

    #[test]
    fn direct_backend_preserves_foreign_changes_on_reapply_and_disconnect() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("managed.conf");
        let resolv = dir.path().join("resolv.conf");
        let foreign = b"nameserver 192.0.2.54\n";
        fs::write(&target, b"nameserver 192.0.2.1\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink(&target, &resolv).unwrap();
        let mut backend = DirectBackend {
            edit: None,
            resolv_path: resolv.clone(),
            backup_path: dir.path().join("resolv.conf.bak"),
        };
        backend
            .apply(&["corp.example"], &[ip("192.0.2.53")])
            .unwrap();
        assert_eq!(fs::read_link(&resolv).unwrap(), target);
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o640);
        fs::write(&target, foreign).unwrap();
        assert!(
            backend
                .apply(&["new.example"], &[ip("192.0.2.55")])
                .is_err()
        );
        backend.clear().unwrap();
        assert_eq!(fs::read_link(&resolv).unwrap(), target);
        assert_eq!(fs::read(&target).unwrap(), foreign);
    }

    #[test]
    fn fingerprint_detects_systemd_resolved() {
        let body = "# This is /run/systemd/resolve/stub-resolv.conf managed by \
                    man:systemd-resolved(8).\n\
                    nameserver 127.0.0.53\n";
        assert_eq!(fingerprint(body), ResolvSignal::SystemdResolved);
    }

    #[test]
    fn fingerprint_detects_network_manager() {
        let body = "# Generated by NetworkManager\nsearch lan\nnameserver 192.168.1.1\n";
        assert_eq!(fingerprint(body), ResolvSignal::NetworkManager);
    }

    #[test]
    fn fingerprint_detects_resolvconf() {
        let body = "# Generated by resolvconf\nnameserver 1.1.1.1\n";
        assert_eq!(fingerprint(body), ResolvSignal::Resolvconf);
    }

    #[test]
    fn fingerprint_unknown_when_no_magic_comment() {
        let body = "nameserver 1.1.1.1\nnameserver 8.8.8.8\n";
        assert_eq!(fingerprint(body), ResolvSignal::Unknown);
    }

    #[test]
    fn fingerprint_ignores_magic_strings_past_header() {
        // 10 lines of nameservers, then a stray manager-style comment.
        // Our fingerprint only looks at the first ~8 lines, so this
        // is correctly classified as Unknown.
        let mut body = String::new();
        for i in 0..10 {
            body.push_str(&format!("nameserver 10.0.0.{i}\n"));
        }
        body.push_str("# Generated by NetworkManager (decoy in body)\n");
        assert_eq!(fingerprint(&body), ResolvSignal::Unknown);
    }

    #[test]
    fn direct_backend_clear_without_apply_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let mut be = DirectBackend {
            edit: None,
            resolv_path: dir.path().join("resolv.conf"),
            backup_path: dir.path().join("resolv.conf.bak"),
        };
        // No apply was called → no backup → clear is a no-op without
        // touching the filesystem.
        be.clear().unwrap();
    }
}
