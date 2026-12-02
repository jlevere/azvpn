//! Route installation as a Rust-owned concern.
//!
//! Previously we let openvpn install pushed routes itself, which on
//! macOS / Linux means shelling out to `route(8)` / `ip(8)` per route.
//! Switching openvpn to `--route-noexec` and installing them here via
//! the `net-route` crate eliminates 20-ish fork+execs per connect and
//! mirrors Mullvad's "Rust owns the network state" pattern.
//!
//! [`RouteManager::apply`] is **set-replace** semantics: pass the
//! desired route set + gateway, and the manager diffs against what's
//! already installed, deleting routes you no longer want and adding
//! the new ones. That makes mid-connection re-pushes (TLS reneg with a
//! changed route set, HA failover) idempotent and minimal-impact —
//! the only kernel changes are the actual deltas.
//!
//! [`RouteManager::clear`] is `async` (the underlying delete is), so
//! callers must `.await` it on the connect happy path. The `Drop` impl
//! is a best-effort fallback that warns if routes leak; it can't run
//! async work cleanly so for a non-panicking shutdown the explicit
//! `clear().await` is the right path.

use std::collections::HashMap;
use std::net::IpAddr;

use azvpn_openvpn::PushedRoute;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use net_route::Route;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::Handle;
#[cfg(not(target_os = "linux"))]
pub(crate) use net_route::Handle;
use tracing::{debug, info, warn};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("route handle: {0}")]
    Handle(std::io::Error),
    #[error("route add: {dest}: {source}")]
    Add {
        dest: IpNet,
        #[source]
        source: std::io::Error,
    },
    #[error("route delete: {dest}: {source}")]
    Delete {
        dest: IpNet,
        #[source]
        source: std::io::Error,
    },
}

/// Lossless conversion of a parsed-from-PUSH_REPLY route into the typed
/// CIDR form used everywhere downstream. Returns `Err` for an invalid
/// (address-family, prefix-length) pairing — shouldn't normally happen
/// because the management-line parser bounds prefixes at parse time,
/// but we'd rather skip a bad route with a warn than panic.
pub fn pushed_to_ipnet(r: &PushedRoute) -> Result<IpNet, ipnet::PrefixLenError> {
    match r.destination {
        IpAddr::V4(a) => Ipv4Net::new(a, r.prefix).map(IpNet::V4),
        IpAddr::V6(a) => Ipv6Net::new(a, r.prefix).map(IpNet::V6),
    }
}

/// Synthesize the `def1` split routes for a redirect-gateway push.
///
/// `0.0.0.0/1` + `128.0.0.0/1` together cover every IPv4 destination
/// and bear a longer prefix than the system's `0.0.0.0/0` default
/// route, so they take precedence in the kernel's longest-prefix-match
/// without modifying or replacing the original default. Same idea for
/// `::/1` + `8000::/1`. This is the openvpn `def1` idiom — strictly
/// safer than tearing down `0.0.0.0/0` because a crashed daemon leaves
/// the original default route intact.
///
/// # Panics
/// Theoretically panics if `Ipv4Net::new(addr, 1)` or `Ipv6Net::new(addr, 1)`
/// can fail for prefix=1, which they can't: prefix 1 is bounded well below
/// the 32 / 128 maxima. Kept as `expect` rather than `unwrap` so a future
/// `ipnet` major bump that changes invariants surfaces with a clear message.
#[must_use]
pub fn redirect_gateway_routes(rg: azvpn_openvpn::RedirectGateway) -> Vec<IpNet> {
    let mut routes = Vec::with_capacity(4);
    if rg.covers_ipv4() {
        routes.push(IpNet::V4(
            Ipv4Net::new(std::net::Ipv4Addr::UNSPECIFIED, 1)
                .expect("prefix=1 is always valid for IPv4"),
        ));
        routes.push(IpNet::V4(
            Ipv4Net::new(std::net::Ipv4Addr::new(128, 0, 0, 0), 1)
                .expect("prefix=1 is always valid for IPv4"),
        ));
    }
    if rg.covers_ipv6() {
        routes.push(IpNet::V6(
            Ipv6Net::new(std::net::Ipv6Addr::UNSPECIFIED, 1)
                .expect("prefix=1 is always valid for IPv6"),
        ));
        routes.push(IpNet::V6(
            Ipv6Net::new(std::net::Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1)
                .expect("prefix=1 is always valid for IPv6"),
        ));
    }
    routes
}

/// Compute the (`to_add`, `to_remove`) split between `current` and `desired`
/// route sets, where each route is keyed by destination CIDR and carries
/// its gateway. A CIDR present in both with a different gateway counts
/// as both add and remove (gateway change → re-install). Pure function
/// — exists so the diff is unit-testable without touching the kernel.
#[must_use]
fn diff(
    current: &HashMap<IpNet, IpAddr>,
    desired: &HashMap<IpNet, IpAddr>,
) -> (Vec<IpNet>, Vec<IpNet>) {
    let to_remove: Vec<IpNet> = current
        .iter()
        .filter(|(net, gw)| desired.get(*net).is_none_or(|new_gw| new_gw != *gw))
        .map(|(net, _)| *net)
        .collect();
    let to_add: Vec<IpNet> = desired
        .iter()
        .filter(|(net, gw)| current.get(*net).is_none_or(|old_gw| old_gw != *gw))
        .map(|(net, _)| *net)
        .collect();
    (to_add, to_remove)
}

/// Match Windows IP Helper error codes that std's `io::Error` mapping
/// misses. `CreateIpForwardEntry2` and `DeleteIpForwardEntry2` return
/// Win32 codes that don't all surface as the same `io::ErrorKind` Unix
/// kernel-route errors do — so we widen the match.
fn is_already_exists(e: &std::io::Error) -> bool {
    // EEXIST (17) on Unix maps to AlreadyExists. On Windows
    // ERROR_OBJECT_ALREADY_EXISTS (5010) is what
    // CreateIpForwardEntry2 returns for a duplicate route and std
    // does NOT map it to AlreadyExists.
    e.kind() == std::io::ErrorKind::AlreadyExists || e.raw_os_error() == Some(5010)
}

/// Kernel-route delete that means "this entry doesn't exist." `ESRCH`
/// on Unix; Win32 `ERROR_NOT_FOUND` (2) on Windows. Also accepted
/// from cleanup-on-startup where the kernel may have already torn
/// the routes down (`crate::cleanup::clear_routes`).
pub(crate) fn is_not_found(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
        || e.raw_os_error() == Some(libc::ESRCH)
        || e.raw_os_error() == Some(2)
}

/// Owns the set of routes we've installed for the live tunnel. Holds an
/// open `net_route::Handle` so successive `apply` / `clear` calls reuse
/// the same kernel session.
pub struct RouteManager {
    handle: Handle,
    installed: HashMap<IpNet, IpAddr>,
    /// Interface index used when adding routes — same value for every
    /// route in the live set, since they all transit the same tunnel
    /// interface. Stored so `clear()` rebuilds each route with the
    /// same shape used to add it; Windows's `DeleteIpForwardEntry2`
    /// matches on `InterfaceIndex`, so a delete without it silently
    /// fails to find the entry. `None` on Unix (kernel resolves the
    /// iface from the gateway alone).
    installed_ifindex: Option<u32>,
}

impl RouteManager {
    pub fn new() -> Result<Self, Error> {
        let handle = Handle::new().map_err(Error::Handle)?;
        Ok(Self {
            handle,
            installed: HashMap::new(),
            installed_ifindex: None,
        })
    }

    /// Resolve the interface index `local_ip` is bound to by reading
    /// the routing table for the on-link host route the kernel
    /// auto-installs when an interface gets an address.
    ///
    /// Used to set `Route::with_ifindex` on Windows, where
    /// `CreateIpForwardEntry2` returns `ERROR_NOT_FOUND` (2) without
    /// an explicit `InterfaceIndex` — gateway-only routes work on
    /// Unix because the kernel resolves the iface from the next-hop,
    /// but Windows refuses.
    ///
    /// On Unix the kernel installs the host route synchronously with
    /// the tun device, so one read of the route table is enough. On
    /// Windows the daemon receives the `PUSH_REPLY` before openvpn
    /// finishes `netsh interface ip set address`, so we poll briefly
    /// until the host route appears. Returns `None` after timeout
    /// (Unix happy path falls through immediately if not found).
    pub async fn resolve_local_ifindex(&self, local_ip: IpAddr) -> Option<u32> {
        let host_prefix = match local_ip {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        if let Some(idx) = self.lookup_host_route_ifindex(local_ip, host_prefix).await {
            return Some(idx);
        }
        #[cfg(target_os = "windows")]
        {
            const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
            const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
            let deadline = std::time::Instant::now() + TIMEOUT;
            while std::time::Instant::now() < deadline {
                tokio::time::sleep(POLL_INTERVAL).await;
                if let Some(idx) = self.lookup_host_route_ifindex(local_ip, host_prefix).await {
                    return Some(idx);
                }
            }
        }
        None
    }

    async fn lookup_host_route_ifindex(&self, local_ip: IpAddr, host_prefix: u8) -> Option<u32> {
        let routes = self.handle.list().await.ok()?;
        routes
            .into_iter()
            .find(|r| r.destination == local_ip && r.prefix == host_prefix)
            .and_then(|r| r.ifindex)
    }

    /// Snapshot of `(destination, gateway)` pairs currently believed to
    /// be live in the kernel. The connect loop serializes this into the
    /// cleanup manifest after each apply so a crashed-then-restarted
    /// daemon can find and tear down the routes its predecessor left
    /// behind. Cheap clone — the inner map is small (handful to a few
    /// dozen entries) and only grabbed at the apply/clear boundaries.
    pub(crate) fn installed_routes(&self) -> Vec<crate::cleanup::RouteEntry> {
        self.installed
            .iter()
            .map(|(&destination, &gateway)| crate::cleanup::RouteEntry {
                destination,
                gateway,
                ifindex: self.installed_ifindex,
            })
            .collect()
    }

    /// Replace the live routes with the specified destination-to-gateway map.
    /// Computes the diff against currently-installed routes, deletes
    /// removed entries, adds new ones — first call from an empty state
    /// adds everything, subsequent calls only touch what changed.
    /// An existing matching kernel route can be reused without owning it.
    ///
    /// `ifindex` is the interface routes should transit. Required on
    /// Windows; harmless and recommended on Unix (makes the route
    /// deterministic regardless of how the kernel would resolve the
    /// next-hop). Pass `None` to leave iface resolution to the kernel
    /// — works on Linux / macOS, fails on Windows.
    pub async fn apply(
        &mut self,
        desired: &HashMap<IpNet, IpAddr>,
        ifindex: Option<u32>,
    ) -> Result<(), Error> {
        if self.installed_ifindex != ifindex {
            self.clear().await?;
        }
        let (to_add, to_remove) = diff(&self.installed, desired);
        let delete_ifindex = self.installed_ifindex;
        for net in &to_remove {
            let installed_gateway = self.installed[net];
            let route = build_route(net, installed_gateway, delete_ifindex);
            match self.handle.delete(&route).await {
                Ok(()) => {
                    debug!(dest = %net, "route removed");
                }
                Err(e) if is_not_found(&e) => {
                    // Route already gone — openvpn's internal restart
                    // tears down the kernel routes between push-reply
                    // cycles, so by the time we re-apply on the second
                    // push our installed-set still references routes
                    // the kernel already deleted. Drop to debug — this
                    // is the common case during reneg, not an error.
                    debug!(dest = %net, "route already absent");
                }
                Err(source) => return Err(Error::Delete { dest: *net, source }),
            }
            self.installed.remove(net);
        }

        self.installed_ifindex = ifindex;
        let existing = if to_add.is_empty() {
            Vec::new()
        } else {
            self.handle.list().await.map_err(Error::Handle)?
        };
        for net in &to_add {
            let gateway = desired[net];
            let route = build_route(net, gateway, ifindex);
            if existing.iter().any(|entry| same_route(&route, entry)) {
                debug!(dest = %net, "reusing existing route without taking ownership");
                continue;
            }
            if existing
                .iter()
                .any(|entry| entry.destination == net.network() && entry.prefix == net.prefix_len())
            {
                warn!(dest = %net, "tunnel prefix overlaps an existing route");
            }
            match self.handle.add(&route).await {
                Ok(()) => {
                    debug!(dest = %net, %gateway, ?ifindex, "route added");
                    self.installed.insert(*net, gateway);
                }
                Err(e) if is_already_exists(&e) => {
                    // Reuse an equivalent route without claiming ownership of it.
                    let existing = self.handle.list().await.map_err(Error::Handle)?;
                    if !existing.iter().any(|r| same_route(&route, r)) {
                        return Err(Error::Add {
                            dest: *net,
                            source: e,
                        });
                    }
                    debug!(dest = %net, "using existing tunnel route");
                }
                Err(source) => {
                    return Err(Error::Add { dest: *net, source });
                }
            }
        }

        info!(
            installed = self.installed.len(),
            added = to_add.len(),
            removed = to_remove.len(),
            ?ifindex,
            "route apply complete"
        );
        Ok(())
    }

    /// Attempt every removal and retain failed entries for the recovery manifest.
    pub async fn clear(&mut self) -> Result<(), Error> {
        let mut first_error = None;
        for (net, gateway) in std::mem::take(&mut self.installed) {
            let route = build_route(&net, gateway, self.installed_ifindex);
            if let Err(source) = self.handle.delete(&route).await
                && !is_not_found(&source)
            {
                self.installed.insert(net, gateway);
                first_error.get_or_insert(Error::Delete { dest: net, source });
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn same_route(wanted: &Route, actual: &Route) -> bool {
    #[cfg(target_os = "linux")]
    if wanted.table != actual.table {
        return false;
    }
    wanted.destination == actual.destination
        && wanted.prefix == actual.prefix
        && wanted
            .ifindex
            .is_none_or(|index| actual.ifindex == Some(index))
        && wanted
            .gateway
            .is_none_or(|gateway| actual.gateway == Some(gateway))
}

/// Build a `Route` for the given CIDR + gateway, attaching `ifindex`
/// when known. Keeps the `with_ifindex` branching out of the hot loops.
///
/// On macOS we deliberately drop the gateway when we have an ifindex.
/// The `PF_ROUTE` message format puts one sockaddr in each `rtm_addrs`
/// slot; `net_route`'s macOS backend serializes both the IPv4 gateway
/// and an `AF_LINK` sockaddr when both are passed, but the message
/// header only declares three slots (`RTA_DST | RTA_GATEWAY |
/// RTA_NETMASK`). The kernel then reads the `AF_LINK` at the
/// `RTAX_NETMASK` position — junk netmask, and the route either gets
/// silently dropped or installed with a garbage mask. The interface
/// form (no gateway, `AF_LINK` consumed at the `RTAX_GATEWAY` slot) is
/// exactly what `route add -net <cidr> -interface utun<N>` produces,
/// and it's also what openvpn itself uses on macOS for its own local
/// tun /25. Azure always pushes `route-gateway` = the tunnel peer
/// (only reachable through the very iface we're installing the route
/// on), so the gateway is redundant information for the kernel anyway.
///
/// Linux uses separate netlink attributes (`RTA_GATEWAY` + `RTA_OIF`)
/// so passing both is harmless and we keep the gateway form to keep
/// the route deterministic if the iface lookup ever races. Windows
/// requires `InterfaceIndex` either way; the gateway is also
/// accepted.
pub(crate) fn build_route(net: &IpNet, gateway: IpAddr, ifindex: Option<u32>) -> Route {
    let mut route = Route::new(net.network(), net.prefix_len());
    // Linux assigns this metric when adding an IPv6 route without one.
    // Use the same explicit metric for installation and removal.
    #[cfg(target_os = "linux")]
    if net.addr().is_ipv6() {
        route = route.with_metric(1024);
    }
    #[cfg(target_os = "macos")]
    if ifindex.is_none() {
        route = route.with_gateway(gateway);
    }
    #[cfg(not(target_os = "macos"))]
    {
        route = route.with_gateway(gateway);
    }
    if let Some(idx) = ifindex {
        route = route.with_ifindex(idx);
    }
    route
}

impl Drop for RouteManager {
    fn drop(&mut self) {
        // We can't run async cleanup in Drop reliably; the connect
        // happy path must `clear().await` before letting us drop. This
        // is a tripwire for code that forgets to.
        if !self.installed.is_empty() {
            warn!(
                leaked = self.installed.len(),
                "RouteManager dropped with installed routes — \
                 caller forgot to `clear().await`"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azvpn_openvpn::AddrFamily;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn gw(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_reuse_matching_preexisting_routes() {
        let net = "10.9.0.0/16".parse().unwrap();
        let gw = "10.8.0.1".parse().unwrap();
        let wanted = build_route(&net, gw, Some(4));
        assert!(same_route(&wanted, &build_route(&net, gw, Some(4))));
        assert!(!same_route(&wanted, &build_route(&net, gw, Some(7))));
    }

    #[test]
    fn pushed_to_ipnet_v4() {
        let r = PushedRoute {
            destination: "10.0.0.0".parse().unwrap(),
            prefix: 24,
            gateway: None,
            family: AddrFamily::V4,
        };
        let n = pushed_to_ipnet(&r).unwrap();
        assert_eq!(n, net("10.0.0.0/24"));
    }

    #[test]
    fn pushed_to_ipnet_v6() {
        let r = PushedRoute {
            destination: "fd00::".parse().unwrap(),
            prefix: 64,
            gateway: None,
            family: AddrFamily::V6,
        };
        let n = pushed_to_ipnet(&r).unwrap();
        assert_eq!(n, net("fd00::/64"));
    }

    #[test]
    fn pushed_to_ipnet_rejects_oversized_prefix() {
        let r = PushedRoute {
            // u8 max for prefix → invalid for IPv4 (>32)
            destination: "10.0.0.0".parse().unwrap(),
            prefix: 200,
            gateway: None,
            family: AddrFamily::V4,
        };
        assert!(pushed_to_ipnet(&r).is_err());
    }

    #[test]
    fn diff_first_install_adds_everything() {
        let current = HashMap::new();
        let mut desired = HashMap::new();
        desired.insert(net("10.0.0.0/24"), gw("10.0.8.1"));
        desired.insert(net("10.1.0.0/16"), gw("10.0.8.1"));

        let (to_add, to_remove) = diff(&current, &desired);
        assert_eq!(to_add.len(), 2);
        assert_eq!(to_remove, Vec::<IpNet>::new());
    }

    #[test]
    fn diff_unchanged_state_is_noop() {
        let mut current = HashMap::new();
        current.insert(net("10.0.0.0/24"), gw("10.0.8.1"));
        let desired = current.clone();

        let (to_add, to_remove) = diff(&current, &desired);
        assert_eq!(to_add, Vec::<IpNet>::new());
        assert_eq!(to_remove, Vec::<IpNet>::new());
    }

    #[test]
    fn diff_route_removed_from_desired_set() {
        let mut current = HashMap::new();
        current.insert(net("10.0.0.0/24"), gw("10.0.8.1"));
        current.insert(net("10.1.0.0/16"), gw("10.0.8.1"));
        let mut desired = HashMap::new();
        desired.insert(net("10.0.0.0/24"), gw("10.0.8.1"));

        let (to_add, to_remove) = diff(&current, &desired);
        assert_eq!(to_add, Vec::<IpNet>::new());
        assert_eq!(to_remove, vec![net("10.1.0.0/16")]);
    }

    #[test]
    fn diff_route_added_to_desired_set() {
        let mut current = HashMap::new();
        current.insert(net("10.0.0.0/24"), gw("10.0.8.1"));
        let mut desired = current.clone();
        desired.insert(net("10.1.0.0/16"), gw("10.0.8.1"));

        let (to_add, to_remove) = diff(&current, &desired);
        assert_eq!(to_add, vec![net("10.1.0.0/16")]);
        assert_eq!(to_remove, Vec::<IpNet>::new());
    }

    #[test]
    fn redirect_gateway_routes_v4_only() {
        let rg = azvpn_openvpn::RedirectGateway {
            def1: true,
            ..azvpn_openvpn::RedirectGateway::default()
        };
        let routes = redirect_gateway_routes(rg);
        assert_eq!(routes.len(), 2);
        assert!(routes.contains(&net("0.0.0.0/1")));
        assert!(routes.contains(&net("128.0.0.0/1")));
    }

    #[test]
    fn redirect_gateway_routes_v4_and_v6() {
        let rg = azvpn_openvpn::RedirectGateway {
            def1: true,
            ipv6: true,
            ..azvpn_openvpn::RedirectGateway::default()
        };
        let routes = redirect_gateway_routes(rg);
        assert_eq!(routes.len(), 4);
        assert!(routes.contains(&net("::/1")));
        assert!(routes.contains(&net("8000::/1")));
    }

    #[test]
    fn redirect_gateway_routes_v6_only_when_no_ipv4_set() {
        let rg = azvpn_openvpn::RedirectGateway {
            ipv6: true,
            no_ipv4: true,
            ..azvpn_openvpn::RedirectGateway::default()
        };
        let routes = redirect_gateway_routes(rg);
        assert_eq!(routes.len(), 2);
        assert!(routes.contains(&net("::/1")));
        assert!(!routes.iter().any(|r| matches!(r, IpNet::V4(_))));
    }

    #[test]
    fn diff_gateway_change_triggers_reinstall() {
        let mut current = HashMap::new();
        current.insert(net("10.0.0.0/24"), gw("10.0.8.1"));
        let mut desired = HashMap::new();
        desired.insert(net("10.0.0.0/24"), gw("10.0.9.1"));

        let (to_add, to_remove) = diff(&current, &desired);
        assert_eq!(to_add, vec![net("10.0.0.0/24")]);
        assert_eq!(to_remove, vec![net("10.0.0.0/24")]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn build_route_macos_with_ifindex_drops_gateway() {
        // On macOS, sending both gateway + ifindex through net_route
        // makes the AF_LINK sockaddr land at the RTAX_NETMASK position
        // and the route gets silently mis-installed. When we have an
        // ifindex, the gateway must be omitted so the AF_LINK occupies
        // the RTAX_GATEWAY slot.
        let r = build_route(&net("10.0.0.0/24"), gw("10.0.8.1"), Some(7));
        assert_eq!(r.gateway, None);
        assert_eq!(r.ifindex, Some(7));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn build_route_macos_without_ifindex_keeps_gateway() {
        // Fallback path: if the ifindex lookup failed (warn already
        // logged), we still emit a gateway route. Better-than-nothing
        // — the route may not land in the kernel, but the apply
        // behavior is no worse than the pre-fix shape.
        let r = build_route(&net("10.0.0.0/24"), gw("10.0.8.1"), None);
        assert_eq!(r.gateway, Some(gw("10.0.8.1")));
        assert_eq!(r.ifindex, None);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn build_route_non_macos_keeps_gateway_and_ifindex() {
        let r = build_route(&net("10.0.0.0/24"), gw("10.0.8.1"), Some(7));
        assert_eq!(r.gateway, Some(gw("10.0.8.1")));
        assert_eq!(r.ifindex, Some(7));
    }
}
