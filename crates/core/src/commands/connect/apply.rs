//! Drive DNS and route apply from the current `PushOptions`. Both
//! subsystems are set-replace internally, so this is safe to call on
//! every push-reply — the first call installs, every later call diffs
//! and only changes what actually moved.

use std::collections::HashMap;
use std::net::IpAddr;

use azvpn_openvpn::{PushOptions, PushedRoute};
use azvpn_profile::VpnProfile;
use ipnet::IpNet;
use tokio::sync::watch;
use tracing::info;

use crate::Result;
use crate::cleanup;
use crate::dns::{DnsApplyCtx, DnsManager};
use crate::metrics::ConnectionMetrics;
use crate::route::{self, RouteManager};

/// Apply the complete host configuration before publishing tunnel readiness.
pub(super) async fn tunnel_state(
    dns_manager: &mut dyn DnsManager,
    route_manager: &mut RouteManager,
    profile: &VpnProfile,
    push_opts: &PushOptions,
    peer: Option<IpAddr>,
    metrics_tx: &watch::Sender<ConnectionMetrics>,
) -> Result<()> {
    apply_dns(dns_manager, profile, push_opts, metrics_tx).await?;
    let result = apply_routes(route_manager, profile, push_opts, peer).await;
    record_cleanup_manifest(route_manager);
    result
}

/// Persist the current install set so a crashed-then-restarted daemon
/// can find and tear it down. Failure is non-fatal — the worst case is
/// orphan routes on the next startup, which the new tunnel's apply
/// path already handles defensively. Logging warns on the way out.
pub(super) fn record_cleanup_manifest(route_manager: &RouteManager) {
    let manifest = cleanup::Manifest {
        routes: route_manager.installed_routes(),
    };
    let path = cleanup::default_path();
    if let Err(e) = manifest.save(&path) {
        tracing::warn!(path = %path.display(), error = %e, "cleanup manifest write failed");
    }
}

/// Remove an excluded range from a tunnel prefix. The uncovered addresses use
/// the host's existing routing policy, including on-link LAN routes and other VPNs.
fn include_except(net: IpNet, exclusions: &[IpNet], output: &mut Vec<IpNet>) {
    if exclusions.iter().any(|excluded| excluded.contains(&net)) {
        return;
    }
    if net.prefix_len() == 0 || exclusions.iter().any(|excluded| net.contains(excluded)) {
        // A /0 is always split to preserve the host's original default.
        for child in net
            .subnets(net.prefix_len() + 1)
            .expect("strictly narrower subnet")
        {
            include_except(child, exclusions, output);
        }
    } else {
        output.push(net);
    }
}

fn profile_net(route: &azvpn_profile::Route) -> Result<IpNet> {
    IpNet::new(route.destination, route.mask)
        .map(|net| net.trunc())
        .map_err(|e| {
            crate::Error::Other(format!(
                "invalid profile route {}/{}: {e}",
                route.destination, route.mask
            ))
        })
}

async fn apply_routes(
    manager: &mut RouteManager,
    profile: &VpnProfile,
    push_opts: &PushOptions,
    peer: Option<IpAddr>,
) -> Result<()> {
    let mut includes = Vec::new();
    let mut exclusions = Vec::new();
    if let Some(config) = &profile.clientconfig {
        if let Some(list) = &config.includeroutes {
            for entry in &list.routes {
                includes.push((profile_net(entry)?, None));
            }
        }
        if let Some(list) = &config.excluderoutes {
            for entry in &list.routes {
                exclusions.push(profile_net(entry)?);
            }
        }
    }
    let has_v6 = push_opts.ifconfig_ipv6.is_some();
    includes.extend(
        push_opts
            .routes
            .iter()
            .filter_map(|r| route_for_apply(r, has_v6).map(|net| (net, r.gateway))),
    );
    if let Some(redirect) = push_opts.redirect_gateway {
        includes.extend(
            route::redirect_gateway_routes(redirect)
                .into_iter()
                .map(|net| (net, None)),
        );
    }
    if let Some(ip) = peer {
        exclusions.push(ip.into());
    } else if includes.iter().any(|(net, _)| net.prefix_len() <= 1) {
        return Err(crate::Error::Other(
            "missing connected peer address for default routing".into(),
        ));
    }

    // Subtracting exclusions can split a broad route into the same prefix as a
    // more specific route. Preserve the latter's next hop in that case.
    includes.sort_by_key(|(net, gateway)| (net.prefix_len(), gateway.is_some()));
    let mut desired = HashMap::new();
    for (net, gateway) in includes {
        let mut prefixes = Vec::new();
        include_except(net, &exclusions, &mut prefixes);
        for prefix in prefixes {
            let via = gateway
                .or_else(|| match prefix {
                    IpNet::V4(_) => push_opts.route_gateway,
                    IpNet::V6(_) => push_opts
                        .ifconfig_ipv6
                        .as_ref()
                        .and_then(|cfg| cfg.remote.parse().ok()),
                })
                .filter(|via| via.is_ipv4() == prefix.addr().is_ipv4())
                .ok_or_else(|| {
                    crate::Error::Other(format!("missing tunnel gateway for {prefix}"))
                })?;
            desired.insert(prefix, via);
        }
    }
    // Windows's `CreateIpForwardEntry2` returns ERROR_NOT_FOUND (2)
    // for any route added without an explicit `InterfaceIndex` — the
    // kernel doesn't infer the iface from the gateway like Unix
    // kernels do. Resolve the tunnel's ifindex from the local IP that
    // openvpn just pushed and feed it into the apply. On Linux/macOS
    // the resolution is harmless (the kernel would have inferred the
    // same iface anyway) and makes the install deterministic.
    let ifindex = if let Some(ifcfg) = push_opts
        .ifconfig
        .as_ref()
        .or(push_opts.ifconfig_ipv6.as_ref())
    {
        let idx = manager.resolve_local_ifindex(ifcfg.local).await;
        if idx.is_none() {
            tracing::warn!(
                tunnel_ip = %ifcfg.local,
                "couldn't resolve tunnel ifindex — Windows route install will fail"
            );
        }
        idx
    } else {
        None
    };

    manager.apply(&desired, ifindex).await?;
    Ok(())
}

/// Decide whether a single pushed route should make it into the apply
/// set. Drops:
///
/// - IPv6 routes when no `ifconfig-ipv6` was pushed (would point a v6
///   destination at a v4-only tunnel).
/// - Routes the management-line parser admitted with an invalid
///   (family, prefix-length) pairing.
///
/// Both rejections log a `warn!` so an operator can see what dropped.
fn route_for_apply(r: &PushedRoute, has_v6_ifconfig: bool) -> Option<IpNet> {
    if r.is_ipv6() && !has_v6_ifconfig {
        tracing::warn!(
            destination = %r.destination,
            prefix = r.prefix,
            "skipping IPv6 pushed route — no ifconfig-ipv6 in push reply"
        );
        return None;
    }
    match route::pushed_to_ipnet(r) {
        Ok(net) => Some(net),
        Err(e) => {
            tracing::warn!(
                destination = %r.destination,
                prefix = r.prefix,
                error = %e,
                "skipping route with invalid prefix length"
            );
            None
        }
    }
}

/// Apply DNS suffixes + servers. `DnsManager::apply` is documented as
/// set-replace (first call installs, subsequent calls overwrite), so
/// this is safe to call on every push-reply.
async fn apply_dns(
    manager: &mut dyn DnsManager,
    profile: &VpnProfile,
    push_opts: &PushOptions,
    metrics_tx: &watch::Sender<ConnectionMetrics>,
) -> Result<()> {
    let (suffixes, dns_servers) = collect_dns_inputs(profile, push_opts);
    if suffixes.is_empty() {
        if !metrics_tx.borrow().dns_suffixes.is_empty() {
            manager.clear().await?;
            metrics_tx.send_modify(|m| {
                m.dns_suffixes.clear();
                m.dns_servers.clear();
            });
        }
        return Ok(());
    }
    if dns_servers.is_empty() {
        return Err(crate::Error::Other(
            "DNS suffixes configured without DNS servers".into(),
        ));
    }

    let ctx = DnsApplyCtx {
        tunnel_local: push_opts.ifconfig.as_ref().map(|c| c.local),
    };

    info!(?suffixes, ?dns_servers, "applying DNS resolvers");
    manager.apply(&suffixes, &dns_servers, &ctx).await?;
    let suffix_strings: Vec<String> = suffixes.iter().map(|s| (*s).to_string()).collect();
    metrics_tx.send_if_modified(|m| {
        if m.dns_suffixes == suffix_strings && m.dns_servers == dns_servers {
            return false;
        }
        m.dns_suffixes = suffix_strings;
        m.dns_servers = dns_servers;
        true
    });
    Ok(())
}

/// Merge profile-time + push-time DNS inputs. Profile suffixes always
/// apply; push `domain` is appended unless it's already present. DNS
/// servers from push take precedence over profile (matches what the
/// official client does — pushed servers are the gateway's
/// authoritative view).
fn collect_dns_inputs<'p>(
    profile: &'p VpnProfile,
    push_opts: &'p PushOptions,
) -> (Vec<&'p str>, Vec<std::net::IpAddr>) {
    let mut suffixes = profile.dns_suffixes();
    if let Some(pushed) = push_opts.domain.as_deref()
        && !suffixes.iter().any(|s| s.trim_start_matches('.') == pushed)
    {
        suffixes.push(pushed);
    }

    let dns_servers: Vec<std::net::IpAddr> = if push_opts.dns_servers.is_empty() {
        profile
            .dns_servers()
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    } else {
        push_opts.dns_servers.clone()
    };

    (suffixes, dns_servers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_exclusions_leave_only_uncovered_prefixes() {
        let mut included = Vec::new();
        let net: IpNet = "192.0.2.0/24".parse().unwrap();
        let exclusions =
            ["192.0.2.0/26", "192.0.2.7/32", "192.0.2.128/25"].map(|cidr| cidr.parse().unwrap());
        include_except(net, &exclusions, &mut included);
        assert_eq!(included, ["192.0.2.64/26".parse::<IpNet>().unwrap()]);
        included.clear();
        include_except(net, &[net], &mut included);
        assert_eq!(included, Vec::<IpNet>::new());
    }
}
