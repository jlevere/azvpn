//! Keep add and delete keyed on the same table, interface, gateway and metric.
//! net-route 0.4's Linux delete searches all tables by prefix and metric alone.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::TryStreamExt as _;
use net_route::Route;
use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};

pub(crate) struct Handle(rtnetlink::Handle);

impl Handle {
    pub(crate) fn new() -> io::Result<Self> {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        Ok(Self(handle))
    }

    pub(crate) async fn list(&self) -> io::Result<Vec<Route>> {
        let mut routes = Vec::new();
        for query in [
            RouteMessageBuilder::<Ipv4Addr>::new().build(),
            RouteMessageBuilder::<Ipv6Addr>::new().build(),
        ] {
            let mut entries = self.0.route().get(query).execute();
            while let Some(entry) = entries.try_next().await.map_err(kernel_error)? {
                if let Some(route) = decode_route(&entry) {
                    routes.push(route);
                }
            }
        }
        Ok(routes)
    }

    pub(crate) async fn add(&self, route: &Route) -> io::Result<()> {
        self.0
            .route()
            .add(message(route)?)
            .execute()
            .await
            .map_err(kernel_error)
    }

    pub(crate) async fn delete(&self, route: &Route) -> io::Result<()> {
        self.0
            .route()
            .del(message(route)?)
            .execute()
            .await
            .map_err(kernel_error)
    }
}

// net-route's From impl targets an older netlink-packet-route. Decode
// the dump on the same connection that installs and removes the routes.
fn decode_route(entry: &RouteMessage) -> Option<Route> {
    let default = match entry.header.address_family {
        AddressFamily::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        AddressFamily::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => return None,
    };
    let mut route = Route::new(default, entry.header.destination_prefix_length);
    route.table = entry.header.table;
    route.source_prefix = entry.header.source_prefix_length;
    for attr in &entry.attributes {
        match attr {
            RouteAttribute::Destination(addr) => route.destination = ip(addr)?,
            RouteAttribute::Gateway(addr) => route.gateway = Some(ip(addr)?),
            RouteAttribute::Source(addr) => route.source = ip(addr),
            RouteAttribute::PrefSource(addr) => route.source_hint = ip(addr),
            RouteAttribute::Oif(index) => route.ifindex = Some(*index),
            RouteAttribute::Priority(metric) => route.metric = Some(*metric),
            // Route uses an 8-bit table ID. Never alias an extended table to main.
            RouteAttribute::Table(id) => route.table = (*id).try_into().ok()?,
            _ => {}
        }
    }
    Some(route)
}

fn ip(addr: &RouteAddress) -> Option<IpAddr> {
    match addr {
        RouteAddress::Inet(v4) => Some(IpAddr::V4(*v4)),
        RouteAddress::Inet6(v6) => Some(IpAddr::V6(*v6)),
        _ => None,
    }
}

fn message(route: &Route) -> io::Result<RouteMessage> {
    let mut builder = RouteMessageBuilder::<IpAddr>::new()
        .table_id(route.table.into())
        .destination_prefix(route.destination, route.prefix)
        .map_err(io::Error::other)?;
    if let Some(index) = route.ifindex {
        builder = builder.output_interface(index);
    }
    if let Some(gateway) = route.gateway {
        builder = builder.gateway(gateway).map_err(io::Error::other)?;
    }
    if let Some(metric) = route.metric {
        builder = builder.priority(metric);
    }
    Ok(builder.build())
}

fn kernel_error(error: rtnetlink::Error) -> io::Error {
    match error {
        rtnetlink::Error::NetlinkError(message) => message.into(),
        other => io::Error::other(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_route_identity_in_kernel_dump() {
        for (dst, prefix, gateway) in [
            ("192.0.2.0", 24, "192.0.2.1"),
            ("2001:db8::", 64, "2001:db8::1"),
        ] {
            let route = Route::new(dst.parse().unwrap(), prefix)
                .with_gateway(gateway.parse().unwrap())
                .with_ifindex(7)
                .with_table(42)
                .with_metric(1024);
            assert_eq!(decode_route(&message(&route).unwrap()), Some(route));
        }
    }

    #[test]
    fn defaults_follow_address_family_and_extended_tables_do_not_alias_main() {
        let v4 = RouteMessageBuilder::<Ipv4Addr>::new().build();
        let v6 = RouteMessageBuilder::<Ipv6Addr>::new().build();
        assert_eq!(
            decode_route(&v4).unwrap().destination,
            Ipv4Addr::UNSPECIFIED
        );
        assert_eq!(
            decode_route(&v6).unwrap().destination,
            Ipv6Addr::UNSPECIFIED
        );
        let other = RouteMessageBuilder::<Ipv4Addr>::new().table_id(510).build();
        assert!(decode_route(&other).is_none());
    }
}
