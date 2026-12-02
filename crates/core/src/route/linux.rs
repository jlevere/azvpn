//! Keep add and delete keyed on the same table, interface, gateway and metric.
//! net-route 0.4's Linux delete searches all tables by prefix and metric alone.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::TryStreamExt as _;
use net_route::Route;
use rtnetlink::{RouteMessageBuilder, packet_route::route::RouteMessage};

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
                routes.push(entry.into());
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
