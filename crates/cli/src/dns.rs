//! `azvpn dns` subcommands.
//!
//! - `lookup`: resolve one hostname. Default uses `getaddrinfo(3)`
//!   via [`std::net::ToSocketAddrs`] — the exact path real apps
//!   (browsers, curl, ssh) take, so the answer this prints is what
//!   the user's tools will actually see. On macOS that path goes
//!   through mDNSResponder, which honours both `SCDynamicStore`
//!   supplemental match domains AND `/etc/resolver/<suffix>` files;
//!   on Linux it goes through `nsswitch.conf` (typically systemd-
//!   resolved). The previous hickory-resolver `from_system_conf`
//!   implementation read `/etc/resolv.conf` only, which on macOS
//!   bypasses split-horizon DNS entirely.
//! - `--via <server>` still uses `hickory-resolver` for explicit
//!   per-server queries (the "debug a specific nameserver" path).

use std::future::{Ready, ready};
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
use std::time::{Duration, Instant};

use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig,
};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::udp::UdpClientStream;
use hickory_resolver::net::xfer::DnsExchange;
use hickory_resolver::{ConnectionProvider, PoolContext, Resolver};

use crate::{Error, Result};

pub async fn lookup(host: &str, via: Option<&str>) -> Result<()> {
    match via {
        Some(server) => lookup_direct(host, server).await,
        None => lookup_system(host).await,
    }
}

/// Resolve via `getaddrinfo(3)` — the same path real applications
/// (browsers, curl, ssh, etc.) take, so the answer here matches what
/// users will see in their tools. Runs the syscall in a blocking
/// pool because `getaddrinfo` doesn't have an async form.
async fn lookup_system(host: &str) -> Result<()> {
    let host_owned = host.to_owned();
    let started = Instant::now();
    // Port 0 because we only care about the IP — `ToSocketAddrs`
    // returns `SocketAddr`s and we project to `IpAddr`. Wrapped in
    // `spawn_blocking` so the syscall doesn't park the runtime.
    let result = tokio::task::spawn_blocking(move || (host_owned.as_str(), 0u16).to_socket_addrs())
        .await
        .map_err(io::Error::other)?;
    let elapsed = started.elapsed();

    // Dedupe IPs — `getaddrinfo` can return the same address multiple
    // times when both v4 and v6 socktypes are wanted, or when a host
    // has multiple service entries pointing at one address.
    let mut ips: Vec<IpAddr> = result?.map(|sa| sa.ip()).collect();
    ips.sort();
    ips.dedup();

    println!("host:     {host}");
    println!("resolver: getaddrinfo (system; respects /etc/resolver/ on macOS)");
    println!("rtt:      {} ms", elapsed.as_millis());
    if ips.is_empty() {
        return Err(Error::NoDnsAnswer {
            host: host.to_owned(),
        });
    }
    for ip in &ips {
        println!("answer:   {ip}");
    }
    Ok(())
}

/// Resolve via a specific nameserver, bypassing the system resolver.
async fn lookup_direct(host: &str, server: &str) -> Result<()> {
    let socket = parse_nameserver(server)?;
    let mut connection = ConnectionConfig::udp();
    connection.port = socket.port();
    let server = NameServerConfig::new(socket.ip(), false, vec![connection]);
    let config = ResolverConfig::from_name_servers(vec![server]);
    let provider = DirectDnsConnection {
        server: socket,
        runtime: TokioRuntimeProvider::default(),
    };
    let mut builder = Resolver::builder_with_config(config, provider);
    let opts = builder.options_mut();
    opts.attempts = 1;
    opts.timeout = Duration::from_secs(3);
    opts.edns0 = false;
    opts.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;

    let resolver = builder.build()?;
    let started = Instant::now();
    let answer = resolver.lookup_ip(host).await?;
    let elapsed = started.elapsed();

    let ips: Vec<IpAddr> = answer.iter().collect();
    println!("host:     {host}");
    println!("resolver: {socket} (direct)");
    println!("rtt:      {} ms", elapsed.as_millis());
    if ips.is_empty() {
        return Err(Error::NoDnsAnswer {
            host: host.to_owned(),
        });
    }
    for ip in &ips {
        println!("answer:   {ip}");
    }
    Ok(())
}

#[derive(Clone)]
struct DirectDnsConnection {
    server: SocketAddr,
    runtime: TokioRuntimeProvider,
}

impl ConnectionProvider for DirectDnsConnection {
    type Conn = DnsExchange<TokioRuntimeProvider>;
    type FutureConn = Ready<std::result::Result<Self::Conn, NetError>>;
    type RuntimeProvider = TokioRuntimeProvider;

    fn new_connection(
        &self,
        _ip: IpAddr,
        config: &ConnectionConfig,
        context: &PoolContext,
    ) -> std::result::Result<Self::FutureConn, NetError> {
        // Keep the IPv6 scope from --via; Hickory's resolver config stores
        // only the IP and port. Leave retry handling to the resolver, as in
        // Hickory 0.24, by allowing only one UDP send per attempt.
        let exchange = UdpClientStream::builder(self.server, self.runtime.clone())
            .with_bind_addr(config.bind_addr)
            .with_timeout(Some(context.options.timeout))
            .with_max_retries(1)
            .exchange();
        Ok(ready(Ok(exchange)))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        &self.runtime
    }
}

fn parse_nameserver(s: &str) -> Result<SocketAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(Error::BadNameserver(s.to_owned()))
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::op::{Message, OpCode};
    use hickory_resolver::proto::rr::{RData, Record, RecordType, rdata::A};
    use tokio::net::UdpSocket;

    use super::*;

    #[tokio::test]
    async fn direct_lookup_uses_the_requested_port() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let serve = async {
            let mut buf = [0; 512];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            let request = Message::from_vec(&buf[..len]).unwrap();
            let query = &request.queries[0];
            assert_eq!(query.name.to_utf8(), "dns-test.example.");
            assert_eq!(query.query_type, RecordType::A);

            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name.clone(),
                60,
                RData::A(A::new(192, 0, 2, 1)),
            ));
            server
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        };

        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(lookup_direct("dns-test.example.", &addr), serve)
        })
        .await
        .expect("direct DNS lookup timed out");
        result.unwrap();
    }
}
