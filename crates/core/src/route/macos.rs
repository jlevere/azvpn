//! Darwin route(4) returns mutation errors synchronously through errno.
//! A PF_ROUTE read can deliver unrelated interface notifications first,
//! and even the echo of a successful change can be lost. Use one send
//! per change and close the socket without reading the broadcast stream.

use std::future::{Ready, ready};
use std::io;
use std::mem::{offset_of, size_of};
use std::net::IpAddr;

use libc::{rt_msghdr, sockaddr_dl, sockaddr_in, sockaddr_in6};
use net_route::Route;
use socket2::{Domain, Socket, Type};

pub(crate) struct Handle(net_route::Handle);

#[derive(Clone, Copy)]
#[repr(u8)]
enum Operation {
    Add = libc::RTM_ADD as u8,
    Delete = libc::RTM_DELETE as u8,
}

#[expect(
    clippy::unused_self,
    reason = "match the other platforms' Handle API while using a fresh socket for each change"
)]
impl Handle {
    pub(crate) fn new() -> io::Result<Self> {
        net_route::Handle::new().map(Self)
    }

    pub(crate) async fn list(&self) -> io::Result<Vec<Route>> {
        self.0.list().await
    }

    pub(crate) fn add(&self, route: &Route) -> Ready<io::Result<()>> {
        ready(change(route, Operation::Add))
    }

    pub(crate) fn delete(&self, route: &Route) -> Ready<io::Result<()>> {
        ready(change(route, Operation::Delete))
    }
}

fn change(route: &Route, operation: Operation) -> io::Result<()> {
    let request = message(route, operation)?;
    let socket = Socket::new(
        Domain::from(libc::PF_ROUTE),
        Type::from(libc::SOCK_RAW),
        None,
    )?;
    send(&socket, &request)
}

fn send(socket: &Socket, request: &[u8]) -> io::Result<()> {
    if socket.send_with_flags(request, libc::MSG_DONTWAIT)? != request.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short routing socket write",
        ));
    }
    Ok(())
}

// Use the Darwin ABI offsets without exposing struct padding to the kernel.
fn message(route: &Route, operation: Operation) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; size_of::<rt_msghdr>()];
    let mut flags = libc::RTF_UP | libc::RTF_STATIC;
    let mut addrs = libc::RTA_DST | libc::RTA_NETMASK;
    append_ip(&mut bytes, route.destination);
    if matches!(operation, Operation::Add) {
        addrs |= libc::RTA_GATEWAY;
        match (route.ifindex, route.gateway) {
            (Some(index), None) => {
                let index = u16::try_from(index).map_err(io::Error::other)?;
                let link = append_sockaddr::<sockaddr_dl>(&mut bytes, libc::AF_LINK as u8);
                put(
                    link,
                    offset_of!(sockaddr_dl, sdl_index),
                    &index.to_ne_bytes(),
                );
            }
            (None, Some(gateway)) => {
                flags |= libc::RTF_GATEWAY;
                append_ip(&mut bytes, gateway);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected one route gateway or interface",
                ));
            }
        }
    }
    append_ip(&mut bytes, route.mask());

    let len = bytes.len() as u16;
    put(
        &mut bytes,
        offset_of!(rt_msghdr, rtm_msglen),
        &len.to_ne_bytes(),
    );
    bytes[offset_of!(rt_msghdr, rtm_version)] = libc::RTM_VERSION as u8;
    bytes[offset_of!(rt_msghdr, rtm_type)] = operation as u8;
    put(
        &mut bytes,
        offset_of!(rt_msghdr, rtm_flags),
        &flags.to_ne_bytes(),
    );
    put(
        &mut bytes,
        offset_of!(rt_msghdr, rtm_addrs),
        &addrs.to_ne_bytes(),
    );
    Ok(bytes)
}

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

fn append_sockaddr<T>(bytes: &mut Vec<u8>, family: u8) -> &mut [u8] {
    let start = bytes.len();
    bytes.resize(start + size_of::<T>(), 0);
    let addr = &mut bytes[start..];
    addr[0] = size_of::<T>() as u8;
    addr[1] = family;
    addr
}

fn append_ip(bytes: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => {
            let addr = append_sockaddr::<sockaddr_in>(bytes, libc::AF_INET as u8);
            put(addr, offset_of!(sockaddr_in, sin_addr), &ip.octets());
        }
        IpAddr::V6(ip) => {
            let addr = append_sockaddr::<sockaddr_in6>(bytes, libc::AF_INET6 as u8);
            put(addr, offset_of!(sockaddr_in6, sin6_addr), &ip.octets());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    fn field(msg: &[u8], at: usize) -> i32 {
        i32::from_ne_bytes(msg[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn interface_add_uses_link_gateway_then_ipv4_mask() {
        let route = Route::new("192.0.2.0".parse().unwrap(), 24).with_ifindex(7);
        let msg = message(&route, Operation::Add).unwrap();
        assert_eq!(u16::from_ne_bytes([msg[0], msg[1]]) as usize, msg.len());
        assert_eq!(msg[2], libc::RTM_VERSION as u8);
        assert_eq!(msg[3], libc::RTM_ADD as u8);
        assert_eq!(
            field(&msg, offset_of!(rt_msghdr, rtm_addrs)),
            libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK
        );
        assert_eq!(
            field(&msg, offset_of!(rt_msghdr, rtm_flags)) & libc::RTF_GATEWAY,
            0
        );
        let dst = &msg[size_of::<rt_msghdr>()..];
        assert_eq!(&dst[..8], &[16, 2, 0, 0, 192, 0, 2, 0]);
        let link = &dst[size_of::<sockaddr_in>()..];
        assert_eq!(link[1], libc::AF_LINK as u8);
        assert_eq!(u16::from_ne_bytes([link[2], link[3]]), 7);
        let mask = &link[size_of::<sockaddr_dl>()..];
        assert_eq!(&mask[4..8], &[255, 255, 255, 0]);
    }

    #[test]
    fn ipv6_gateway_add_and_prefix_delete() {
        let route = Route::new("2001:db8::".parse().unwrap(), 64)
            .with_gateway("2001:db8:1::1".parse().unwrap());
        let add = message(&route, Operation::Add).unwrap();
        assert_ne!(
            field(&add, offset_of!(rt_msghdr, rtm_flags)) & libc::RTF_GATEWAY,
            0
        );
        let gw = size_of::<rt_msghdr>() + size_of::<sockaddr_in6>();
        assert_eq!(add[gw + 1], libc::AF_INET6 as u8);
        assert_eq!(
            &add[gw + 8..gw + 24],
            &[32, 1, 13, 184, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        let delete = message(&route, Operation::Delete).unwrap();
        assert_eq!(delete[3], libc::RTM_DELETE as u8);
        assert_eq!(
            field(&delete, offset_of!(rt_msghdr, rtm_addrs)),
            libc::RTA_DST | libc::RTA_NETMASK
        );
        assert_eq!(&delete[gw..], &add[gw + size_of::<sockaddr_in6>()..]);
        assert_eq!(&delete[gw + 8..gw + 16], &[255; 8]);
        assert_eq!(&delete[gw + 16..gw + 24], &[0; 8]);
    }

    #[test]
    fn queued_notifications_are_never_used_as_write_results() -> io::Result<()> {
        let (client, kernel) = UnixDatagram::pair()?;
        client.set_nonblocking(true)?;
        kernel.set_nonblocking(true)?;
        let socket = socket2::SockRef::from(&client);
        let route = Route::new("192.0.2.0".parse().unwrap(), 24).with_ifindex(7);
        for operation in [Operation::Add, Operation::Delete] {
            let request = message(&route, operation)?;
            kernel.send(b"short")?;
            send(&socket, &request)?;
            let mut buf = [0; 256];
            let len = kernel.recv(&mut buf)?;
            assert_eq!(&buf[..len], request);
            let len = client.recv(&mut buf)?;
            assert_eq!(&buf[..len], b"short");
        }
        drop(kernel);
        assert!(send(&socket, b"closed").is_err());
        Ok(())
    }
}
