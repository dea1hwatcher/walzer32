use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream,
    ToSocketAddrs, UdpSocket,
};
use walzer32_core::{GuestAddr, Memory, MemoryError};

pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_NONBLOCK: i32 = 0x800;

pub const POLLIN: u32 = 0x0001;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;

pub const AI_PASSIVE: i32 = 0x0001;

pub enum HostSocketBacking {
    TcpListener(TcpListener),
    TcpStream(TcpStream),
    UdpSocket(UdpSocket),
    SyntheticConnected {
        rx_buf: VecDeque<u8>,
        peer_fd: Option<u32>,
    },
    Unconnected,
}

pub struct GuestSocketState {
    pub domain: i32,
    pub sock_type: i32,
    pub protocol: i32,
    pub nonblocking: bool,
    pub connected: bool,
    pub so_error: u32,
    pub rcv_timeout_ms: Option<u64>,
    pub snd_timeout_ms: Option<u64>,
    pub pending_accept: Option<(TcpStream, SocketAddr)>,
    pub backing: HostSocketBacking,
}

impl GuestSocketState {
    pub fn new(domain: i32, raw_sock_type: i32, protocol: i32) -> Self {
        Self {
            domain,
            sock_type: raw_sock_type & 0xF,
            protocol,
            nonblocking: (raw_sock_type & SOCK_NONBLOCK) != 0,
            connected: false,
            so_error: 0,
            rcv_timeout_ms: None,
            snd_timeout_ms: None,
            pending_accept: None,
            backing: HostSocketBacking::Unconnected,
        }
    }

    pub fn try_clone_handle(&self) -> Self {
        let backing = match &self.backing {
            HostSocketBacking::TcpListener(l) => l
                .try_clone()
                .map(HostSocketBacking::TcpListener)
                .unwrap_or(HostSocketBacking::Unconnected),
            HostSocketBacking::TcpStream(s) => s
                .try_clone()
                .map(HostSocketBacking::TcpStream)
                .unwrap_or(HostSocketBacking::Unconnected),
            HostSocketBacking::UdpSocket(u) => u
                .try_clone()
                .map(HostSocketBacking::UdpSocket)
                .unwrap_or(HostSocketBacking::Unconnected),
            HostSocketBacking::SyntheticConnected { rx_buf, peer_fd } => {
                HostSocketBacking::SyntheticConnected {
                    rx_buf: rx_buf.clone(),
                    peer_fd: *peer_fd,
                }
            }
            HostSocketBacking::Unconnected => HostSocketBacking::Unconnected,
        };
        Self {
            domain: self.domain,
            sock_type: self.sock_type,
            protocol: self.protocol,
            nonblocking: self.nonblocking,
            connected: self.connected,
            so_error: self.so_error,
            rcv_timeout_ms: self.rcv_timeout_ms,
            snd_timeout_ms: self.snd_timeout_ms,
            pending_accept: None,
            backing,
        }
    }

    pub fn apply_nonblocking(&self) {
        match &self.backing {
            HostSocketBacking::TcpListener(l) => {
                let _ = l.set_nonblocking(self.nonblocking);
            }
            HostSocketBacking::TcpStream(s) => {
                let _ = s.set_nonblocking(self.nonblocking);
            }
            HostSocketBacking::UdpSocket(u) => {
                let _ = u.set_nonblocking(self.nonblocking);
            }
            HostSocketBacking::SyntheticConnected { .. } | HostSocketBacking::Unconnected => {}
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        match &self.backing {
            HostSocketBacking::TcpListener(l) => l.local_addr().ok(),
            HostSocketBacking::TcpStream(s) => s.local_addr().ok(),
            HostSocketBacking::UdpSocket(u) => u.local_addr().ok(),
            _ => None,
        }
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match &self.backing {
            HostSocketBacking::TcpStream(s) => s.peer_addr().ok(),
            HostSocketBacking::UdpSocket(u) => u.peer_addr().ok(),
            _ => None,
        }
    }
}

pub fn io_error_to_errno(err: &io::Error) -> u32 {
    match err.kind() {
        ErrorKind::WouldBlock => 11,        // EAGAIN
        ErrorKind::ConnectionRefused => 111, // ECONNREFUSED
        ErrorKind::ConnectionReset => 104,   // ECONNRESET
        ErrorKind::ConnectionAborted => 103, // ECONNABORTED
        ErrorKind::NotConnected => 107,      // ENOTCONN
        ErrorKind::AddrInUse => 98,          // EADDRINUSE
        ErrorKind::AddrNotAvailable => 99,   // EADDRNOTAVAIL
        ErrorKind::TimedOut => 110,          // ETIMEDOUT
        ErrorKind::BrokenPipe => 32,         // EPIPE
        ErrorKind::PermissionDenied => 13,   // EACCES
        _ => 22,                             // EINVAL
    }
}

pub fn read_guest_sockaddr(
    mem: &(impl Memory + ?Sized),
    addr_ptr: GuestAddr,
    addrlen: u32,
) -> Result<Option<SocketAddr>, MemoryError> {
    if addr_ptr.as_u32() == 0 || addrlen < 8 {
        return Ok(None);
    }
    let family = mem.read_u16(addr_ptr)? as i32;
    if family == AF_INET {
        let port = u16::from_be(mem.read_u16(addr_ptr.add(2))?);
        let mut ip = [0u8; 4];
        mem.read_bytes(addr_ptr.add(4), &mut ip)?;
        return Ok(Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(ip),
            port,
        ))));
    }
    if family == AF_INET6 && addrlen >= 24 {
        let port = u16::from_be(mem.read_u16(addr_ptr.add(2))?);
        let flowinfo = u32::from_be(mem.read_u32(addr_ptr.add(4))?);
        let mut ip = [0u8; 16];
        mem.read_bytes(addr_ptr.add(8), &mut ip)?;
        let scope_id = if addrlen >= 28 {
            mem.read_u32(addr_ptr.add(24))?
        } else {
            0
        };
        return Ok(Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(ip),
            port,
            flowinfo,
            scope_id,
        ))));
    }
    Ok(None)
}

pub fn write_guest_sockaddr(
    mem: &mut (impl Memory + ?Sized),
    addr_ptr: GuestAddr,
    addrlen_ptr: GuestAddr,
    addr: SocketAddr,
) -> Result<(), MemoryError> {
    if addr_ptr.as_u32() == 0 {
        return Ok(());
    }
    let max_len = if addrlen_ptr.as_u32() != 0 {
        mem.read_u32(addrlen_ptr)?
    } else {
        28
    };
    match addr {
        SocketAddr::V4(v4) => {
            let mut raw = [0u8; 16];
            raw[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            raw[2..4].copy_from_slice(&v4.port().to_be_bytes());
            raw[4..8].copy_from_slice(&v4.ip().octets());
            let to_write = raw.len().min(max_len as usize);
            if to_write > 0 {
                mem.write_bytes(addr_ptr, &raw[..to_write])?;
            }
            if addrlen_ptr.as_u32() != 0 {
                mem.write_u32(addrlen_ptr, 16)?;
            }
        }
        SocketAddr::V6(v6) => {
            let mut raw = [0u8; 28];
            raw[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
            raw[2..4].copy_from_slice(&v6.port().to_be_bytes());
            raw[4..8].copy_from_slice(&v6.flowinfo().to_be_bytes());
            raw[8..24].copy_from_slice(&v6.ip().octets());
            raw[24..28].copy_from_slice(&v6.scope_id().to_le_bytes());
            let to_write = raw.len().min(max_len as usize);
            if to_write > 0 {
                mem.write_bytes(addr_ptr, &raw[..to_write])?;
            }
            if addrlen_ptr.as_u32() != 0 {
                mem.write_u32(addrlen_ptr, 28)?;
            }
        }
    }
    Ok(())
}

pub fn resolve_service_port(serv: Option<&str>) -> Option<u16> {
    let s = serv?.trim();
    if s.is_empty() {
        return Some(0);
    }
    if let Ok(port) = s.parse::<u16>() {
        return Some(port);
    }
    match s.to_ascii_lowercase().as_str() {
        "http" | "www" => Some(80),
        "https" => Some(443),
        "domain" | "dns" => Some(53),
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "pop3" => Some(110),
        "ntp" => Some(123),
        "imap" => Some(143),
        "mysql" => Some(3306),
        "postgres" | "postgresql" => Some(5432),
        "redis" => Some(6379),
        _ => None,
    }
}

pub fn resolve_addrinfo_targets(
    node: Option<&str>,
    serv: Option<&str>,
    hints_family: i32,
    ai_flags: i32,
) -> Result<Vec<SocketAddr>, u32> {
    if node.is_none() && serv.is_none() {
        return Err(11); // EAI_AGAIN
    }
    let port = resolve_service_port(serv).ok_or(8u32)?; // EAI_SERVICE
    let mut results = Vec::new();

    match node.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            if hints_family != AF_INET6 {
                let ip = if (ai_flags & AI_PASSIVE) != 0 {
                    Ipv4Addr::UNSPECIFIED
                } else {
                    Ipv4Addr::LOCALHOST
                };
                results.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
            if hints_family == AF_INET6 || hints_family == 0 {
                let ip = if (ai_flags & AI_PASSIVE) != 0 {
                    Ipv6Addr::UNSPECIFIED
                } else {
                    Ipv6Addr::LOCALHOST
                };
                if hints_family == AF_INET6 || results.is_empty() {
                    results.push(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
                }
            }
        }
        Some(host) => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) if hints_family == 0 || hints_family == AF_INET => {
                        results.push(SocketAddr::V4(SocketAddrV4::new(v4, port)));
                    }
                    IpAddr::V6(v6) if hints_family == 0 || hints_family == AF_INET6 => {
                        results.push(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0)));
                    }
                    _ => return Err(5), // EAI_FAMILY
                }
            } else if host.eq_ignore_ascii_case("localhost") {
                if hints_family == 0 || hints_family == AF_INET {
                    results.push(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
                } else if hints_family == AF_INET6 {
                    results.push(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)));
                }
            } else {
                let iter = (host, port).to_socket_addrs().map_err(|_| 7u32)?; // EAI_NODATA / EAI_NONAME
                for sa in iter {
                    let matches_fam = match (hints_family, &sa) {
                        (0, _) => true,
                        (AF_INET, SocketAddr::V4(_)) => true,
                        (AF_INET6, SocketAddr::V6(_)) => true,
                        _ => false,
                    };
                    if matches_fam {
                        results.push(sa);
                    }
                }
            }
        }
    }

    if results.is_empty() {
        Err(7) // EAI_NODATA
    } else {
        Ok(results)
    }
}

pub fn probe_host_socket_readiness(sock: &mut GuestSocketState, requested: u32) -> u32 {
    let mut ready = 0u32;
    let was_nonblocking = sock.nonblocking;
    match &mut sock.backing {
        HostSocketBacking::TcpListener(listener) => {
            if sock.pending_accept.is_some() {
                ready |= requested & POLLIN;
            } else if (requested & POLLIN) != 0 {
                let _ = listener.set_nonblocking(true);
                match listener.accept() {
                    Ok(conn) => {
                        sock.pending_accept = Some(conn);
                        ready |= POLLIN;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => ready |= POLLERR,
                }
                let _ = listener.set_nonblocking(was_nonblocking);
            }
        }
        HostSocketBacking::TcpStream(stream) => {
            if (requested & POLLIN) != 0 {
                let mut peek_buf = [0u8; 1];
                let _ = stream.set_nonblocking(true);
                match stream.peek(&mut peek_buf) {
                    Ok(0) => ready |= POLLIN | POLLHUP,
                    Ok(_) => ready |= POLLIN,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => ready |= POLLERR | POLLHUP,
                }
                let _ = stream.set_nonblocking(was_nonblocking);
            }
            if (requested & POLLOUT) != 0 && sock.connected {
                ready |= POLLOUT;
            }
        }
        HostSocketBacking::UdpSocket(udp) => {
            if (requested & POLLIN) != 0 {
                let mut peek_buf = [0u8; 1];
                let _ = udp.set_nonblocking(true);
                match udp.peek_from(&mut peek_buf) {
                    Ok(_) => ready |= POLLIN,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => ready |= POLLERR,
                }
                let _ = udp.set_nonblocking(was_nonblocking);
            }
            if (requested & POLLOUT) != 0 {
                ready |= POLLOUT;
            }
        }
        HostSocketBacking::SyntheticConnected { rx_buf, .. } => {
            if !rx_buf.is_empty() && (requested & POLLIN) != 0 {
                ready |= POLLIN;
            }
            if (requested & POLLOUT) != 0 {
                ready |= POLLOUT;
            }
        }
        HostSocketBacking::Unconnected => {
            // Synthetic unconnected/stub fallback matches non-host socket expectations
            ready |= requested & POLLOUT;
        }
    }
    ready
}
