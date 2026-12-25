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

// -----------------------------------------------------------------------------
// ARM32 msghdr / iovec / cmsghdr helpers (sendmsg / recvmsg)
// -----------------------------------------------------------------------------

pub const MAX_IOVEC_COUNT: usize = 1024;
pub const MAX_CMSG_BYTES: usize = 131_072;
pub const SOL_SOCKET: i32 = 1;
pub const SCM_RIGHTS: i32 = 1;
pub const SCM_TIMESTAMP_OLD: i32 = 29;
pub const SCM_TIMESTAMPNS_OLD: i32 = 35;
pub const SCM_TIMESTAMPING_OLD: i32 = 37;
pub const MSG_CTRUNC: u32 = 0x08;

/// Decoded Linux `struct msghdr` for ARM32 LP32 (28 bytes total).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestMsgHdr {
    pub msg_name: u32,
    pub msg_namelen: u32,
    pub msg_iov: u32,
    pub msg_iovlen: u32,
    pub msg_control: u32,
    pub msg_controllen: u32,
    pub msg_flags: u32,
}

pub fn read_guest_msghdr(
    mem: &(impl Memory + ?Sized),
    ptr: GuestAddr,
) -> Result<GuestMsgHdr, MemoryError> {
    Ok(GuestMsgHdr {
        msg_name: mem.read_u32(ptr)?,
        msg_namelen: mem.read_u32(ptr.add(4))?,
        msg_iov: mem.read_u32(ptr.add(8))?,
        msg_iovlen: mem.read_u32(ptr.add(12))?,
        msg_control: mem.read_u32(ptr.add(16))?,
        msg_controllen: mem.read_u32(ptr.add(20))?,
        msg_flags: mem.read_u32(ptr.add(24))?,
    })
}

/// Decoded ancillary control message (`cmsghdr` header + payload bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsgMessage {
    pub level: i32,
    pub kind: i32,
    pub data: Vec<u8>,
}

/// Decodes Linux ancillary messages; `wide = false` for ARM32 (4-byte word),
/// `wide = true` for ARM64/LP64 host (8-byte word).
pub fn decode_cmsg(bytes: &[u8], wide: bool) -> Result<Vec<CmsgMessage>, &'static str> {
    let word = if wide { 8 } else { 4 };
    let header = word + 8;
    let mut at = 0usize;
    let mut out = Vec::new();
    while bytes.len() - at >= header {
        let length = if wide {
            u64::from_le_bytes(bytes[at..at + 8].try_into().map_err(|_| "cmsg slice")?)
        } else {
            u32::from_le_bytes(bytes[at..at + 4].try_into().map_err(|_| "cmsg slice")?) as u64
        };
        if length < header as u64 || length > (bytes.len() - at) as u64 {
            return Err("invalid ancillary message length");
        }
        let len = length as usize;
        let level = i32::from_le_bytes(bytes[at + word..at + word + 4].try_into().map_err(|_| "cmsg level")?);
        let kind = i32::from_le_bytes(bytes[at + word + 4..at + header].try_into().map_err(|_| "cmsg type")?);
        out.push(CmsgMessage {
            level,
            kind,
            data: bytes[at + header..at + len].to_vec(),
        });
        let step = (len + word - 1) & !(word - 1);
        if step > bytes.len() - at {
            break;
        }
        at += step;
    }
    Ok(out)
}

/// Encodes Linux ancillary messages into guest (4-byte align) or host (8-byte align) layout.
pub fn encode_cmsg(messages: &[CmsgMessage], wide: bool) -> Result<Vec<u8>, &'static str> {
    let word: usize = if wide { 8 } else { 4 };
    let header: usize = word + 8;
    let mut out = Vec::new();
    for msg in messages {
        let len = header.checked_add(msg.data.len()).ok_or("ancillary overflow")?;
        let space = (len + word - 1) & !(word - 1);
        if space > MAX_CMSG_BYTES || out.len() > MAX_CMSG_BYTES - space {
            return Err("ancillary data too large");
        }
        let at = out.len();
        out.resize(at + space, 0);
        if wide {
            out[at..at + 8].copy_from_slice(&(len as u64).to_le_bytes());
        } else {
            out[at..at + 4].copy_from_slice(&(len as u32).to_le_bytes());
        }
        out[at + word..at + word + 4].copy_from_slice(&msg.level.to_le_bytes());
        out[at + word + 4..at + header].copy_from_slice(&msg.kind.to_le_bytes());
        out[at + header..at + len].copy_from_slice(&msg.data);
    }
    Ok(out)
}

/// Converts `SCM_TIMESTAMP*` payload integers between 32-bit guest and 64-bit host width.
pub fn convert_cmsg_time(msg: &mut CmsgMessage, to_wide: bool) -> Result<(), &'static str> {
    let count = match (msg.level, msg.kind) {
        (SOL_SOCKET, SCM_TIMESTAMP_OLD | SCM_TIMESTAMPNS_OLD) => 2,
        (SOL_SOCKET, SCM_TIMESTAMPING_OLD) => 6,
        _ => return Ok(()),
    };
    let src_width = if to_wide { 4 } else { 8 };
    if msg.data.len() != count * src_width {
        return Err("invalid timestamp control payload");
    }
    let mut converted = Vec::with_capacity(count * if to_wide { 8 } else { 4 });
    for chunk in msg.data.chunks_exact(src_width) {
        if to_wide {
            let v = i32::from_le_bytes(chunk.try_into().map_err(|_| "ts32")?) as i64;
            converted.extend_from_slice(&v.to_le_bytes());
        } else {
            let v64 = i64::from_le_bytes(chunk.try_into().map_err(|_| "ts64")?);
            let v32 = i32::try_from(v64).map_err(|_| "timestamp overflow")?;
            converted.extend_from_slice(&v32.to_le_bytes());
        }
    }
    msg.data = converted;
    Ok(())
}

/// Extracts `SCM_RIGHTS` raw fd integers from a message payload (closing duplicates on truncation).
pub fn extract_scm_rights_fds(data: &[u8]) -> Vec<i32> {
    data.chunks_exact(4)
        .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// Closes any `SCM_RIGHTS` host file descriptors that do not fit when ancillary data is truncated.
pub fn close_excess_scm_rights_fds(fds: &[i32]) {
    #[cfg(target_os = "android")]
    unsafe {
        for &fd in fds {
            if fd >= 0 {
                libc::close(fd);
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = fds;
}

/// On Android, delivers `sendmsg` directly to a real host socket fd with translated
/// ARM32->ARM64 ancillary messages (closing any caller-provided error states cleanly).
/// Returns `Ok(bytes_sent)` or `Err(errno)`.
#[cfg(target_os = "android")]
pub fn sendmsg_host_fd(
    raw_fd: i32,
    payload: &[u8],
    dest: Option<SocketAddr>,
    host_cmsg: &[u8],
    flags: i32,
) -> Result<isize, u32> {
    let mut iov = libc::iovec {
        iov_base: if payload.is_empty() {
            std::ptr::null_mut()
        } else {
            payload.as_ptr() as *mut libc::c_void
        },
        iov_len: payload.len(),
    };
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let (name_ptr, name_len) = match dest {
        Some(SocketAddr::V4(v4)) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, sin);
            }
            (
                &mut storage as *mut _ as *mut libc::c_void,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        Some(SocketAddr::V6(v6)) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, sin6);
            }
            (
                &mut storage as *mut _ as *mut libc::c_void,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
        None => (std::ptr::null_mut(), 0),
    };
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = name_ptr;
    hdr.msg_namelen = name_len;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    if !host_cmsg.is_empty() {
        hdr.msg_control = host_cmsg.as_ptr() as *mut libc::c_void;
        hdr.msg_controllen = host_cmsg.len();
    }
    let ret = unsafe { libc::sendmsg(raw_fd, &hdr, flags) };
    if ret < 0 {
        let e = std::io::Error::last_os_error();
        Err(io_error_to_errno(&e))
    } else {
        Ok(ret)
    }
}

/// On Android, calls host `recvmsg`, converts `SCM_TIMESTAMP*` to 32-bit guest width,
/// re-encodes ancillary data for ARM32, and closes any `SCM_RIGHTS` fds dropped due to
/// truncation (`MSG_CTRUNC`).
#[cfg(target_os = "android")]
pub fn recvmsg_host_fd(
    raw_fd: i32,
    max_payload: usize,
    guest_cmsg_cap: usize,
    flags: i32,
) -> Result<(Vec<u8>, Vec<u8>, u32, Option<SocketAddr>), u32> {
    let mut payload = vec![0u8; max_payload];
    let mut iov = libc::iovec {
        iov_base: if payload.is_empty() {
            std::ptr::null_mut()
        } else {
            payload.as_mut_ptr() as *mut libc::c_void
        },
        iov_len: payload.len(),
    };
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut host_cmsg_buf = vec![0u8; guest_cmsg_cap.saturating_mul(2).clamp(0, MAX_CMSG_BYTES)];
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = &mut storage as *mut _ as *mut libc::c_void;
    hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    if !host_cmsg_buf.is_empty() {
        hdr.msg_control = host_cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        hdr.msg_controllen = host_cmsg_buf.len();
    }
    let ret = unsafe { libc::recvmsg(raw_fd, &mut hdr, flags) };
    if ret < 0 {
        let e = std::io::Error::last_os_error();
        return Err(io_error_to_errno(&e));
    }
    payload.truncate(ret as usize);
    let mut out_flags = hdr.msg_flags as u32;
    let host_cmsg_len = hdr.msg_controllen.min(host_cmsg_buf.len());
    let mut guest_cmsg = Vec::new();
    if host_cmsg_len > 0 {
        if let Ok(decoded) = decode_cmsg(&host_cmsg_buf[..host_cmsg_len], cfg!(target_pointer_width = "64")) {
            let mut fitted = Vec::new();
            let mut dropped_fds = Vec::new();
            for mut msg in decoded {
                if cfg!(target_pointer_width = "64")
                    && convert_cmsg_time(&mut msg, false).is_err()
                {
                    out_flags |= MSG_CTRUNC;
                    continue;
                }
                let mut candidate = fitted.clone();
                candidate.push(msg.clone());
                match encode_cmsg(&candidate, false) {
                    Ok(enc) if enc.len() <= guest_cmsg_cap => {
                        fitted = candidate;
                        guest_cmsg = enc;
                    }
                    _ => {
                        out_flags |= MSG_CTRUNC;
                        if msg.level == SOL_SOCKET && msg.kind == SCM_RIGHTS {
                            dropped_fds.extend(extract_scm_rights_fds(&msg.data));
                        }
                    }
                }
            }
            if !dropped_fds.is_empty() {
                close_excess_scm_rights_fds(&dropped_fds);
            }
        } else {
            out_flags |= MSG_CTRUNC;
        }
    }
    let peer = if hdr.msg_namelen >= 8 {
        match storage.ss_family as i32 {
            libc::AF_INET => {
                let sin = unsafe { *(&storage as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_ne_bytes(sin.sin_addr.s_addr.to_ne_bytes())),
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { *(&storage as *const _ as *const libc::sockaddr_in6) };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    } else {
        None
    };
    Ok((payload, guest_cmsg, out_flags, peer))
}

/// Gathers payload bytes from an ARM32 `struct iovec[]` array with strict count/size bounds.
pub fn read_guest_iovecs(
    mem: &(impl Memory + ?Sized),
    iov_ptr: GuestAddr,
    iov_len: u32,
) -> Result<Vec<u8>, &'static str> {
    let count = iov_len as usize;
    if count > MAX_IOVEC_COUNT {
        return Err("too many iovecs");
    }
    let mut payload = Vec::new();
    for i in 0..count {
        let entry = iov_ptr.add((i as u32) * 8);
        let base = GuestAddr::new(mem.read_u32(entry).map_err(|_| "bad iovec ptr")?);
        let len = mem.read_u32(entry.add(4)).map_err(|_| "bad iovec len")? as usize;
        if len == 0 {
            continue;
        }
        if base.as_u32() == 0 {
            return Err("null iovec base");
        }
        let start = payload.len();
        let next = start.checked_add(len).ok_or("iovec size overflow")?;
        if next > 16 * 1024 * 1024 {
            return Err("iovec payload too large");
        }
        payload.resize(next, 0);
        mem.read_bytes(base, &mut payload[start..next])
            .map_err(|_| "iovec read failed")?;
    }
    Ok(payload)
}

/// Scatters received payload bytes into an ARM32 `struct iovec[]` array.
pub fn write_guest_iovecs(
    mem: &mut (impl Memory + ?Sized),
    iov_ptr: GuestAddr,
    iov_len: u32,
    data: &[u8],
) -> Result<usize, &'static str> {
    let count = iov_len as usize;
    if count > MAX_IOVEC_COUNT {
        return Err("too many iovecs");
    }
    let mut offset = 0usize;
    for i in 0..count {
        if offset >= data.len() {
            break;
        }
        let entry = iov_ptr.add((i as u32) * 8);
        let base = GuestAddr::new(mem.read_u32(entry).map_err(|_| "bad iovec ptr")?);
        let len = mem.read_u32(entry.add(4)).map_err(|_| "bad iovec len")? as usize;
        if len == 0 {
            continue;
        }
        if base.as_u32() == 0 {
            return Err("null iovec base");
        }
        let to_copy = len.min(data.len() - offset);
        mem.write_bytes(base, &data[offset..offset + to_copy])
            .map_err(|_| "iovec write failed")?;
        offset += to_copy;
    }
    Ok(offset)
}

#[cfg(test)]
mod cmsg_tests {
    use super::*;

    #[test]
    fn test_cmsg_round_trip_32_and_64() {
        let msgs = vec![CmsgMessage {
            level: SOL_SOCKET,
            kind: SCM_RIGHTS,
            data: 42i32.to_le_bytes().to_vec(),
        }];
        let g = encode_cmsg(&msgs, false).unwrap();
        let h = encode_cmsg(&msgs, true).unwrap();
        assert_eq!(g.len(), 16);
        assert_eq!(h.len(), 24);
        assert_eq!(&g[..4], &16u32.to_le_bytes());
        assert_eq!(&h[..8], &20u64.to_le_bytes());
        assert_eq!(decode_cmsg(&g, false).unwrap(), msgs);
        assert_eq!(decode_cmsg(&h, true).unwrap(), msgs);
    }

    #[test]
    fn test_cmsg_rejects_invalid_and_converts_timestamp() {
        let mut raw = encode_cmsg(
            &[CmsgMessage { level: SOL_SOCKET, kind: 2, data: vec![7] }],
            true,
        )
        .unwrap();
        raw.truncate(17);
        assert_eq!(decode_cmsg(&raw, true).unwrap()[0].data, vec![7]);
        raw[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_cmsg(&raw, true).is_err());

        let orig: Vec<u8> = [-1i32, 123].into_iter().flat_map(i32::to_le_bytes).collect();
        let mut m = CmsgMessage {
            level: SOL_SOCKET,
            kind: SCM_TIMESTAMP_OLD,
            data: orig.clone(),
        };
        convert_cmsg_time(&mut m, true).unwrap();
        assert_eq!(m.data.len(), 16);
        convert_cmsg_time(&mut m, false).unwrap();
        assert_eq!(m.data, orig);
    }
}
