use crate::core::traits::{InterfaceAddr, NeighborEntry, NetEvent, NetMonitor};
use std::os::unix::io::RawFd;
use std::time::Duration;

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use crate::core::traits::NeighborState;
    use std::collections::HashSet;
    use std::ffi::CStr;
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    const IFA_F_TEMPORARY: u32 = 0x01;
    const IFA_F_DEPRECATED: u32 = 0x20;
    const IFA_FLAGS: u16 = 8;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IfaCacheInfo {
        ifa_prefered: u32,
        ifa_valid: u32,
        cstamp: u32,
        tstamp: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NdMsg {
        ndm_family: u8,
        ndm_pad1: u8,
        ndm_pad2: u16,
        ndm_ifindex: i32,
        ndm_state: u16,
        ndm_flags: u8,
        ndm_type: u8,
    }

    pub struct NetlinkMonitor {
        event_fd: RawFd,
        wake_fd: Option<RawFd>,
    }

    impl NetlinkMonitor {
        pub fn new(wake_fd: Option<RawFd>) -> Result<Self, String> {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return Err(format!(
                    "failed to open netlink socket: {}",
                    io::Error::last_os_error()
                ));
            }

            let rcvbuf: libc::c_int = 65536;
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&rcvbuf as *const libc::c_int).cast(),
                    mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }

            let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as u16;
            addr.nl_pid = 0;
            addr.nl_groups =
                (libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR | libc::RTMGRP_LINK) as u32;

            let rc = unsafe {
                libc::bind(
                    fd,
                    (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                    mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(format!("failed to bind netlink socket: {}", err));
            }

            Ok(Self {
                event_fd: fd,
                wake_fd,
            })
        }
    }

    impl Drop for NetlinkMonitor {
        fn drop(&mut self) {
            if self.event_fd >= 0 {
                unsafe { libc::close(self.event_fd) };
            }
        }
    }

    impl NetMonitor for NetlinkMonitor {
        fn get_addrs(&self, device: &str) -> Result<Vec<InterfaceAddr>, String> {
            let target_idx = if_nametoindex(device)
                .ok_or_else(|| format!("interface '{}' not found", device))?;
            dump_addrs_for_index(target_idx)
        }

        fn get_neighbors(&self, device: Option<&str>) -> Result<Vec<NeighborEntry>, String> {
            let target_idx = match device.map(str::trim).filter(|s| !s.is_empty()) {
                Some(dev) => Some(
                    if_nametoindex(dev).ok_or_else(|| format!("interface '{}' not found", dev))?,
                ),
                None => None,
            };
            dump_ipv6_neighbors(target_idx)
        }

        fn poll_events(&self, timeout: Duration) -> Result<Vec<NetEvent>, String> {
            let mut fds = Vec::with_capacity(2);
            fds.push(libc::pollfd {
                fd: self.event_fd,
                events: libc::POLLIN,
                revents: 0,
            });
            if let Some(wfd) = self.wake_fd {
                fds.push(libc::pollfd {
                    fd: wfd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }

            let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(Vec::new());
                }
                return Err(format!("netlink poll failed: {}", err));
            }
            if rc == 0 {
                return Ok(Vec::new());
            }

            if let Some(wfd) = self.wake_fd
                && fds.len() > 1
                && (fds[1].revents & libc::POLLIN) != 0
            {
                let mut drain = [0u8; 64];
                loop {
                    let n = unsafe { libc::read(wfd, drain.as_mut_ptr().cast(), drain.len()) };
                    if n <= 0 {
                        break;
                    }
                }
            }

            let mut devices = HashSet::new();
            if (fds[0].revents & libc::POLLIN) != 0 {
                let mut buf = [0u8; 16384];
                loop {
                    let n =
                        unsafe { libc::recv(self.event_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.kind() == io::ErrorKind::Interrupted
                            || err.raw_os_error() == Some(libc::ENOBUFS)
                        {
                            break;
                        }
                        return Err(format!("netlink recv failed: {}", err));
                    }
                    if n == 0 {
                        break;
                    }
                    parse_netlink_event_packet(&buf[..n as usize], &mut devices);
                }
            }

            Ok(devices
                .into_iter()
                .map(|device| NetEvent { device })
                .collect())
        }
    }

    fn if_nametoindex(name: &str) -> Option<u32> {
        let cstr = std::ffi::CString::new(name).ok()?;
        let idx = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
        if idx == 0 { None } else { Some(idx) }
    }

    fn if_indextoname(idx: u32) -> Option<String> {
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        let ptr = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
        Some(cstr.to_string_lossy().into_owned())
    }

    fn nlmsg_align(len: usize) -> usize {
        (len + 3) & !3
    }

    fn rta_align(len: usize) -> usize {
        (len + 3) & !3
    }

    fn parse_netlink_event_packet(buf: &[u8], devices: &mut HashSet<String>) {
        let hdr_len = mem::size_of::<libc::nlmsghdr>();
        let mut offset = 0usize;

        while offset + hdr_len <= buf.len() {
            let hdr: libc::nlmsghdr =
                unsafe { ptr::read_unaligned(buf.as_ptr().add(offset).cast()) };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < hdr_len || offset + msg_len > buf.len() {
                break;
            }
            let payload = &buf[offset + hdr_len..offset + msg_len];
            match hdr.nlmsg_type {
                libc::RTM_NEWADDR | libc::RTM_DELADDR
                    if payload.len() >= mem::size_of::<libc::ifaddrmsg>() =>
                {
                    let ifa: libc::ifaddrmsg =
                        unsafe { ptr::read_unaligned(payload.as_ptr().cast()) };
                    if let Some(name) = if_indextoname(ifa.ifa_index) {
                        devices.insert(name);
                    }
                }
                libc::RTM_NEWLINK | libc::RTM_DELLINK
                    if payload.len() >= mem::size_of::<libc::ifinfomsg>() =>
                {
                    let ifi: libc::ifinfomsg =
                        unsafe { ptr::read_unaligned(payload.as_ptr().cast()) };
                    if ifi.ifi_index > 0
                        && let Some(name) = if_indextoname(ifi.ifi_index as u32)
                    {
                        devices.insert(name);
                    }
                }
                _ => {}
            }
            offset += nlmsg_align(msg_len);
        }
    }

    fn dump_addrs_for_index(target_idx: u32) -> Result<Vec<InterfaceAddr>, String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(format!(
                "failed to open netlink dump socket: {}",
                io::Error::last_os_error()
            ));
        }

        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        #[repr(C)]
        struct GetAddrReq {
            nlh: libc::nlmsghdr,
            ifa: libc::ifaddrmsg,
        }

        let mut req: GetAddrReq = unsafe { MaybeUninit::zeroed().assume_init() };
        req.nlh.nlmsg_len = mem::size_of::<GetAddrReq>() as u32;
        req.nlh.nlmsg_type = libc::RTM_GETADDR;
        req.nlh.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
        req.nlh.nlmsg_seq = 1;
        req.ifa.ifa_family = libc::AF_UNSPEC as u8;

        let sent = unsafe {
            libc::send(
                fd,
                (&req as *const GetAddrReq).cast(),
                mem::size_of::<GetAddrReq>(),
                0,
            )
        };
        if sent < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("netlink RTM_GETADDR send failed: {}", err));
        }

        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        let hdr_len = mem::size_of::<libc::nlmsghdr>();
        let ifa_len = mem::size_of::<libc::ifaddrmsg>();
        let rta_hdr_len = mem::size_of::<libc::rtattr>();

        'recv_loop: loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(format!("netlink RTM_GETADDR recv failed: {}", err));
            }
            if n == 0 {
                break;
            }
            let slice = &buf[..n as usize];
            let mut offset = 0usize;
            while offset + hdr_len <= slice.len() {
                let hdr: libc::nlmsghdr =
                    unsafe { ptr::read_unaligned(slice.as_ptr().add(offset).cast()) };
                let msg_len = hdr.nlmsg_len as usize;
                if msg_len < hdr_len || offset + msg_len > slice.len() {
                    break;
                }
                if hdr.nlmsg_type == libc::NLMSG_DONE as u16 {
                    break 'recv_loop;
                }
                if hdr.nlmsg_type == libc::NLMSG_ERROR as u16 {
                    unsafe { libc::close(fd) };
                    return Err("netlink RTM_GETADDR returned NLMSG_ERROR".to_string());
                }
                if hdr.nlmsg_type == libc::RTM_NEWADDR && msg_len >= hdr_len + ifa_len {
                    let payload = &slice[offset + hdr_len..offset + msg_len];
                    let ifa: libc::ifaddrmsg =
                        unsafe { ptr::read_unaligned(payload.as_ptr().cast()) };
                    if ifa.ifa_index == target_idx
                        && (ifa.ifa_family as i32 == libc::AF_INET
                            || ifa.ifa_family as i32 == libc::AF_INET6)
                    {
                        let mut flags: u32 = ifa.ifa_flags as u32;
                        let mut preferred_lft = u32::MAX;
                        let mut valid_lft = u32::MAX;
                        let mut addr_local: Option<IpAddr> = None;
                        let mut addr_peer: Option<IpAddr> = None;

                        let mut attr_off = rta_align(ifa_len);
                        while attr_off + rta_hdr_len <= payload.len() {
                            let rta: libc::rtattr = unsafe {
                                ptr::read_unaligned(payload.as_ptr().add(attr_off).cast())
                            };
                            let rta_len = rta.rta_len as usize;
                            if rta_len < rta_hdr_len || attr_off + rta_len > payload.len() {
                                break;
                            }
                            let val = &payload[attr_off + rta_hdr_len..attr_off + rta_len];
                            match rta.rta_type {
                                libc::IFA_LOCAL => {
                                    addr_local = decode_ip(ifa.ifa_family as i32, val);
                                }
                                libc::IFA_ADDRESS => {
                                    addr_peer = decode_ip(ifa.ifa_family as i32, val);
                                }
                                libc::IFA_CACHEINFO
                                    if val.len() >= mem::size_of::<IfaCacheInfo>() =>
                                {
                                    let ci: IfaCacheInfo =
                                        unsafe { ptr::read_unaligned(val.as_ptr().cast()) };
                                    preferred_lft = ci.ifa_prefered;
                                    valid_lft = ci.ifa_valid;
                                }
                                IFA_FLAGS if val.len() >= 4 => {
                                    flags = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                                }
                                _ => {}
                            }
                            attr_off += rta_align(rta_len);
                        }

                        if let Some(ip) = addr_local.or(addr_peer) {
                            out.push(InterfaceAddr {
                                ip,
                                prefix_len: ifa.ifa_prefixlen,
                                preferred_lft,
                                valid_lft,
                                is_temporary: (flags & IFA_F_TEMPORARY) != 0,
                                is_deprecated: (flags & IFA_F_DEPRECATED) != 0
                                    || preferred_lft == 0,
                            });
                        }
                    }
                }
                offset += nlmsg_align(msg_len);
            }
        }

        unsafe { libc::close(fd) };
        Ok(out)
    }

    fn decode_ip(family: i32, bytes: &[u8]) -> Option<IpAddr> {
        if family == libc::AF_INET && bytes.len() == 4 {
            Some(IpAddr::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            )))
        } else if family == libc::AF_INET6 && bytes.len() == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        } else {
            None
        }
    }

    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;

    fn map_nud_state(nud: u16) -> Option<NeighborState> {
        if (nud & libc::NUD_PERMANENT) != 0 {
            Some(NeighborState::Permanent)
        } else if (nud & libc::NUD_REACHABLE) != 0 {
            Some(NeighborState::Reachable)
        } else if (nud & libc::NUD_DELAY) != 0 {
            Some(NeighborState::Delay)
        } else if (nud & libc::NUD_PROBE) != 0 {
            Some(NeighborState::Probe)
        } else if (nud & libc::NUD_STALE) != 0 {
            Some(NeighborState::Stale)
        } else {
            None
        }
    }

    fn dump_ipv6_neighbors(target_idx: Option<u32>) -> Result<Vec<NeighborEntry>, String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(format!(
                "failed to open netlink neighbor socket: {}",
                io::Error::last_os_error()
            ));
        }

        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        #[repr(C)]
        struct GetNeighReq {
            nlh: libc::nlmsghdr,
            ndm: NdMsg,
        }

        let mut req: GetNeighReq = unsafe { MaybeUninit::zeroed().assume_init() };
        req.nlh.nlmsg_len = mem::size_of::<GetNeighReq>() as u32;
        req.nlh.nlmsg_type = libc::RTM_GETNEIGH;
        req.nlh.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
        req.nlh.nlmsg_seq = 2;
        req.ndm.ndm_family = libc::AF_INET6 as u8;

        let sent = unsafe {
            libc::send(
                fd,
                (&req as *const GetNeighReq).cast(),
                mem::size_of::<GetNeighReq>(),
                0,
            )
        };
        if sent < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("netlink RTM_GETNEIGH send failed: {}", err));
        }

        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        let hdr_len = mem::size_of::<libc::nlmsghdr>();
        let ndm_len = mem::size_of::<NdMsg>();
        let rta_hdr_len = mem::size_of::<libc::rtattr>();

        'recv_loop: loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(format!("netlink RTM_GETNEIGH recv failed: {}", err));
            }
            if n == 0 {
                break;
            }
            let slice = &buf[..n as usize];
            let mut offset = 0usize;
            while offset + hdr_len <= slice.len() {
                let hdr: libc::nlmsghdr =
                    unsafe { ptr::read_unaligned(slice.as_ptr().add(offset).cast()) };
                let msg_len = hdr.nlmsg_len as usize;
                if msg_len < hdr_len || offset + msg_len > slice.len() {
                    break;
                }
                if hdr.nlmsg_type == libc::NLMSG_DONE as u16 {
                    break 'recv_loop;
                }
                if hdr.nlmsg_type == libc::NLMSG_ERROR as u16 {
                    unsafe { libc::close(fd) };
                    return Err("netlink RTM_GETNEIGH returned NLMSG_ERROR".to_string());
                }
                if hdr.nlmsg_type == libc::RTM_NEWNEIGH && msg_len >= hdr_len + ndm_len {
                    let payload = &slice[offset + hdr_len..offset + msg_len];
                    let ndm: NdMsg = unsafe { ptr::read_unaligned(payload.as_ptr().cast()) };
                    let idx_matches = target_idx
                        .map(|want| ndm.ndm_ifindex > 0 && ndm.ndm_ifindex as u32 == want)
                        .unwrap_or(ndm.ndm_ifindex > 0);
                    if idx_matches
                        && ndm.ndm_family as i32 == libc::AF_INET6
                        && let Some(state) = map_nud_state(ndm.ndm_state)
                    {
                        let mut dst_ip: Option<IpAddr> = None;
                        let mut mac: Option<[u8; 6]> = None;

                        let mut attr_off = rta_align(ndm_len);
                        while attr_off + rta_hdr_len <= payload.len() {
                            let rta: libc::rtattr = unsafe {
                                ptr::read_unaligned(payload.as_ptr().add(attr_off).cast())
                            };
                            let rta_len = rta.rta_len as usize;
                            if rta_len < rta_hdr_len || attr_off + rta_len > payload.len() {
                                break;
                            }
                            let val = &payload[attr_off + rta_hdr_len..attr_off + rta_len];
                            match rta.rta_type {
                                NDA_DST => {
                                    dst_ip = decode_ip(libc::AF_INET6, val);
                                }
                                NDA_LLADDR if val.len() == 6 => {
                                    let mut m = [0u8; 6];
                                    m.copy_from_slice(val);
                                    mac = Some(m);
                                }
                                _ => {}
                            }
                            attr_off += rta_align(rta_len);
                        }

                        if let (Some(ip), Some(mac)) = (dst_ip, mac)
                            && let Some(dev_name) = if_indextoname(ndm.ndm_ifindex as u32)
                        {
                            out.push(NeighborEntry {
                                ip,
                                mac,
                                device: dev_name,
                                state,
                            });
                        }
                    }
                }
                offset += nlmsg_align(msg_len);
            }
        }

        unsafe { libc::close(fd) };
        Ok(out)
    }
}

#[cfg(not(target_os = "linux"))]
mod fallback_impl {
    use super::*;
    use std::io;

    pub struct NetlinkMonitor {
        wake_fd: Option<RawFd>,
    }

    impl NetlinkMonitor {
        pub fn new(wake_fd: Option<RawFd>) -> Result<Self, String> {
            Ok(Self { wake_fd })
        }
    }

    impl NetMonitor for NetlinkMonitor {
        fn get_addrs(&self, device: &str) -> Result<Vec<InterfaceAddr>, String> {
            Err(format!(
                "RTNETLINK interface reading for '{}' is only supported on Linux",
                device
            ))
        }

        fn get_neighbors(&self, _device: Option<&str>) -> Result<Vec<NeighborEntry>, String> {
            Err("RTNETLINK neighbor reading is only supported on Linux".to_string())
        }

        fn poll_events(&self, timeout: Duration) -> Result<Vec<NetEvent>, String> {
            if let Some(wfd) = self.wake_fd {
                let mut pfd = libc::pollfd {
                    fd: wfd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
                let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                    let mut drain = [0u8; 64];
                    loop {
                        let n = unsafe { libc::read(wfd, drain.as_mut_ptr().cast(), drain.len()) };
                        if n <= 0 {
                            break;
                        }
                    }
                } else if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(format!("poll failed: {}", err));
                    }
                }
            } else {
                std::thread::sleep(timeout);
            }
            Ok(Vec::new())
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub use fallback_impl::NetlinkMonitor;
#[cfg(target_os = "linux")]
pub use linux_impl::NetlinkMonitor;
