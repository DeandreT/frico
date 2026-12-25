// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Bounded Linux `NETLINK_ROUTE` link and address checks without shelling out.

use std::{
    io,
    mem::{MaybeUninit, size_of},
    os::fd::RawFd,
    time::{Duration, Instant},
};

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300;

pub const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;

pub const IFF_UP: u32 = 0x1;

pub const NLMSG_HDRLEN: usize = 16;
pub const IFINFOMSG_LEN: usize = 16;
pub const IFADDRMSG_LEN: usize = 8;

const RECV_BUF_BYTES: usize = 32 * 1024;
const MAX_DATAGRAMS: usize = 256;
const MAX_TOTAL_BYTES: usize = 1024 * 1024;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkCheckError {
    Inspect,
    ActiveLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrCheckError {
    Inspect,
    ConfiguredIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpState {
    Continue,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageOutcome {
    Continue,
    Done,
    Violation,
    Malformed,
}

struct NetlinkSocket {
    fd: RawFd,
    port_id: u32,
}

impl NetlinkSocket {
    fn open() -> io::Result<Self> {
        // SAFETY: creating a netlink route socket takes plain integer constants.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut sock = Self { fd, port_id: 0 };
        // SAFETY: timeval is plain-old-data; zeroing avoids libc::time_t alias warnings on musl.
        let mut timeout: libc::timeval = unsafe { std::mem::zeroed() };
        timeout.tv_sec = SOCKET_TIMEOUT.as_secs() as _;
        timeout.tv_usec = 0;
        for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            // SAFETY: fd is open and timeout lives for the duration of setsockopt.
            let rc = unsafe {
                libc::setsockopt(
                    sock.fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&raw const timeout).cast(),
                    size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: sockaddr_nl is plain-old-data and zeroed before setting family.
        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: fd is open and local is a valid initialized sockaddr_nl.
        if unsafe {
            libc::bind(
                sock.fd,
                (&raw const local).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut bound_len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: fd is open and local/bound_len are writable.
        if unsafe {
            libc::getsockname(
                sock.fd,
                (&raw mut local).cast::<libc::sockaddr>(),
                &mut bound_len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if (bound_len as usize) < size_of::<libc::sockaddr_nl>()
            || local.nl_family != libc::AF_NETLINK as libc::sa_family_t
        {
            return Err(io::Error::other("unexpected netlink bind address"));
        }
        sock.port_id = local.nl_pid;
        Ok(sock)
    }

    fn send_dump_request(&self, msg_type: u16, payload_len: usize, seq: u32) -> io::Result<()> {
        let total = NLMSG_HDRLEN + payload_len;
        let mut request = [0u8; NLMSG_HDRLEN + IFINFOMSG_LEN];
        if total > request.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "request size"));
        }
        request[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        request[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        request[8..12].copy_from_slice(&seq.to_ne_bytes());
        request[12..16].copy_from_slice(&self.port_id.to_ne_bytes());
        // payload[0] is ifi_family / ifa_family = AF_UNSPEC (0).

        // SAFETY: kernel destination sockaddr_nl has nl_pid = 0, nl_groups = 0.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let deadline = Instant::now() + SOCKET_TIMEOUT;
        loop {
            // SAFETY: fd is open, request and kernel live for sendto.
            let sent = unsafe {
                libc::sendto(
                    self.fd,
                    request.as_ptr().cast(),
                    total,
                    0,
                    (&raw const kernel).cast::<libc::sockaddr>(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent == total as isize {
                return Ok(());
            }
            if sent < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted && Instant::now() < deadline {
                    continue;
                }
                return Err(err);
            }
            return Err(io::Error::other("short netlink send"));
        }
    }

    fn recv_kernel_datagram(&self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        loop {
            let mut from = MaybeUninit::<libc::sockaddr_nl>::zeroed();
            let mut from_len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: fd is open, buf and from are writable. MSG_TRUNC reports
            // the real datagram length so oversized datagrams fail closed.
            let received = unsafe {
                libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC,
                    from.as_mut_ptr().cast::<libc::sockaddr>(),
                    &mut from_len,
                )
            };
            if received < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted && Instant::now() < deadline {
                    continue;
                }
                return Err(err);
            }
            let count = received as usize;
            if count == 0 || count > buf.len() {
                return Err(io::Error::other("truncated or empty netlink datagram"));
            }
            if (from_len as usize) < size_of::<libc::sockaddr_nl>() {
                return Err(io::Error::other("short netlink sender address"));
            }
            // SAFETY: recvfrom succeeded and populated at least sizeof(sockaddr_nl).
            let sender = unsafe { from.assume_init() };
            if sender.nl_family != libc::AF_NETLINK as libc::sa_family_t || sender.nl_pid != 0 {
                return Err(io::Error::other("non-kernel netlink sender"));
            }
            return Ok(count);
        }
    }
}

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        // SAFETY: fd is exclusively owned by this NetlinkSocket.
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn nlmsg_align(len: usize) -> Option<usize> {
    len.checked_add(3).map(|value| value & !3)
}

fn parse_datagram(
    buf: &[u8],
    expected_seq: u32,
    expected_pid: u32,
    mut check_record: impl FnMut(u16, &[u8]) -> MessageOutcome,
) -> MessageOutcome {
    if buf.is_empty() {
        return MessageOutcome::Malformed;
    }
    let mut offset = 0usize;
    while offset < buf.len() {
        let remaining = &buf[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return MessageOutcome::Malformed;
        }
        let len = u32::from_ne_bytes([remaining[0], remaining[1], remaining[2], remaining[3]])
            as usize;
        let msg_type = u16::from_ne_bytes([remaining[4], remaining[5]]);
        let seq = u32::from_ne_bytes([remaining[8], remaining[9], remaining[10], remaining[11]]);
        let pid = u32::from_ne_bytes([remaining[12], remaining[13], remaining[14], remaining[15]]);
        if len < NLMSG_HDRLEN || len > remaining.len() || seq != expected_seq || pid != expected_pid
        {
            return MessageOutcome::Malformed;
        }
        let payload = &remaining[NLMSG_HDRLEN..len];
        match msg_type {
            NLMSG_NOOP => {}
            NLMSG_OVERRUN => return MessageOutcome::Malformed,
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    return MessageOutcome::Malformed;
                }
                let code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if code != 0 {
                    return MessageOutcome::Malformed;
                }
            }
            NLMSG_DONE => {
                if payload.len() >= 4 {
                    let code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if code < 0 {
                        return MessageOutcome::Malformed;
                    }
                }
                let Some(step) = nlmsg_align(len) else {
                    return MessageOutcome::Malformed;
                };
                if step < remaining.len() {
                    return MessageOutcome::Malformed;
                }
                return MessageOutcome::Done;
            }
            other => match check_record(other, payload) {
                MessageOutcome::Continue => {}
                terminal => return terminal,
            },
        }
        let Some(step) = nlmsg_align(len) else {
            return MessageOutcome::Malformed;
        };
        if step >= remaining.len() {
            if len == remaining.len() {
                break;
            }
            return MessageOutcome::Malformed;
        }
        offset += step;
    }
    MessageOutcome::Continue
}

pub fn parse_link_datagram(
    buf: &[u8],
    expected_seq: u32,
    expected_pid: u32,
) -> Result<DumpState, LinkCheckError> {
    match parse_datagram(buf, expected_seq, expected_pid, |msg_type, payload| {
        if msg_type != RTM_NEWLINK || payload.len() < IFINFOMSG_LEN {
            return MessageOutcome::Malformed;
        }
        let flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
        if (flags & IFF_UP) != 0 {
            MessageOutcome::Violation
        } else {
            MessageOutcome::Continue
        }
    }) {
        MessageOutcome::Continue => Ok(DumpState::Continue),
        MessageOutcome::Done => Ok(DumpState::Done),
        MessageOutcome::Violation => Err(LinkCheckError::ActiveLink),
        MessageOutcome::Malformed => Err(LinkCheckError::Inspect),
    }
}

pub fn parse_addr_datagram(
    buf: &[u8],
    expected_seq: u32,
    expected_pid: u32,
) -> Result<DumpState, AddrCheckError> {
    match parse_datagram(buf, expected_seq, expected_pid, |msg_type, payload| {
        if msg_type != RTM_NEWADDR || payload.len() < IFADDRMSG_LEN {
            return MessageOutcome::Malformed;
        }
        let family = payload[0] as libc::c_int;
        if family == libc::AF_INET || family == libc::AF_INET6 {
            MessageOutcome::Violation
        } else {
            MessageOutcome::Continue
        }
    }) {
        MessageOutcome::Continue => Ok(DumpState::Continue),
        MessageOutcome::Done => Ok(DumpState::Done),
        MessageOutcome::Violation => Err(AddrCheckError::ConfiguredIp),
        MessageOutcome::Malformed => Err(AddrCheckError::Inspect),
    }
}

pub fn inspect_links() -> Result<(), LinkCheckError> {
    let sock = NetlinkSocket::open().map_err(|_| LinkCheckError::Inspect)?;
    const SEQ: u32 = 1;
    sock.send_dump_request(RTM_GETLINK, IFINFOMSG_LEN, SEQ)
        .map_err(|_| LinkCheckError::Inspect)?;
    let mut buf = vec![0u8; RECV_BUF_BYTES];
    let mut total_bytes = 0usize;
    let deadline = Instant::now() + SOCKET_TIMEOUT;
    for _ in 0..MAX_DATAGRAMS {
        let count = sock
            .recv_kernel_datagram(&mut buf, deadline)
            .map_err(|_| LinkCheckError::Inspect)?;
        total_bytes = total_bytes.saturating_add(count);
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(LinkCheckError::Inspect);
        }
        if parse_link_datagram(&buf[..count], SEQ, sock.port_id)? == DumpState::Done {
            return Ok(());
        }
    }
    Err(LinkCheckError::Inspect)
}

pub fn inspect_addresses() -> Result<(), AddrCheckError> {
    let sock = NetlinkSocket::open().map_err(|_| AddrCheckError::Inspect)?;
    const SEQ: u32 = 2;
    sock.send_dump_request(RTM_GETADDR, IFADDRMSG_LEN, SEQ)
        .map_err(|_| AddrCheckError::Inspect)?;
    let mut buf = vec![0u8; RECV_BUF_BYTES];
    let mut total_bytes = 0usize;
    let deadline = Instant::now() + SOCKET_TIMEOUT;
    for _ in 0..MAX_DATAGRAMS {
        let count = sock
            .recv_kernel_datagram(&mut buf, deadline)
            .map_err(|_| AddrCheckError::Inspect)?;
        total_bytes = total_bytes.saturating_add(count);
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(AddrCheckError::Inspect);
        }
        if parse_addr_datagram(&buf[..count], SEQ, sock.port_id)? == DumpState::Done {
            return Ok(());
        }
    }
    Err(AddrCheckError::Inspect)
}
