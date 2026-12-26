// SPDX-License-Identifier: MIT
//! Xwayland 24.1.9 SHM compatibility: retain each single-buffer pool, renew
//! the released wl_buffer on reattachment. No mapping or access to pixel data.
use std::{
    collections::{HashMap, HashSet},
    io::{self, ErrorKind, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Command, ExitCode, Stdio},
};
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unchanged_storage_and_release_order() {
        let (mut app, mut c) = UnixStream::pair().unwrap();
        let (mut server, mut s) = UnixStream::pair().unwrap();
        let mut st = State::default();
        st.shm.insert(3);
        st.sync = Some(12);
        assert!(!st.event(&words(&[1, 12 << 16 | 1, 12])));
        st.surfaces.insert(5);
        let pool = words(&[3, 16 << 16, 6, 8192]);
        let (fd, mut remote) = UnixStream::pair().unwrap();
        forward(&mut app, &pool, &[fd.into()]).unwrap();
        let (b, fds) = frame(&c).unwrap();
        st.request(&mut c, &mut s, &b, &fds).unwrap();
        let (v, mut f) = frame(&server).unwrap();
        assert_eq!(v, pool);
        let mut same = UnixStream::from(f.pop().unwrap());
        same.write_all(b"a").unwrap();
        let mut byte = [0];
        std::io::Read::read_exact(&mut remote, &mut byte).unwrap();
        assert_eq!(byte, [97]);
        let create = words(&[6, 32 << 16, 7, 0, 32, 64, 128, 1]);
        let attach = words(&[5, 20 << 16 | 1, 7, 0, 0]);
        let close = words(&[6, 8 << 16 | 1]);
        for m in [&create, &close, &attach] {
            st.request(&mut c, &mut s, m, &[]).unwrap()
        }
        for m in [&create, &attach] {
            assert_eq!(&frame(&server).unwrap().0, m)
        }
        assert!(st.request(&mut c, &mut s, &attach, &[]).is_err());
        st.event(&words(&[7, 8 << 16]));
        let unrelated = words(&[1, 12 << 16 | 1, 99]);
        server.write_all(&unrelated).unwrap();
        server.write_all(&words(&[1, 12 << 16 | 1, 7])).unwrap();
        server.write_all(&words(&[12, 12 << 16, 0])).unwrap();
        server.write_all(&words(&[1, 12 << 16 | 1, 12])).unwrap();
        st.request(&mut c, &mut s, &attach, &[]).unwrap();
        assert_eq!(frame(&app).unwrap().0, unrelated);
        let destroy = words(&[7, 8 << 16]);
        st.request(&mut c, &mut s, &destroy, &[]).unwrap();
        let sync = words(&[1, 12 << 16, 12]);
        let expected = [&destroy, &sync, &create, &attach, &destroy, &close];
        for m in expected {
            assert_eq!(&frame(&server).unwrap().0, m)
        }
        assert_eq!(st.renewals, 1);
        assert!(st.pools.is_empty() && st.buffers.is_empty());
    }
}
fn valid(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(ErrorKind::InvalidData.into())
    }
}
pub fn exec_xwayland(args: &[String]) -> ExitCode {
    if !cfg!(target_arch = "aarch64")
        || !crate::isolation::verify_unprivileged_self(12345, 992)
        || !args
            .get(1)
            .is_some_and(|s| crate::wire::is_valid_display(s))
        || args.get(2).map(String::as_str) != Some("-rootless")
        || std::env::var("WLR_XWAYLAND").as_deref() != Ok("/guest-run")
    {
        return ExitCode::FAILURE;
    }
    let mut cmd = Command::new("/usr/bin/Xwayland");
    cmd.arg0("Xwayland")
        .args(&args[1..])
        .env_remove("WLR_XWAYLAND");
    let Ok(_socket) = install(&mut cmd) else {
        return ExitCode::FAILURE;
    };
    let _ = cmd.exec();
    ExitCode::FAILURE
}

fn install(cmd: &mut Command) -> io::Result<UnixStream> {
    let fd = std::env::var("WAYLAND_SOCKET")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v >= 3)
        .ok_or(ErrorKind::InvalidInput)?;
    // The wrapper owns the inherited wlroots endpoint and transfers it to the worker.
    let upstream = unsafe { OwnedFd::from_raw_fd(fd) };
    let (endpoint, peer) = UnixStream::pair()?;
    let mut helper = Command::new("/guest-run");
    helper
        .env_clear()
        .arg("shm-lifetime")
        .stdin(OwnedFd::from(peer))
        .stdout(upstream)
        .stderr(Stdio::null());
    unsafe {
        helper.pre_exec(|| {
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    helper.spawn()?;
    drop(helper);
    let raw = endpoint.as_raw_fd();
    valid(raw >= 3)?;
    if unsafe { libc::fcntl(raw, libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    cmd.env("WAYLAND_SOCKET", raw.to_string());
    Ok(endpoint)
}
pub fn worker() -> ExitCode {
    if !cfg!(target_arch = "aarch64") || !crate::isolation::verify_unprivileged_self(12345, 992) {
        return ExitCode::FAILURE;
    }
    // The dedicated child receives only the two connected sockets as stdio.
    let (client, server) = unsafe { (UnixStream::from_raw_fd(0), UnixStream::from_raw_fd(1)) };
    let result = run(client, server);
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
fn get(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes(b[i..i + 4].try_into().unwrap())
}
fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|n| n.to_ne_bytes()).collect()
}
// Preserve SCM_RIGHTS in stream order, including descriptors arriving on
// fragmented reads. Rights are passed unchanged; no duplicate is retained.
fn read_part(s: &UnixStream, mut b: &mut [u8], fds: &mut Vec<OwnedFd>) -> io::Result<()> {
    while !b.is_empty() {
        let mut control = [0usize; 80];
        let mut iov = libc::iovec {
            iov_base: b.as_mut_ptr().cast(),
            iov_len: b.len(),
        };
        // Aligned control array and mutable data remain live for recvmsg.
        let n = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;
            let n = libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                valid((*c).cmsg_type == libc::SCM_RIGHTS && (*c).cmsg_level == libc::SOL_SOCKET)?;
                let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
                let p = libc::CMSG_DATA(c).cast::<i32>();
                for i in 0..count {
                    fds.push(OwnedFd::from_raw_fd(*p.add(i)))
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            valid(msg.msg_flags & libc::MSG_CTRUNC == 0 && fds.len() <= 64)?;
            n as usize
        };
        b = &mut b[n..];
    }
    Ok(())
}
fn forward(s: &mut UnixStream, b: &[u8], fds: &[OwnedFd]) -> io::Result<()> {
    if fds.is_empty() {
        return s.write_all(b);
    }
    valid(fds.len() <= 64)?;
    let mut control = [0usize; 80];
    let mut iov = libc::iovec {
        iov_base: b.as_ptr().cast_mut().cast(),
        iov_len: b.len(),
    };
    // Kernel reads the message plus sized SCM_RIGHTS header synchronously.
    let n = unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = libc::CMSG_SPACE((4 * fds.len()) as _) as _;
        let c = libc::CMSG_FIRSTHDR(&m);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN((4 * fds.len()) as _) as _;
        for (i, fd) in fds.iter().enumerate() {
            libc::CMSG_DATA(c)
                .cast::<i32>()
                .add(i)
                .write(fd.as_raw_fd())
        }
        libc::sendmsg(s.as_raw_fd(), &m, libc::MSG_NOSIGNAL)
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    valid(n > 0)?;
    s.write_all(&b[n as usize..])
}
fn frame(s: &UnixStream) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut b = vec![0; 8];
    let mut fds = vec![];
    read_part(s, &mut b, &mut fds)?;
    let n = (get(&b, 4) >> 16) as usize;
    valid(n >= 8 && n % 4 == 0)?;
    b.resize(n, 0);
    read_part(s, &mut b[8..], &mut fds)?;
    Ok((b, fds))
}
struct Buffer {
    create: Vec<u8>,
    released: bool,
    used: bool,
}
#[derive(Default)]
struct State {
    // Keep one completed startup callback's numeric slot private. The
    // original client gets done, but cannot allocate this number again.
    sync: Option<u32>,
    reserved: bool,
    registry: HashSet<u32>,
    shm: HashSet<u32>,
    compositor: HashSet<u32>,
    surfaces: HashSet<u32>,
    pools: HashMap<u32, (Option<u32>, bool)>,
    buffers: HashMap<u32, Buffer>,
    renewals: usize,
}
impl State {
    fn event(&mut self, b: &[u8]) -> bool {
        let id = get(b, 0);
        let op = get(b, 4) & 65535;
        if id == 1 && op == 1 && b.len() == 12 {
            let n = get(b, 8);
            if self.sync == Some(n) {
                self.reserved = true;
                return false;
            }
            self.registry.remove(&n);
            self.shm.remove(&n);
            self.compositor.remove(&n);
            self.surfaces.remove(&n);
        } else if op == 0
            && b.len() == 8
            && let Some(buf) = self.buffers.get_mut(&id)
        {
            buf.released = true
        }
        true
    }
    fn request(
        &mut self,
        c: &mut UnixStream,
        s: &mut UnixStream,
        b: &[u8],
        fds: &[OwnedFd],
    ) -> io::Result<()> {
        let id = get(b, 0);
        let op = get(b, 4) & 65535;
        valid(
            self.pools.len() <= 128
                && self.buffers.len() <= 128
                && self.surfaces.len() <= 64
                && self.registry.len() <= 8,
        )?;
        if id == 1 && op == 0 && b.len() == 12 && self.sync.is_none() {
            self.sync = Some(get(b, 8));
        } else if id == 1 && op == 1 && b.len() == 12 {
            self.registry.insert(get(b, 8));
        } else if self.registry.contains(&id) && op == 0 && b.len() >= 24 {
            let len = get(b, 12) as usize;
            valid(len <= 256 && b.len() == 24 + len.next_multiple_of(4))?;
            let obj = get(b, b.len() - 4);
            match &b[16..16 + len] {
                b"wl_shm\0" => {
                    self.shm.insert(obj);
                }
                b"wl_compositor\0" => {
                    self.compositor.insert(obj);
                }
                _ => {}
            }
        } else if self.compositor.contains(&id) && op == 0 && b.len() == 12 {
            self.surfaces.insert(get(b, 8));
        } else if self.shm.contains(&id) && op == 0 && b.len() == 16 {
            valid(self.pools.insert(get(b, 8), (None, false)).is_none())?;
        } else if let Some(pool) = self.pools.get_mut(&id) {
            if op == 0 && b.len() == 32 {
                let buf = get(b, 8);
                valid(pool.0.replace(buf).is_none())?;
                self.buffers.insert(
                    buf,
                    Buffer {
                        create: b.to_vec(),
                        released: false,
                        used: false,
                    },
                );
            } else if op == 1 && pool.0.is_some() {
                valid(fds.is_empty())?;
                pool.1 = true;
                return Ok(());
            } else {
                return Err(ErrorKind::InvalidData.into());
            }
        } else if self.buffers.contains_key(&id) && op == 0 {
            let buf = self.buffers.remove(&id).unwrap();
            let pool = get(&buf.create, 0);
            valid(self.pools.remove(&pool) == Some((Some(id), true)))?;
            forward(s, b, fds)?;
            return s.write_all(&words(&[pool, 8 << 16 | 1]));
        } else if self.surfaces.contains(&id) && op == 1 && b.len() == 20 {
            let n = get(b, 8);
            if let Some(buf) = self.buffers.get(&n) {
                if buf.used {
                    valid(buf.released && self.renewals < 4096)?;
                    valid(self.reserved)?;
                    let sync = self.sync.ok_or(ErrorKind::InvalidData)?;
                    s.write_all(&words(&[n, 8 << 16]))?;
                    s.write_all(&words(&[1, 12 << 16, sync]))?;
                    // Respect delete_id before reusing the same client-side number.
                    let mut ack = false;
                    let mut done = false;
                    let mut freed = false;
                    for _ in 0..256 {
                        let (e, rights) = frame(s)?;
                        if e == words(&[1, 12 << 16 | 1, n]) {
                            valid(!ack && rights.is_empty())?;
                            ack = true;
                            continue;
                        }
                        if get(&e, 0) == sync {
                            valid(
                                ack && e.len() == 12 && get(&e, 4) == 12 << 16 && rights.is_empty(),
                            )?;
                            done = true;
                            continue;
                        }
                        if e == words(&[1, 12 << 16 | 1, sync]) {
                            valid(done && rights.is_empty())?;
                            freed = true;
                            break;
                        }
                        self.event(&e);
                        forward(c, &e, &rights)?;
                    }
                    valid(ack && done && freed)?;
                    s.write_all(&self.buffers[&n].create)?;
                    self.renewals += 1;
                }
                let buf = self.buffers.get_mut(&n).unwrap();
                buf.used = true;
                buf.released = false;
            }
        }
        forward(s, b, fds)
    }
}
fn run(mut c: UnixStream, mut s: UnixStream) -> io::Result<usize> {
    let mut state = State::default();
    for _ in 0..65536 {
        let mut pf = [&s, &c].map(|f| libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        // Wine initializes a fresh prefix after the neutral window closes.
        // Match its bounded capture-request grace during this quiet interval.
        #[allow(unexpected_cfgs)] // Also included by the desktop-only guest crate.
        let idle_ms = if cfg!(feature = "wine-visible") {
            440_000
        } else {
            120_000
        };
        // SAFETY: two owned descriptors; the supervisor bounds process lifetime.
        let r = unsafe { libc::poll(pf.as_mut_ptr(), 2, idle_ms) };
        if r < 0 && io::Error::last_os_error().kind() == ErrorKind::Interrupted {
            continue;
        }
        valid(r > 0)?;
        for (i, p) in pf.iter().enumerate() {
            if p.revents & libc::POLLIN == 0 {
                if p.revents != 0 {
                    return Ok(state.renewals);
                }
                continue;
            }
            if i == 0 {
                let (b, f) = frame(&s)?;
                if state.event(&b) {
                    forward(&mut c, &b, &f)?
                } else {
                    valid(f.is_empty())?
                }
            } else {
                let (b, f) = frame(&c)?;
                state.request(&mut c, &mut s, &b, &f)?;
            }
        }
    }
    Err(ErrorKind::InvalidData.into())
}
