// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use super::*;
use std::{
    collections::BTreeMap,
    env,
    fs::{self, OpenOptions},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicUsize, Ordering},
};

use net::{
    AddrCheckError, DumpState, IFADDRMSG_LEN, IFINFOMSG_LEN, IFF_UP, LinkCheckError, NLMSG_HDRLEN,
    RTM_NEWADDR, RTM_NEWLINK, parse_addr_datagram, parse_link_datagram,
};
use runtime::{
    GUEST_GID, GUEST_HOSTNAME, GUEST_UID, Identity, InitConfig, InitOps, MAX_TEXT_FILE_BYTES,
    NodePolicy, PRIVATE_RUNTIME_MODE, PROC_FLAGS, TMPFS_FLAGS, UDMABUF_MODE, UdmabufError,
    X11_SOCKET_MODE, check_no_swap, chmod_dir_nofollow, open_dir_nofollow, parse_identity,
    run_init, supervise_child,
};

const STOCK_SWAPS: &[u8] = b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
const STOCK_PASSWD: &[u8] =
    b"root:x:0:0:root:/run/root:/bin/sh\nfricogfx:x:12345:992:Frico Guest:/run/gfx/home:/bin/sh\n";
const STOCK_GROUP: &[u8] = b"root:x:0:\nkvm:x:992:fricogfx\n";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = env::temp_dir().join(format!("gamescope-init-{tag}-{}-{id}", process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn populate_base(&self) {
        for dir in ["dev", "proc", "sys", "run", "tmp", "etc"] {
            fs::create_dir_all(self.0.join(dir)).unwrap();
        }
        fs::write(self.0.join("proc/swaps"), STOCK_SWAPS).unwrap();
        fs::write(self.0.join("etc/passwd"), STOCK_PASSWD).unwrap();
        fs::write(self.0.join("etc/group"), STOCK_GROUP).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedMount {
    source: String,
    target: PathBuf,
    fstype: String,
    flags: libc::c_ulong,
    data: Option<String>,
}

struct MockOps {
    mounts: Vec<RecordedMount>,
    fail_mount_target: Option<String>,
    fail_hostname: bool,
    hostname: Option<String>,
    release: Result<String, ()>,
    links: Result<(), LinkCheckError>,
    addresses: Result<(), AddrCheckError>,
    udmabuf: Result<NodePolicy, UdmabufError>,
    fail_x11_dir: bool,
    fail_private_dir: Option<String>,
    owned_dirs: BTreeMap<PathBuf, (u32, u32, u32)>,
    child_ran: bool,
    child_identity: Option<Identity>,
    child_code: i32,
    child_output: Vec<u8>,
    poweroff_calls: usize,
}

impl Default for MockOps {
    fn default() -> Self {
        Self {
            mounts: Vec::new(),
            fail_mount_target: None,
            fail_hostname: false,
            hostname: None,
            release: Ok("7.2.0-pico4".to_owned()),
            links: Ok(()),
            addresses: Ok(()),
            udmabuf: Ok(NodePolicy {
                uid: 0,
                gid: GUEST_GID,
                mode: UDMABUF_MODE,
            }),
            fail_x11_dir: false,
            fail_private_dir: None,
            owned_dirs: BTreeMap::new(),
            child_ran: false,
            child_identity: None,
            child_code: 0,
            child_output: Vec::new(),
            poweroff_calls: 0,
        }
    }
}

impl InitOps for MockOps {
    fn mount(
        &mut self,
        source: &str,
        target: &Path,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        if let Some(fail) = &self.fail_mount_target
            && target.ends_with(fail)
        {
            return Err(io::Error::other("simulated mount failure"));
        }
        self.mounts.push(RecordedMount {
            source: source.to_owned(),
            target: target.to_path_buf(),
            fstype: fstype.to_owned(),
            flags,
            data: data.map(ToOwned::to_owned),
        });
        Ok(())
    }

    fn set_hostname(&mut self, name: &str) -> io::Result<()> {
        if self.fail_hostname {
            return Err(io::Error::other("simulated hostname failure"));
        }
        self.hostname = Some(name.to_owned());
        Ok(())
    }

    fn kernel_release(&mut self) -> io::Result<String> {
        self.release
            .clone()
            .map_err(|()| io::Error::other("simulated uname failure"))
    }

    fn inspect_links(&mut self) -> Result<(), LinkCheckError> {
        self.links
    }

    fn inspect_addresses(&mut self) -> Result<(), AddrCheckError> {
        self.addresses
    }

    fn prepare_udmabuf(
        &mut self,
        _path: &Path,
        _gid: u32,
        _mode: u32,
    ) -> Result<NodePolicy, UdmabufError> {
        self.udmabuf
    }

    fn set_dir_mode(&mut self, path: &Path, mode: u32) -> io::Result<()> {
        if self.fail_x11_dir {
            return Err(io::Error::other("simulated x11 chmod failure"));
        }
        chmod_dir_nofollow(path, mode)
    }

    fn set_dir_owner_and_mode(
        &mut self,
        path: &Path,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> io::Result<()> {
        if let Some(fail) = &self.fail_private_dir
            && path.ends_with(fail)
        {
            return Err(io::Error::other("simulated chown failure"));
        }
        // Still exercise real O_DIRECTORY | O_NOFOLLOW and fchmod on the scratch directory.
        let dir = open_dir_nofollow(path)?;
        // SAFETY: dir holds an open directory fd.
        if unsafe { libc::fchmod(dir.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.owned_dirs.insert(path.to_path_buf(), (uid, gid, mode));
        Ok(())
    }

    fn run_child(
        &mut self,
        _root: &Path,
        identity: &Identity,
        _timeout: Duration,
        _grace: Duration,
        _reap_grace: Duration,
        out: &mut dyn Write,
    ) -> i32 {
        self.child_ran = true;
        self.child_identity = Some(identity.clone());
        let _ = out.write_all(&self.child_output);
        self.child_code
    }

    fn poweroff(&mut self) {
        self.poweroff_calls += 1;
    }
}

fn test_config(root: &Path) -> InitConfig {
    InitConfig {
        root: root.to_path_buf(),
        child_timeout: Duration::from_secs(5),
        child_grace: Duration::from_millis(300),
        reap_grace: Duration::from_millis(300),
    }
}

fn nlmsg(msg_type: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let aligned = (len + 3) & !3;
    let mut out = vec![0u8; aligned];
    out[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
    out[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    out[6..8].copy_from_slice(&flags.to_ne_bytes());
    out[8..12].copy_from_slice(&seq.to_ne_bytes());
    out[12..16].copy_from_slice(&pid.to_ne_bytes());
    out[16..16 + payload.len()].copy_from_slice(payload);
    out
}

fn maybe_record_transcript(name: &str, bytes: &[u8]) {
    if let Some(dir) = env::var_os("FRICO_GAMESCOPE_INIT_TRANSCRIPT_DIR") {
        let path = Path::new(&dir).join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }
}

#[test]
fn happy_path_receipts_mounts_dirs_and_identity() {
    let scratch = Scratch::new("happy");
    scratch.populate_base();

    let mut ops = MockOps {
        child_output: b"__GUEST_RUN_BODY__\n".to_vec(),
        ..Default::default()
    };
    let mut out = Vec::new();
    let code = run_init(&test_config(scratch.path()), &mut ops, &mut out);

    assert_eq!(code, 0);
    assert!(ops.child_ran);
    assert_eq!(ops.poweroff_calls, 1);
    assert_eq!(ops.hostname.as_deref(), Some(GUEST_HOSTNAME));
    assert_eq!(
        ops.child_identity,
        Some(Identity {
            uid: GUEST_UID,
            gid: GUEST_GID,
            groups: vec![GUEST_GID],
        })
    );
    assert_eq!(
        ops.mounts,
        vec![
            RecordedMount {
                source: "devtmpfs".into(),
                target: scratch.path().join("dev"),
                fstype: "devtmpfs".into(),
                flags: 0,
                data: None,
            },
            RecordedMount {
                source: "tmpfs".into(),
                target: scratch.path().join("dev/shm"),
                fstype: "tmpfs".into(),
                flags: TMPFS_FLAGS,
                data: Some("mode=1777,size=32m".into()),
            },
            RecordedMount {
                source: "proc".into(),
                target: scratch.path().join("proc"),
                fstype: "proc".into(),
                flags: PROC_FLAGS,
                data: None,
            },
            RecordedMount {
                source: "tmpfs".into(),
                target: scratch.path().join("run"),
                fstype: "tmpfs".into(),
                flags: TMPFS_FLAGS,
                #[cfg(not(feature = "wine-desktop"))]
                data: Some("mode=0755,size=32m".into()),
                #[cfg(feature = "wine-desktop")]
                data: Some("mode=0755,size=768m".into()),
            },
            RecordedMount {
                source: "tmpfs".into(),
                target: scratch.path().join("tmp"),
                fstype: "tmpfs".into(),
                flags: TMPFS_FLAGS,
                data: Some("mode=1777,size=32m".into()),
            },
        ]
    );

    let x11_mode = fs::symlink_metadata(scratch.path().join("tmp/.X11-unix"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(x11_mode, X11_SOCKET_MODE);

    for rel in [
        "run/gfx",
        "run/gfx/home",
        "run/gfx/runtime",
        "run/gfx/xdg-cache",
    ] {
        let dir = scratch.path().join(rel);
        assert_eq!(
            ops.owned_dirs.get(&dir),
            Some(&(GUEST_UID, GUEST_GID, PRIVATE_RUNTIME_MODE))
        );
        let mode = fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, PRIVATE_RUNTIME_MODE);
    }

    assert_eq!(
        std::str::from_utf8(&out).unwrap(),
        concat!(
            "FRICO_KERNEL=7.2.0-pico4\n",
            "FRICO_NO_NETWORK_OR_GPU=yes\n",
            "FRICO_UDMABUF_NODE=0:992:660\n",
            "__GUEST_RUN_BODY__\n",
            "FRICO_INIT_RESULT=0\n",
            "FRICO_SHUTDOWN=poweroff\n",
        )
    );
    maybe_record_transcript("happy.console", &out);
}

#[test]
fn all_init_error_codes_and_identity_refusals() {
    type Case = (&'static str, Box<dyn FnOnce(&Path, &mut MockOps)>);
    let cases: Vec<Case> = vec![
        (
            "devtmpfs",
            Box::new(|_, ops| ops.fail_mount_target = Some("dev".into())),
        ),
        (
            "guest_shm_directory",
            Box::new(|root, _| {
                symlink(root.join("tmp"), root.join("dev/shm")).unwrap();
            }),
        ),
        (
            "guest_posix_shm",
            Box::new(|_, ops| ops.fail_mount_target = Some("dev/shm".into())),
        ),
        (
            "proc",
            Box::new(|_, ops| ops.fail_mount_target = Some("proc".into())),
        ),
        (
            "runtime_tmpfs",
            Box::new(|_, ops| ops.fail_mount_target = Some("run".into())),
        ),
        (
            "temp_tmpfs",
            Box::new(|_, ops| ops.fail_mount_target = Some("tmp".into())),
        ),
        ("hostname", Box::new(|_, ops| ops.fail_hostname = true)),
        (
            "unexpected_gpu_or_kvm",
            Box::new(|root, _| {
                // Dangling symlink at /dev/dri must also be caught via lstat.
                symlink("/nonexistent/gpu", root.join("dev/dri")).unwrap();
            }),
        ),
        (
            "guest_swap",
            Box::new(|root, _| {
                fs::write(
                    root.join("proc/swaps"),
                    b"Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t1024\t0\t-2\n",
                )
                .unwrap();
            }),
        ),
        (
            "inspect_guest_links",
            Box::new(|_, ops| ops.links = Err(LinkCheckError::Inspect)),
        ),
        (
            "active_guest_link",
            Box::new(|_, ops| ops.links = Err(LinkCheckError::ActiveLink)),
        ),
        (
            "inspect_guest_addresses",
            Box::new(|_, ops| ops.addresses = Err(AddrCheckError::Inspect)),
        ),
        (
            "configured_guest_ip",
            Box::new(|_, ops| ops.addresses = Err(AddrCheckError::ConfiguredIp)),
        ),
        (
            "missing_guest_udmabuf",
            Box::new(|_, ops| ops.udmabuf = Err(UdmabufError::Missing)),
        ),
        (
            "stock_udmabuf_permissions",
            Box::new(|_, ops| ops.udmabuf = Err(UdmabufError::SetPermissions)),
        ),
        (
            "incorrect_guest_node_policy",
            Box::new(|_, ops| {
                ops.udmabuf = Ok(NodePolicy {
                    uid: 0,
                    gid: 992,
                    mode: 0o666,
                });
            }),
        ),
        (
            "runtime_dirs",
            Box::new(|root, _| {
                fs::create_dir_all(root.join("run/gfx")).unwrap();
                symlink(root.join("tmp"), root.join("run/gfx/home")).unwrap();
            }),
        ),
        (
            "x11_socket_directory",
            Box::new(|_, ops| ops.fail_x11_dir = true),
        ),
        (
            "private_runtime_permissions",
            Box::new(|_, ops| ops.fail_private_dir = Some("run/gfx/runtime".into())),
        ),
        (
            "wrong_identity",
            Box::new(|root, _| {
                fs::write(root.join("etc/group"), b"root:x:0:fricogfx\nkvm:x:992:fricogfx\n")
                    .unwrap();
            }),
        ),
    ];

    for (expected, setup) in cases {
        let scratch = Scratch::new(expected);
        scratch.populate_base();
        let mut ops = MockOps::default();
        setup(scratch.path(), &mut ops);
        let mut out = Vec::new();
        let code = run_init(&test_config(scratch.path()), &mut ops, &mut out);
        let text = std::str::from_utf8(&out).unwrap();
        assert_eq!(code, 1, "case {expected}: {text}");
        assert!(!ops.child_ran, "case {expected} must not spawn child");
        assert_eq!(ops.poweroff_calls, 1, "case {expected} must power off");
        let suffix =
            format!("FRICO_INIT_ERROR={expected}\nFRICO_INIT_RESULT=1\nFRICO_SHUTDOWN=poweroff\n");
        assert!(
            text.ends_with(&suffix),
            "case {expected}: expected suffix {suffix:?}, got {text:?}"
        );
        assert_eq!(
            text.matches("FRICO_INIT_ERROR=").count(),
            1,
            "case {expected}: duplicate error line"
        );
        maybe_record_transcript(&format!("errors/{expected}.console"), &out);
    }

    // Also cover /dev/kvm presence, x11_socket_directory refusal, extra files in /run/gfx,
    // and swap/identity edge cases.
    let kvm = Scratch::new("kvm");
    kvm.populate_base();
    fs::write(kvm.path().join("dev/kvm"), b"").unwrap();
    let mut ops = MockOps::default();
    let mut out = Vec::new();
    assert_eq!(run_init(&test_config(kvm.path()), &mut ops, &mut out), 1);
    assert!(
        std::str::from_utf8(&out)
            .unwrap()
            .contains("FRICO_INIT_ERROR=unexpected_gpu_or_kvm\n")
    );

    let extra = Scratch::new("extra");
    extra.populate_base();
    fs::create_dir_all(extra.path().join("run/gfx/home")).unwrap();
    fs::write(extra.path().join("run/gfx/home/sneaky"), b"x").unwrap();
    let mut ops = MockOps::default();
    let mut out = Vec::new();
    assert_eq!(run_init(&test_config(extra.path()), &mut ops, &mut out), 1);
    assert!(
        std::str::from_utf8(&out)
            .unwrap()
            .contains("FRICO_INIT_ERROR=private_runtime_permissions\n")
    );

    let x11 = Scratch::new("x11");
    let link = x11.path().join("x11-link");
    symlink(x11.path(), &link).unwrap();
    assert!(chmod_dir_nofollow(&link, X11_SOCKET_MODE).is_err());

    let swaps = Scratch::new("swaps");
    let bad_file = swaps.path().join("swaps");
    for bad in [
        &b""[..],
        b"Filename\tType\tSize\tUsed\tPriority",
        b"NotSwap\n",
        b"Filename\nsecond",
    ] {
        fs::write(&bad_file, bad).unwrap();
        assert_eq!(check_no_swap(&bad_file), Err("guest_swap"));
    }
    fs::write(&bad_file, vec![b'a'; MAX_TEXT_FILE_BYTES + 1]).unwrap();
    assert_eq!(check_no_swap(&bad_file), Err("guest_swap"));
    let swap_link = swaps.path().join("swaps-link");
    symlink(&bad_file, &swap_link).unwrap();
    assert_eq!(check_no_swap(&swap_link), Err("guest_swap"));

    for (pw, grp) in [
        (b"root:x:0:0:root:/run:/bin/sh\n".as_slice(), STOCK_GROUP),
        (
            b"fricogfx:x:12344:992:G:/run/gfx/home:/bin/sh\n".as_slice(),
            STOCK_GROUP,
        ),
        (
            b"fricogfx:x:12345:992:G:/h:/bin/sh\nfricogfx:x:12345:992:G:/h:/bin/sh\n".as_slice(),
            STOCK_GROUP,
        ),
        (STOCK_PASSWD, b"root:x:0:\nkvm:x:992:\n".as_slice()),
        (STOCK_PASSWD, b"root:x:0:\nkvm:x:991:fricogfx\n".as_slice()),
        (b"fricogfx:x:12345:992:G:/h:/bin/sh\0\n".as_slice(), STOCK_GROUP),
    ] {
        assert_eq!(parse_identity(pw, grp), Err("wrong_identity"));
    }
}

#[test]
fn live_udmabuf_refuses_missing_regular_symlink_and_fifo() {
    let scratch = Scratch::new("udmabuf");
    assert_eq!(
        prepare_udmabuf_live(&scratch.path().join("missing"), GUEST_GID, UDMABUF_MODE),
        Err(UdmabufError::Missing)
    );
    let regular = scratch.path().join("regular");
    fs::write(&regular, b"not a char dev").unwrap();
    assert_eq!(
        prepare_udmabuf_live(&regular, GUEST_GID, UDMABUF_MODE),
        Err(UdmabufError::Missing)
    );
    let link = scratch.path().join("link-null");
    symlink("/dev/null", &link).unwrap();
    assert_eq!(
        prepare_udmabuf_live(&link, GUEST_GID, UDMABUF_MODE),
        Err(UdmabufError::Missing)
    );
    let fifo = scratch.path().join("fifo");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_fifo is NUL-terminated.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(
        prepare_udmabuf_live(&fifo, GUEST_GID, UDMABUF_MODE),
        Err(UdmabufError::Missing)
    );
}

#[test]
fn netlink_wire_parsing_and_real_kernel_netlink() {
    let seq = 7;
    let pid = 4242;

    // DOWN loopback + NOARP link + NLMSG_DONE -> clean
    let mut down_link = [0u8; IFINFOMSG_LEN];
    down_link[8..12].copy_from_slice(&(libc::IFF_LOOPBACK as u32).to_ne_bytes());
    let mut good_links = nlmsg(RTM_NEWLINK, 2, seq, pid, &down_link);
    good_links.extend_from_slice(&nlmsg(3, 2, seq, pid, &0i32.to_ne_bytes()));
    assert_eq!(parse_link_datagram(&good_links, seq, pid), Ok(DumpState::Done));

    // Active UP link -> ActiveLink
    let mut up_link = [0u8; IFINFOMSG_LEN];
    up_link[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
    let bad_link = nlmsg(RTM_NEWLINK, 2, seq, pid, &up_link);
    assert_eq!(
        parse_link_datagram(&bad_link, seq, pid),
        Err(LinkCheckError::ActiveLink)
    );

    // Empty address dump (NLMSG_DONE only) -> clean
    let empty_addrs = nlmsg(3, 2, seq, pid, &0i32.to_ne_bytes());
    assert_eq!(
        parse_addr_datagram(&empty_addrs, seq, pid),
        Ok(DumpState::Done)
    );

    // IPv4 and IPv6 addresses -> ConfiguredIp
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let mut addr = [0u8; IFADDRMSG_LEN];
        addr[0] = family;
        let msg = nlmsg(RTM_NEWADDR, 2, seq, pid, &addr);
        assert_eq!(
            parse_addr_datagram(&msg, seq, pid),
            Err(AddrCheckError::ConfiguredIp)
        );
    }

    // Malformed cases: kernel error, wrong seq, wrong pid, truncated payload, trailing after DONE, wrong type
    let nl_err = nlmsg(2, 0, seq, pid, &(-libc::EPERM).to_ne_bytes());
    assert_eq!(parse_link_datagram(&nl_err, seq, pid), Err(LinkCheckError::Inspect));
    assert_eq!(parse_addr_datagram(&nl_err, seq, pid), Err(AddrCheckError::Inspect));
    let done_err = nlmsg(3, 2, seq, pid, &(-libc::EIO).to_ne_bytes());
    assert_eq!(parse_link_datagram(&done_err, seq, pid), Err(LinkCheckError::Inspect));
    let wrong_seq = nlmsg(3, 2, seq + 1, pid, &0i32.to_ne_bytes());
    assert_eq!(parse_link_datagram(&wrong_seq, seq, pid), Err(LinkCheckError::Inspect));
    let wrong_pid = nlmsg(3, 2, seq, pid + 1, &0i32.to_ne_bytes());
    assert_eq!(parse_addr_datagram(&wrong_pid, seq, pid), Err(AddrCheckError::Inspect));
    let short_link = nlmsg(RTM_NEWLINK, 2, seq, pid, &[0u8; 4]);
    assert_eq!(parse_link_datagram(&short_link, seq, pid), Err(LinkCheckError::Inspect));
    let mut trailing = nlmsg(3, 2, seq, pid, &0i32.to_ne_bytes());
    trailing.extend_from_slice(&[0u8; 4]);
    assert_eq!(parse_link_datagram(&trailing, seq, pid), Err(LinkCheckError::Inspect));
    assert_eq!(parse_link_datagram(&[], seq, pid), Err(LinkCheckError::Inspect));
    assert_eq!(
        parse_link_datagram(&nlmsg(RTM_NEWADDR, 2, seq, pid, &[0u8; IFADDRMSG_LEN]), seq, pid),
        Err(LinkCheckError::Inspect)
    );

    // Live Linux kernel NETLINK_ROUTE verification:
    // Inside a fresh kernel network namespace (`unshare -Un`, FRICO_INIT_EXPECT_ISOLATED_NET=1),
    // lo is DOWN with no IP (matching QEMU `-nic none`). On an ordinary host netns, lo is UP.
    if env::var_os("FRICO_INIT_EXPECT_ISOLATED_NET").is_some() {
        assert_eq!(net::inspect_links(), Ok(()));
        assert_eq!(net::inspect_addresses(), Ok(()));
    } else {
        assert_eq!(net::inspect_links(), Err(LinkCheckError::ActiveLink));
        assert_eq!(net::inspect_addresses(), Err(AddrCheckError::ConfiguredIp));
    }
}

fn fixture_cmd(mode: &str, dir: &Path) -> Command {
    let fixture = env::var_os("FRICO_GAMESCOPE_FIXTURE").expect("prebuilt inert lifecycle fixture");
    let mut cmd = if let Some(runner) = env::var_os("FRICO_GAMESCOPE_FIXTURE_RUNNER") {
        let mut cmd = Command::new(runner);
        cmd.arg(fixture);
        cmd
    } else {
        Command::new(fixture)
    };
    cmd.env_clear()
        .current_dir(dir)
        .args([Path::new(mode), dir])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.is_file() {
        assert!(Instant::now() < deadline, "fixture did not start: {path:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn read_pid(path: &Path) -> u32 {
    wait_for_file(path);
    fs::read_to_string(path).unwrap().parse().unwrap()
}

fn assert_reaped(pid: u32) {
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "descendant {pid} was not reaped"
    );
}

#[test]
fn supervises_real_child_lifecycle_and_reaps_orphans() {
    // SAFETY: enabling subreaper and SIGCHLD=SIG_DFL for this dedicated test process.
    assert_ne!(unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) }, libc::SIG_ERR);
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) }, 0);
    crate::process::handle_signals().unwrap();

    let scratch = Scratch::new("supervise");
    let grace = Duration::from_millis(250);

    // 1. Clean exit 0
    let ok_dir = scratch.path().join("helper");
    fs::create_dir(&ok_dir).unwrap();
    assert_eq!(
        supervise_child(&mut fixture_cmd("helper", &ok_dir), Duration::from_secs(5), grace, grace),
        0
    );

    // 2. Non-zero exit 42 propagates directly without adding FRICO_INIT_ERROR
    let early_dir = scratch.path().join("early");
    fs::create_dir(&early_dir).unwrap();
    assert_eq!(
        supervise_child(&mut fixture_cmd("early", &early_dir), Duration::from_secs(5), grace, grace),
        42
    );

    // 3. SIGTERM-ignoring child is forcefully killed at deadline + grace -> 137
    let ignore_dir = scratch.path().join("ignore");
    fs::create_dir(&ignore_dir).unwrap();
    assert_eq!(
        supervise_child(
            &mut fixture_cmd("ignore", &ignore_dir),
            Duration::from_millis(350),
            grace,
            grace,
        ),
        137
    );

    // 4. Escaped setsid() + SIG_IGN grandchild is reaped cleanly after child timeout
    let escape_dir = scratch.path().join("escape");
    fs::create_dir(&escape_dir).unwrap();
    let code = supervise_child(
        &mut fixture_cmd("escape", &escape_dir),
        Duration::from_millis(1200),
        grace,
        grace,
    );
    assert_ne!(code, 0);
    let client_pid = read_pid(&escape_dir.join("client.pid"));
    let server_pid = read_pid(&escape_dir.join("server.pid"));
    assert_reaped(client_pid);
    assert_reaped(server_pid);

    // 5. Missing executable returns 127 cleanly
    let mut missing = Command::new(scratch.path().join("does-not-exist"));
    assert_eq!(supervise_child(&mut missing, Duration::from_secs(2), grace, grace), 127);

    // 6. Real child failure receipt preserves single FRICO_GUEST_ERROR (no duplicate FRICO_INIT_ERROR)
    let guest_err = Scratch::new("guest-err");
    guest_err.populate_base();
    let mut ops = MockOps {
        child_code: 1,
        child_output: b"FRICO_GUEST_ERROR=udmabuf_open_as_test_user\n".to_vec(),
        ..Default::default()
    };
    let mut out = Vec::new();
    let rc = run_init(&test_config(guest_err.path()), &mut ops, &mut out);
    let text = std::str::from_utf8(&out).unwrap();
    assert_eq!(rc, 1);
    assert!(!text.contains("FRICO_INIT_ERROR="));
    assert!(text.contains("FRICO_GUEST_ERROR=udmabuf_open_as_test_user\n"));
    assert!(text.ends_with("FRICO_INIT_RESULT=1\nFRICO_SHUTDOWN=poweroff\n"));
    maybe_record_transcript("guest_error.console", &out);
}

#[test]
fn drop_privileges_validates_groups_and_refuses_unprivileged_host() {
    let groups = [GUEST_GID as libc::gid_t; MAX_GROUPS];
    assert_eq!(
        drop_privileges(GUEST_UID, GUEST_GID, &groups, 0)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EINVAL)
    );
    // On an unprivileged test host (euid != 0), setgroups/setresgid/setresuid fails cleanly.
    // SAFETY: geteuid takes no arguments.
    if unsafe { libc::geteuid() } != 0 {
        let err = drop_privileges(GUEST_UID, GUEST_GID, &groups, 1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }

    // verify_guest_run_binary refuses non-root / non-executable / symlink inputs on host.
    let scratch = Scratch::new("guest-run-check");
    let bin = scratch.path().join("guest-run");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&bin)
        .unwrap();
    assert!(verify_guest_run_binary(&bin).is_err());
    let link = scratch.path().join("guest-run-link");
    symlink(&bin, &link).unwrap();
    assert!(verify_guest_run_binary(&link).is_err());
}
