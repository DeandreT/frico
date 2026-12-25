// SPDX-License-Identifier: MIT

use std::{
    collections::HashSet,
    fs::{self, DirBuilder, Permissions},
    io::{self, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt, chown},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use super::{
    ACTIVE_RUNTIME_PATH, CLIENT_BIN, CLIENT_CGROUP, CLIENT_UNIT, JSON_LIMIT, LLVM_SO, LVP_DIR,
    LVP_ICD, LVP_SO, MONADO_BIN, MONADO_CGROUP, MONADO_SHA, MONADO_SOCKET, MONADO_UNIT,
    OPENXR_LOADER_PATH, OPENXR_LOADER_SHA, OPENXR_MANIFEST_PATH, OPENXR_MANIFEST_SHA,
    OPENXR_MONADO_PATH, OPENXR_MONADO_SHA, POLICY, PREFIX, VULKAN_PATH, VULKAN_SHA, XR_DIR,
};
use crate::{
    BUSCTL, Check, INTERPRETER_CANONICAL, INTERPRETER_SHA, SYSTEMCTL, bounded_read, digest,
    file_digest,
    services::{
        parse::{parse_proc_status_uid_gid, parse_systemd_show_batch},
        run_bounded,
    },
    user_services::parse::{caps_unprivileged, variant_u32},
    verify_process_exe,
};

const BACKING: &str = "/run/frico-compose/backing";
const USER_UID: u32 = 1000;
const USER_RUNTIME: &str = "/run/user/1000";
const USER_BUS: &str = "unix:path=/run/user/1000/bus";
const LIBC_PATH: &str = "/usr/lib/libc.so.6";
const GFX_PREFIX: &str = "/run/frico-gfx/";
const SHOW_PROPS: &str = "--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,MainPID";
const TOOL_TIME: Duration = Duration::from_secs(10);
const MONADO_READY_TIME: Duration = Duration::from_secs(25);
const CLIENT_RUN_TIME: Duration = Duration::from_secs(65);
const CLIENT_SUBMIT_TIME: Duration = Duration::from_secs(55);
// Renderer waits 90s from writing `submitted`; keep a 15s safety margin under a
// single hard deadline covering pre-activation, audio ready, pw-dump/digests,
// live re-authentication, and atomic `resume` publication.
const BARRIER_RESUME_BUDGET: Duration = Duration::from_secs(75);
const BARRIER_PRE_RESUME_RESERVE: Duration = Duration::from_secs(15);
const BARRIER_AUDIO_READY_CAP: Duration = Duration::from_secs(55);
const CLIENT_RESUME_TIME: Duration = Duration::from_secs(45);
// Single overall deadline for Monado start + Phases A/B/C in combined mode.
const COMBINED_XR_AUDIO_BUDGET: Duration = Duration::from_secs(155);
const STOP_TIME: Duration = Duration::from_secs(10);
const POLL_FAST: Duration = Duration::from_millis(15);
const POLL_BARRIER: Duration = Duration::from_millis(100);
const STDERR_LIMIT: u64 = 4 * 1024 * 1024;
const MAPS_LIMIT: u64 = 2 * 1024 * 1024;
const ENVIRON_LIMIT: u64 = 32 * 1024;

const XR_SUBDIRS: [&str; 7] = [
    "monado-cache",
    "monado-config",
    "monado-data",
    "client-cache",
    "client-config",
    "client-data",
    "layers",
];

const XR_FILES: [&str; 8] = [
    "monado.log",
    "monado.err",
    "client.json",
    "client.stderr",
    "submitted",
    ".submitted.tmp",
    "resume",
    ".resume.tmp",
];

pub(crate) struct CombinedXrAudioOutcome {
    pub(crate) xr_report: Vec<u8>,
    pub(crate) audio_graph: crate::audio::routing::GraphEvidence,
    pub(crate) audio_receipts: Option<crate::audio::PositiveReceipts>,
}

fn absent(path: &str) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

fn absent_in_upper(abs_path: &str) -> bool {
    abs_path
        .strip_prefix('/')
        .is_some_and(|rel| absent(&format!("{BACKING}/ram/upper/{rel}")))
}

fn verify_xr_mount() -> Check {
    const FAIL: &str = "xr_mount";
    let path = std::ffi::CString::new(PREFIX).map_err(|_| FAIL)?;
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: statvfs initializes vfs on success.
    if unsafe { libc::statvfs(path.as_ptr(), vfs.as_mut_ptr()) } != 0 {
        return Err(FAIL);
    }
    // SAFETY: statvfs succeeded.
    let flags = unsafe { vfs.assume_init() }.f_flag;
    let has = |flag: libc::c_ulong| flags & flag != 0;
    if !has(libc::ST_RDONLY)
        || !has(libc::ST_NOSUID)
        || !has(libc::ST_NODEV)
        || has(libc::ST_NOEXEC)
    {
        return Err(FAIL);
    }
    Ok(())
}

fn expected_user_unit_entries(audio_negative: Option<bool>) -> &'static [&'static str] {
    match audio_negative {
        None => &[
            "default.target.wants",
            "frico-user-graphics.service",
            "frico-user-monado.service",
            "frico-user-probe.service",
            "frico-user-xr-client.service",
        ],
        Some(false) => &[
            "default.target.wants",
            "frico-user-audio.service",
            "frico-user-graphics.service",
            "frico-user-monado.service",
            "frico-user-probe.service",
            "frico-user-xr-client.service",
            "pipewire.service.wants",
            "sockets.target.wants",
        ],
        Some(true) => &[
            "default.target.wants",
            "frico-user-audio.service",
            "frico-user-graphics.service",
            "frico-user-monado.service",
            "frico-user-probe.service",
            "frico-user-xr-client.service",
            "sockets.target.wants",
            "wireplumber.service",
        ],
    }
}

fn verify_runtime_chain(audio_negative: Option<bool>) -> Check {
    const FAIL: &str = "xr_runtime_chain";
    verify_xr_mount()?;
    if fs::read_link(ACTIVE_RUNTIME_PATH).map_err(|_| FAIL)? != Path::new(OPENXR_MANIFEST_PATH)
        || !absent_in_upper(ACTIVE_RUNTIME_PATH)
    {
        return Err(FAIL);
    }
    let manifest_bytes = bounded_read(OPENXR_MANIFEST_PATH, 4096).map_err(|_| FAIL)?;
    if digest(&manifest_bytes) != OPENXR_MANIFEST_SHA || !absent_in_upper(OPENXR_MANIFEST_PATH) {
        return Err(FAIL);
    }
    let manifest_text = std::str::from_utf8(&manifest_bytes).map_err(|_| FAIL)?;
    if !manifest_text.contains("\"../../../lib/libopenxr_monado.so\"")
        || fs::canonicalize("/usr/share/openxr/1/../../../lib/libopenxr_monado.so")
            .map_err(|_| FAIL)?
            != Path::new(OPENXR_MONADO_PATH)
    {
        return Err(FAIL);
    }
    if fs::canonicalize("/usr/lib/libopenxr_loader.so.1").map_err(|_| FAIL)?
        != Path::new(OPENXR_LOADER_PATH)
    {
        return Err(FAIL);
    }
    for (path, sha, max_size) in [
        (INTERPRETER_CANONICAL, INTERPRETER_SHA, 8 * 1024 * 1024),
        (OPENXR_MONADO_PATH, OPENXR_MONADO_SHA, 8 * 1024 * 1024),
        (OPENXR_LOADER_PATH, OPENXR_LOADER_SHA, 8 * 1024 * 1024),
        (VULKAN_PATH, VULKAN_SHA, 8 * 1024 * 1024),
        (MONADO_BIN, MONADO_SHA, 8 * 1024 * 1024),
    ] {
        if !absent_in_upper(path) || file_digest(path, max_size).map_err(|_| FAIL)? != sha {
            return Err(FAIL);
        }
    }
    if !absent_in_upper(LIBC_PATH) {
        return Err(FAIL);
    }
    for forbidden in [
        "/run/frico-user/.config/openxr",
        "/etc/xdg/openxr",
        "/usr/lib/libvulkan_lvp.so",
        "/usr/share/vulkan/icd.d/lvp_icd.aarch64.json",
        MONADO_SOCKET,
    ] {
        if !absent(forbidden) {
            return Err(FAIL);
        }
    }
    let mut unit_entries = Vec::new();
    for entry in fs::read_dir("/run/systemd/user").map_err(|_| FAIL)? {
        let name = entry
            .map_err(|_| FAIL)?
            .file_name()
            .into_string()
            .map_err(|_| FAIL)?;
        unit_entries.push(name);
    }
    unit_entries.sort_unstable();
    let expected = expected_user_unit_entries(audio_negative);
    if unit_entries != expected {
        return Err(FAIL);
    }
    Ok(())
}

fn prepare_xr_dirs() -> Check<OwnedFd> {
    const FAIL: &str = "xr_runtime_dir";
    let make = |p: &Path| -> Check {
        DirBuilder::new()
            .mode(0o700)
            .create(p)
            .and_then(|()| fs::set_permissions(p, Permissions::from_mode(0o700)))
            .and_then(|()| chown(p, Some(USER_UID), Some(USER_UID)))
            .map_err(|_| FAIL)
    };
    let root = Path::new(XR_DIR);
    make(root)?;
    for sub in XR_SUBDIRS {
        make(&root.join(sub))?;
    }
    let dir_fd = crate::av::open_xr_barrier_dir(FAIL)?;
    for name in [
        crate::av::SUBMITTED_NAME,
        crate::av::SUBMITTED_TMP_NAME,
        crate::av::RESUME_NAME,
        crate::av::RESUME_TMP_NAME,
    ] {
        crate::av::require_absent_in_dir(dir_fd.as_raw_fd(), name, FAIL)?;
    }
    Ok(dir_fd)
}

fn cleanup_xr_dirs() {
    let _ = fs::remove_file(MONADO_SOCKET);
    let root = Path::new(XR_DIR);
    for file in XR_FILES {
        let _ = fs::remove_file(root.join(file));
    }
    for sub in XR_SUBDIRS {
        let _ = fs::remove_dir_all(root.join(sub));
    }
    let _ = fs::remove_dir(root);
}

fn user_systemctl(args: &[&str], fail: &'static str) -> Check<Vec<u8>> {
    let mut command = Command::new(SYSTEMCTL);
    command
        .uid(USER_UID)
        .gid(USER_UID)
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("XDG_RUNTIME_DIR", USER_RUNTIME)
        .env("DBUS_SESSION_BUS_ADDRESS", USER_BUS)
        .arg("--user")
        .args(args);
    let out = run_bounded(command, 16 * 1024, 4096, Instant::now() + TOOL_TIME, fail)?;
    (out.code == 0).then_some(out.stdout).ok_or(fail)
}

fn show_unit(unit: &str, fail: &'static str) -> Check<crate::services::parse::UnitProps> {
    let stdout = user_systemctl(&["--no-pager", "show", SHOW_PROPS, unit], fail)?;
    let units = parse_systemd_show_batch(&stdout, 1).ok_or(fail)?;
    units.into_iter().next().ok_or(fail)
}

fn cgroup_pids(cgroup: &str, fail: &'static str) -> Check<Vec<u32>> {
    let data = match bounded_read(&format!("/sys/fs/cgroup{cgroup}/cgroup.procs"), 1024) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(fail),
    };
    std::str::from_utf8(&data)
        .map_err(|_| fail)?
        .lines()
        .map(|value| value.parse().ok().filter(|&pid| pid > 1).ok_or(fail))
        .collect()
}

fn wait_cgroup_empty(cgroup: &str, fail: &'static str) -> Check {
    let deadline = Instant::now() + STOP_TIME;
    loop {
        if cgroup_pids(cgroup, fail)?.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail);
        }
        thread::sleep(POLL_FAST);
    }
}

fn verify_official_process(pid: u32, cgroup: &str, fail: &'static str) -> Check {
    let status = bounded_read(&format!("/proc/{pid}/status"), 8192).map_err(|_| fail)?;
    let observed_cg = bounded_read(&format!("/proc/{pid}/cgroup"), 4096).map_err(|_| fail)?;
    if parse_proc_status_uid_gid(&status) != Some((USER_UID, USER_UID))
        || !caps_unprivileged(&status, false)
        || !status
            .split(|&b| b == b'\n')
            .any(|line| line == b"NoNewPrivs:\t1")
        || observed_cg != format!("0::{cgroup}\n").as_bytes()
    {
        return Err(fail);
    }
    Ok(())
}

fn check_environ_bytes(raw: &[u8], required: &[&str], forbidden_prefixes: &[&str]) -> bool {
    let entries: Vec<&[u8]> = raw.split(|&b| b == 0).filter(|e| !e.is_empty()).collect();
    required
        .iter()
        .all(|want| entries.contains(&want.as_bytes()))
        && !entries.iter().any(|entry| {
            forbidden_prefixes
                .iter()
                .any(|bad| entry.starts_with(bad.as_bytes()))
        })
}

fn verify_environ(
    pid: u32,
    required: &[&str],
    forbidden_prefixes: &[&str],
    fail: &'static str,
) -> Check {
    let raw = bounded_read(&format!("/proc/{pid}/environ"), ENVIRON_LIMIT).map_err(|_| fail)?;
    check_environ_bytes(&raw, required, forbidden_prefixes)
        .then_some(())
        .ok_or(fail)
}

fn parse_exec_maps(text: &str) -> Result<HashSet<&str>, &'static str> {
    let mut paths = HashSet::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(perms) = fields.nth(1) else {
            continue;
        };
        let Some(path) = fields.nth(3) else {
            continue;
        };
        if path.starts_with(GFX_PREFIX) {
            return Err("xr_gfx_crossover");
        }
        if perms == "r-xp" && path.starts_with('/') && fields.next().is_none() {
            paths.insert(path);
        }
    }
    Ok(paths)
}

fn verify_proc_maps(pid: u32, required: &[&str], fail: &'static str) -> Check {
    let raw = bounded_read(&format!("/proc/{pid}/maps"), MAPS_LIMIT).map_err(|_| fail)?;
    let text = std::str::from_utf8(&raw).map_err(|_| fail)?;
    let mapped = parse_exec_maps(text)?;
    required
        .iter()
        .all(|path| mapped.contains(path))
        .then_some(())
        .ok_or(fail)
}

fn verify_client_ld_debug(text: &str, canonicalize: impl Fn(&Path) -> Option<PathBuf>) -> Check {
    const FAIL: &str = "xr_client_maps";
    let mut loaded = HashSet::new();
    for line in text.lines() {
        if line.contains(GFX_PREFIX) {
            return Err("xr_gfx_crossover");
        }
        let Some((_, raw)) = line.rsplit_once("calling init: ") else {
            continue;
        };
        let path = Path::new(raw.trim_ascii());
        if !path.is_absolute() {
            continue;
        }
        if let Some(canon) = canonicalize(path) {
            if canon.to_str().is_some_and(|s| s.starts_with(GFX_PREFIX)) {
                return Err("xr_gfx_crossover");
            }
            loaded.insert(canon);
        }
    }
    let required = [
        LIBC_PATH,
        OPENXR_LOADER_PATH,
        OPENXR_MONADO_PATH,
        VULKAN_PATH,
        LVP_SO,
        LLVM_SO,
    ];
    required
        .into_iter()
        .all(|path| loaded.contains(Path::new(path)))
        .then_some(())
        .ok_or(FAIL)
}

fn verify_monado_socket() -> Check {
    const FAIL: &str = "xr_monado_socket";
    let meta = fs::symlink_metadata(MONADO_SOCKET).map_err(|_| FAIL)?;
    if !meta.file_type().is_socket() || (meta.uid(), meta.gid()) != (USER_UID, USER_UID) {
        return Err(FAIL);
    }
    Ok(())
}

fn verify_monado_live(expected_pid: Option<u32>, check_vulkan_maps: bool) -> Check<u32> {
    const FAIL: &str = "xr_monado_identity";
    let show = show_unit(MONADO_UNIT, FAIL)?;
    if show.load != "loaded"
        || show.active != "active"
        || show.sub != "running"
        || show.result != "success"
    {
        return Err(FAIL);
    }
    let pid = show.main_pid.filter(|&p| p > 1).ok_or(FAIL)?;
    if expected_pid.is_some_and(|prev| prev != pid) {
        return Err(FAIL);
    }
    let procs = cgroup_pids(MONADO_CGROUP, FAIL)?;
    if !procs.contains(&pid) {
        return Err(FAIL);
    }
    verify_official_process(pid, MONADO_CGROUP, FAIL)?;
    verify_process_exe(pid, MONADO_BIN, MONADO_SHA, FAIL)?;
    verify_environ(
        pid,
        &[
            "SIMULATED_ENABLE=1",
            "XRT_COMPOSITOR_NULL=1",
            "XRT_NO_STDIN=1",
            "LP_NUM_THREADS=1",
            "VK_LOADER_LAYERS_DISABLE=~all~",
            &format!("LD_LIBRARY_PATH={LVP_DIR}"),
            &format!("VK_DRIVER_FILES={LVP_ICD}"),
        ],
        &["XR_RUNTIME_JSON=", "IPC_EXIT_ON_DISCONNECT="],
        FAIL,
    )?;
    if check_vulkan_maps {
        verify_proc_maps(
            pid,
            &[
                INTERPRETER_CANONICAL,
                LIBC_PATH,
                VULKAN_PATH,
                LVP_SO,
                LLVM_SO,
            ],
            "xr_monado_maps",
        )?;
    } else {
        verify_proc_maps(
            pid,
            &[INTERPRETER_CANONICAL, LIBC_PATH, VULKAN_PATH],
            "xr_monado_maps",
        )?;
    }
    verify_monado_socket()?;
    Ok(pid)
}

fn wait_monado_ready() -> Check<u32> {
    let deadline = Instant::now() + MONADO_READY_TIME;
    loop {
        let show = show_unit(MONADO_UNIT, "xr_monado_start")?;
        if show.active == "failed" {
            return Err("xr_monado_start");
        }
        if show.active == "active" && show.sub == "running" && verify_monado_socket().is_ok() {
            return verify_monado_live(None, false);
        }
        if Instant::now() >= deadline {
            return Err("xr_monado_timeout");
        }
        thread::sleep(POLL_FAST);
    }
}

fn run_client_and_verify() -> Check<Vec<u8>> {
    user_systemctl(&["start", "--no-block", CLIENT_UNIT], "xr_client_start")?;
    let client_meta = fs::symlink_metadata(CLIENT_BIN).map_err(|_| "xr_client_identity")?;
    let deadline = Instant::now() + CLIENT_RUN_TIME;
    let mut seen_client = false;
    let mut seen_base_loader = false;
    loop {
        if let Ok(procs) = cgroup_pids(CLIENT_CGROUP, "xr_client_identity") {
            for pid in procs {
                let Ok(exe) = fs::metadata(format!("/proc/{pid}/exe")) else {
                    continue;
                };
                if (exe.dev(), exe.ino()) != (client_meta.dev(), client_meta.ino()) {
                    continue;
                }
                if verify_official_process(pid, CLIENT_CGROUP, "xr_client_identity").is_ok()
                    && verify_environ(
                        pid,
                        &[
                            "LP_NUM_THREADS=1",
                            "VK_LOADER_LAYERS_DISABLE=~all~",
                            &format!("LD_LIBRARY_PATH={LVP_DIR}"),
                            &format!("VK_DRIVER_FILES={LVP_ICD}"),
                        ],
                        &["XR_RUNTIME_JSON="],
                        "xr_client_identity",
                    )
                    .is_ok()
                {
                    seen_client = true;
                    match verify_proc_maps(
                        pid,
                        &[INTERPRETER_CANONICAL, LIBC_PATH],
                        "xr_client_maps",
                    ) {
                        Ok(()) => seen_base_loader = true,
                        Err("xr_gfx_crossover") => return Err("xr_gfx_crossover"),
                        Err(_) => {}
                    }
                }
            }
        }
        let show = show_unit(CLIENT_UNIT, "xr_client_state")?;
        if show.load != "loaded" {
            return Err("xr_client_state");
        }
        if show.active == "failed" {
            return Err("xr_client_failed");
        }
        if show.active == "active" && show.sub == "exited" {
            if show.result != "success" || show.exit_status != Some(0) {
                return Err("xr_client_failed");
            }
            break;
        }
        if Instant::now() >= deadline {
            return Err("xr_client_timeout");
        }
        thread::sleep(POLL_FAST);
    }
    if !seen_client {
        return Err("xr_client_identity");
    }
    if !seen_base_loader {
        return Err("xr_client_maps");
    }
    read_client_outputs()
}

pub fn verify_no_failed_user_units() -> Check {
    const FAIL: &str = "xr_failed_units";
    let failed_list = user_systemctl(
        &["list-units", "--state=failed", "--no-legend", "--no-pager"],
        FAIL,
    )?;
    if !failed_list.iter().all(|b| b.is_ascii_whitespace()) {
        return Err(FAIL);
    }
    let mut cmd = Command::new(BUSCTL);
    cmd.uid(USER_UID)
        .gid(USER_UID)
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("XDG_RUNTIME_DIR", USER_RUNTIME)
        .env("DBUS_SESSION_BUS_ADDRESS", USER_BUS)
        .args([
            "--user",
            "--timeout=5s",
            "--auto-start=no",
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            "org.freedesktop.systemd1.Manager",
            "NFailedUnits",
        ]);
    let out = run_bounded(cmd, 4096, 0, Instant::now() + TOOL_TIME, FAIL)?;
    if out.code != 0 || variant_u32(&out.stdout) != Some(0) {
        return Err(FAIL);
    }
    Ok(())
}

fn matching_client_pids(client_meta: &fs::Metadata, fail: &'static str) -> Check<Vec<u32>> {
    let mut matched = Vec::new();
    for pid in cgroup_pids(CLIENT_CGROUP, fail)? {
        let Ok(exe) = fs::metadata(format!("/proc/{pid}/exe")) else {
            continue;
        };
        if (exe.dev(), exe.ino()) == (client_meta.dev(), client_meta.ino()) {
            matched.push(pid);
        }
    }
    Ok(matched)
}

fn verify_client_process(pid: u32) -> Check {
    verify_official_process(pid, CLIENT_CGROUP, "xr_client_identity")?;
    verify_environ(
        pid,
        &[
            "LP_NUM_THREADS=1",
            "VK_LOADER_LAYERS_DISABLE=~all~",
            &format!("LD_LIBRARY_PATH={LVP_DIR}"),
            &format!("VK_DRIVER_FILES={LVP_ICD}"),
        ],
        &["XR_RUNTIME_JSON="],
        "xr_client_identity",
    )?;
    verify_proc_maps(pid, &[INTERPRETER_CANONICAL, LIBC_PATH], "xr_client_maps")
}

fn verify_client_live_at_barrier(client_meta: &fs::Metadata, expected_pid: u32) -> Check {
    let show = show_unit(CLIENT_UNIT, "av_barrier_client")?;
    if show.load != "loaded" || show.active != "activating" || show.sub != "start" {
        return Err("av_barrier_client_exit");
    }
    let all_procs = cgroup_pids(CLIENT_CGROUP, "xr_client_identity")?;
    if all_procs.as_slice() != [expected_pid] {
        return Err("av_barrier_client_exit");
    }
    let exe =
        fs::metadata(format!("/proc/{expected_pid}/exe")).map_err(|_| "xr_client_identity")?;
    if (exe.dev(), exe.ino()) != (client_meta.dev(), client_meta.ino()) {
        return Err("xr_client_identity");
    }
    verify_client_process(expected_pid)
}

fn read_client_outputs() -> Check<Vec<u8>> {
    let stderr_bytes = bounded_read(&format!("{XR_DIR}/client.stderr"), STDERR_LIMIT)
        .map_err(|_| "xr_client_maps")?;
    let stderr_text = std::str::from_utf8(&stderr_bytes).map_err(|_| "xr_client_maps")?;
    verify_client_ld_debug(stderr_text, |p| fs::canonicalize(p).ok())?;
    let json =
        bounded_read(&format!("{XR_DIR}/client.json"), JSON_LIMIT).map_err(|_| "xr_client_json")?;
    if json.is_empty() || std::str::from_utf8(&json).is_err() {
        return Err("xr_client_json");
    }
    Ok(json)
}

fn run_client_with_audio_barrier(
    barrier_dir: &OwnedFd,
    overall_deadline: Instant,
    monado_pid: u32,
    audio_client_sha: &str,
    audio_negative: bool,
    verify_graphics_live: &mut impl FnMut() -> Check,
) -> Check<(Vec<u8>, crate::audio::routing::GraphEvidence)> {
    let dir_fd = barrier_dir.as_raw_fd();
    crate::av::require_absent_in_dir(dir_fd, crate::av::SUBMITTED_NAME, "av_barrier_submitted")?;
    crate::av::require_absent_in_dir(
        dir_fd,
        crate::av::SUBMITTED_TMP_NAME,
        "av_barrier_submitted",
    )?;
    crate::av::require_absent_in_dir(dir_fd, crate::av::RESUME_NAME, "av_barrier_bypass")?;
    crate::av::require_absent_in_dir(dir_fd, crate::av::RESUME_TMP_NAME, "av_barrier_bypass")?;

    user_systemctl(&["start", "--no-block", CLIENT_UNIT], "xr_client_start")?;
    let client_meta = fs::symlink_metadata(CLIENT_BIN).map_err(|_| "xr_client_identity")?;

    // Phase A: authenticate live client process and wait for atomic first-frame submission.
    let submit_deadline = (Instant::now() + CLIENT_SUBMIT_TIME).min(overall_deadline);
    let mut confirmed_pid: Option<u32> = None;
    let barrier_deadline = loop {
        crate::av::require_absent_in_dir(dir_fd, crate::av::RESUME_NAME, "av_barrier_bypass")?;
        crate::av::require_absent_in_dir(dir_fd, crate::av::RESUME_TMP_NAME, "av_barrier_bypass")?;
        if let Ok(procs) = matching_client_pids(&client_meta, "xr_client_identity") {
            if procs.len() > 1 {
                return Err("xr_client_identity");
            }
            if let [pid] = procs.as_slice() {
                if let Some(prev) = confirmed_pid {
                    if prev != *pid {
                        return Err("xr_client_identity");
                    }
                } else {
                    match verify_client_process(*pid) {
                        Ok(()) => confirmed_pid = Some(*pid),
                        Err("xr_gfx_crossover") => return Err("xr_gfx_crossover"),
                        Err(_) => {}
                    }
                }
            }
        }
        let show = show_unit(CLIENT_UNIT, "xr_client_state")?;
        if show.load != "loaded" {
            return Err("xr_client_state");
        }
        if show.active == "failed" {
            return Err("xr_client_failed");
        }
        if show.active == "active" && show.sub == "exited" {
            return Err("av_barrier_bypass");
        }
        if crate::av::check_marker_in_dir(
            dir_fd,
            crate::av::SUBMITTED_NAME,
            (USER_UID, USER_UID),
            0o600,
            crate::av::SUBMITTED_BYTES,
            false,
            "av_barrier_submitted",
        )? {
            let barrier_start = Instant::now();
            let barrier_deadline = (barrier_start + BARRIER_RESUME_BUDGET).min(overall_deadline);
            let live_dir = crate::av::open_xr_barrier_dir("av_barrier_submitted")?;
            crate::av::same_dir_fd(dir_fd, live_dir.as_raw_fd(), "av_barrier_submitted")?;
            crate::av::require_absent_in_dir(
                live_dir.as_raw_fd(),
                crate::av::SUBMITTED_TMP_NAME,
                "av_barrier_submitted",
            )?;
            crate::av::require_absent_in_dir(
                live_dir.as_raw_fd(),
                crate::av::RESUME_NAME,
                "av_barrier_bypass",
            )?;
            crate::av::require_absent_in_dir(
                live_dir.as_raw_fd(),
                crate::av::RESUME_TMP_NAME,
                "av_barrier_bypass",
            )?;
            let pid = confirmed_pid.ok_or("xr_client_identity")?;
            verify_client_live_at_barrier(&client_meta, pid)?;
            verify_monado_live(Some(monado_pid), true)?;
            verify_graphics_live()?;
            crate::audio::verify_pre_activation(
                audio_negative,
                "audio_pre_activation_after_submission",
            )?;
            break barrier_deadline;
        }
        if Instant::now() >= submit_deadline {
            return Err("av_barrier_timeout");
        }
        thread::sleep(POLL_FAST);
    };
    let client_pid = confirmed_pid.ok_or("xr_client_identity")?;

    // Phase B: release the audio window only after first stereo submission is authenticated,
    // then verify positive 4096-frame transfer (or negative withheld observation) while the
    // exact same client stays paused at frame 1, all under the single hard barrier_deadline.
    let audio_deadline = (Instant::now() + BARRIER_AUDIO_READY_CAP).min(
        barrier_deadline
            .checked_sub(BARRIER_PRE_RESUME_RESERVE)
            .unwrap_or(barrier_deadline),
    );
    if Instant::now() >= audio_deadline {
        return Err("av_barrier_timeout");
    }
    crate::audio::start_worker()?;
    loop {
        crate::av::require_absent_in_dir(dir_fd, crate::av::RESUME_NAME, "av_barrier_bypass")?;
        crate::av::require_absent_in_dir(dir_fd, crate::av::RESUME_TMP_NAME, "av_barrier_bypass")?;
        let procs = matching_client_pids(&client_meta, "av_barrier_client_exit")?;
        if procs.as_slice() != [client_pid] {
            return Err("av_barrier_client_exit");
        }
        if crate::audio::poll_ready(audio_negative)? {
            break;
        }
        if Instant::now() >= audio_deadline {
            return Err("audio_timeout");
        }
        thread::sleep(POLL_BARRIER);
    }

    // Re-authenticate verified barrier directory, exact same waiting client, clean
    // submitted state, absent resume/temps, live Monado, live Gamescope, and live
    // PipeWire/WirePlumber graph + verified audio window BEFORE atomic resume publish.
    if Instant::now() >= barrier_deadline {
        return Err("av_barrier_timeout");
    }
    let live_dir = crate::av::open_xr_barrier_dir("av_barrier_resume")?;
    crate::av::same_dir_fd(dir_fd, live_dir.as_raw_fd(), "av_barrier_resume")?;
    verify_client_live_at_barrier(&client_meta, client_pid)?;
    if !crate::av::check_marker_in_dir(
        live_dir.as_raw_fd(),
        crate::av::SUBMITTED_NAME,
        (USER_UID, USER_UID),
        0o600,
        crate::av::SUBMITTED_BYTES,
        false,
        "av_barrier_submitted",
    )? {
        return Err("av_barrier_submitted");
    }
    crate::av::require_absent_in_dir(
        live_dir.as_raw_fd(),
        crate::av::SUBMITTED_TMP_NAME,
        "av_barrier_submitted",
    )?;
    crate::av::require_absent_in_dir(
        live_dir.as_raw_fd(),
        crate::av::RESUME_NAME,
        "av_barrier_bypass",
    )?;
    crate::av::require_absent_in_dir(
        live_dir.as_raw_fd(),
        crate::av::RESUME_TMP_NAME,
        "av_barrier_bypass",
    )?;
    verify_monado_live(Some(monado_pid), true)?;
    verify_graphics_live()?;
    let (_mid_graph, audio_pids) =
        crate::audio::verify_barrier_window(audio_client_sha, audio_negative)?;
    if Instant::now() >= barrier_deadline {
        return Err("av_barrier_timeout");
    }

    // Phase C: atomically publish resume via dirfd/temp/fchmod/RENAME_NOREPLACE and
    // confirm frame-2 completion with the exact same live daemons and audio graph.
    crate::av::publish_root_marker_in_dir(
        live_dir.as_raw_fd(),
        crate::av::RESUME_TMP_NAME,
        crate::av::RESUME_NAME,
        crate::av::RESUME_BYTES,
        0o644,
        "av_barrier_resume",
    )?;
    let resume_deadline = (Instant::now() + CLIENT_RESUME_TIME).min(overall_deadline);
    loop {
        let show = show_unit(CLIENT_UNIT, "xr_client_state")?;
        if show.load != "loaded" {
            return Err("xr_client_state");
        }
        if show.active == "failed" {
            return Err("xr_client_failed");
        }
        if show.active == "active" && show.sub == "exited" {
            if show.result != "success" || show.exit_status != Some(0) {
                return Err("xr_client_failed");
            }
            break;
        }
        if Instant::now() >= resume_deadline {
            return Err("xr_client_timeout");
        }
        thread::sleep(POLL_FAST);
    }

    let client_json = read_client_outputs()?;
    verify_monado_live(Some(monado_pid), true)?;
    verify_graphics_live()?;
    let final_graph =
        crate::audio::verify_live_pids_and_graph(audio_client_sha, audio_negative, audio_pids)?;
    Ok((client_json, final_graph))
}

/// Run the integrated Monado + OpenXR stereo-frame proof while Gamescope is live.
pub fn run(mut verify_graphics_live: impl FnMut() -> Check) -> Check<Vec<u8>> {
    verify_runtime_chain(None)?;
    let _barrier_dir = prepare_xr_dirs()?;
    let flow = (|| {
        user_systemctl(&["start", MONADO_UNIT], "xr_monado_start")?;
        let monado_pid = wait_monado_ready()?;
        verify_graphics_live()?;
        let client_json = run_client_and_verify()?;
        // Verify Monado remained running (same PID) with pinned Vulkan/Lavapipe maps
        // and Gamescope stack/socket stayed live after the XR client exited.
        verify_monado_live(Some(monado_pid), true)?;
        verify_graphics_live()?;
        Ok(client_json)
    })();
    let client_stopped = user_systemctl(&["stop", CLIENT_UNIT], "xr_teardown")
        .and_then(|_| wait_cgroup_empty(CLIENT_CGROUP, "xr_teardown"));
    let monado_stopped = user_systemctl(&["stop", MONADO_UNIT], "xr_teardown")
        .and_then(|_| wait_cgroup_empty(MONADO_CGROUP, "xr_teardown"));
    let client_json = flow?;
    client_stopped?;
    monado_stopped?;
    verify_graphics_live()?;
    cleanup_xr_dirs();
    Ok(client_json)
}

/// Run integrated Monado + OpenXR + PipeWire/WirePlumber barrier overlap while Gamescope is live.
pub(crate) fn run_with_audio(
    audio_client_sha: &str,
    audio_negative: bool,
    mut verify_graphics_live: impl FnMut() -> Check,
) -> Check<CombinedXrAudioOutcome> {
    verify_runtime_chain(Some(audio_negative))?;
    let barrier_dir = prepare_xr_dirs()?;
    let overall_deadline = Instant::now() + COMBINED_XR_AUDIO_BUDGET;
    let flow = (|| {
        user_systemctl(&["start", MONADO_UNIT], "xr_monado_start")?;
        let monado_pid = wait_monado_ready()?;
        verify_graphics_live()?;
        crate::audio::verify_pre_activation(audio_negative, "audio_pre_activation_after_monado")?;
        let (xr_report, audio_graph) = run_client_with_audio_barrier(
            &barrier_dir,
            overall_deadline,
            monado_pid,
            audio_client_sha,
            audio_negative,
            &mut verify_graphics_live,
        )?;
        let audio_receipts = crate::audio::finish_worker_and_receipts(audio_negative)?;
        Ok(CombinedXrAudioOutcome {
            xr_report,
            audio_graph,
            audio_receipts,
        })
    })();
    drop(barrier_dir);
    let client_stopped = user_systemctl(&["stop", CLIENT_UNIT], "xr_teardown")
        .and_then(|_| wait_cgroup_empty(CLIENT_CGROUP, "xr_teardown"));
    let monado_stopped = user_systemctl(&["stop", MONADO_UNIT], "xr_teardown")
        .and_then(|_| wait_cgroup_empty(MONADO_CGROUP, "xr_teardown"));
    let audio_stopped = crate::audio::teardown_units(audio_negative, false);
    cleanup_xr_dirs();
    let outcome = flow?;
    client_stopped?;
    monado_stopped?;
    audio_stopped?;
    verify_graphics_live()?;
    Ok(outcome)
}

pub fn emit_packet(
    out: &mut impl Write,
    nonce: &str,
    context: &str,
    manifest: &str,
    report_json: &[u8],
) -> Check {
    const FAIL: &str = "xr_console";
    writeln!(out, "FRICO_USER_XR {nonce} {POLICY} {context} {manifest}").map_err(|_| FAIL)?;
    writeln!(
        out,
        "FRICO_USER_XR_REPORT {} {}",
        report_json.len(),
        digest(report_json)
    )
    .map_err(|_| FAIL)?;
    let mut line = [0u8; 129];
    const HEX: &[u8] = b"0123456789abcdef";
    for row in report_json.chunks(64) {
        for (pair, value) in line.as_chunks_mut::<2>().0.iter_mut().zip(row) {
            *pair = [HEX[usize::from(value >> 4)], HEX[usize::from(value & 15)]];
        }
        line[row.len() * 2] = b'\n';
        out.write_all(&line[..=row.len() * 2]).map_err(|_| FAIL)?;
    }
    writeln!(out, "FRICO_USER_XR_END").map_err(|_| FAIL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_parser_accepts_pinned_xr_paths_and_refuses_gamescope_crossover() {
        let good = concat!(
            "1000-2000 r-xp 0000 00:1a 10 /usr/lib/ld-linux-aarch64.so.1\n",
            "2000-3000 r-xp 0000 00:1a 11 /usr/lib/libc.so.6\n",
            "3000-4000 r-xp 0000 00:1a 12 /usr/lib/libvulkan.so.1.4.328\n",
            "4000-5000 r-xp 0000 00:1b 13 /run/frico-xr/lvp/libvulkan_lvp.so\n",
            "5000-6000 r-xp 0000 00:1b 14 /run/frico-xr/lvp/libLLVM.so.21.1\n",
        );
        let parsed = parse_exec_maps(good).unwrap();
        assert!(parsed.contains(LVP_SO));
        assert!(parsed.contains(LLVM_SO));
        let leaked =
            format!("{good}6000-7000 r--p 0000 00:1c 15 /run/frico-gfx/usr/lib/libc.so.6\n");
        assert_eq!(parse_exec_maps(&leaked), Err("xr_gfx_crossover"));
    }

    #[test]
    fn ld_debug_parser_requires_all_pinned_libraries_and_forbids_gfx_crossover() {
        let sample = format!(
            "1: calling init: {LIBC_PATH}\n\
             1: calling init: {OPENXR_LOADER_PATH}\n\
             1: calling init: {OPENXR_MONADO_PATH}\n\
             1: calling init: {VULKAN_PATH}\n\
             1: calling init: {LVP_SO}\n\
             1: calling init: {LLVM_SO}\n"
        );
        assert_eq!(
            verify_client_ld_debug(&sample, |p| Some(p.to_path_buf())),
            Ok(())
        );
        assert_eq!(
            verify_client_ld_debug(&sample.replace(OPENXR_MONADO_PATH, "/tmp/fake.so"), |p| {
                Some(p.to_path_buf())
            }),
            Err("xr_client_maps")
        );
        let crossover =
            format!("{sample}1: file=libc.so.6 from /run/frico-gfx/usr/lib/libc.so.6\n");
        assert_eq!(
            verify_client_ld_debug(&crossover, |p| Some(p.to_path_buf())),
            Err("xr_gfx_crossover")
        );
    }

    #[test]
    fn environ_check_rejects_runtime_override_and_disconnect_exit() {
        let good = b"SIMULATED_ENABLE=1\0XRT_COMPOSITOR_NULL=1\0LP_NUM_THREADS=1\0";
        assert!(check_environ_bytes(
            good,
            &["SIMULATED_ENABLE=1", "XRT_COMPOSITOR_NULL=1"],
            &["XR_RUNTIME_JSON=", "IPC_EXIT_ON_DISCONNECT="],
        ));
        let override_rt = b"SIMULATED_ENABLE=1\0XR_RUNTIME_JSON=/tmp/fake.json\0";
        assert!(!check_environ_bytes(
            override_rt,
            &["SIMULATED_ENABLE=1"],
            &["XR_RUNTIME_JSON="],
        ));
        let disconnect = b"SIMULATED_ENABLE=1\0IPC_EXIT_ON_DISCONNECT=1\0";
        assert!(!check_environ_bytes(
            disconnect,
            &["SIMULATED_ENABLE=1"],
            &["IPC_EXIT_ON_DISCONNECT="],
        ));
    }

    #[test]
    fn expected_user_units_distinguish_standalone_routed_and_withheld_modes() {
        let standalone = expected_user_unit_entries(None);
        let routed = expected_user_unit_entries(Some(false));
        let withheld = expected_user_unit_entries(Some(true));

        assert!(!standalone.contains(&"frico-user-audio.service"));
        assert!(!standalone.contains(&"sockets.target.wants"));
        assert!(routed.contains(&"frico-user-audio.service"));
        assert!(routed.contains(&"pipewire.service.wants"));
        assert!(routed.contains(&"sockets.target.wants"));
        assert!(!routed.contains(&"wireplumber.service"));

        assert!(withheld.contains(&"frico-user-audio.service"));
        assert!(withheld.contains(&"sockets.target.wants"));
        assert!(withheld.contains(&"wireplumber.service"));
        assert!(!withheld.contains(&"pipewire.service.wants"));

        for entries in [standalone, routed, withheld] {
            let mut sorted = entries.to_vec();
            sorted.sort_unstable();
            assert_eq!(entries, sorted.as_slice());
        }
    }

    #[test]
    fn combined_phase_and_unit_timers_are_mutually_coherent_under_360s_ceiling() {
        const RENDERER_BARRIER_WAIT_SECS: u64 = 90;
        const HOST_BOOT_CEILING_SECS: u64 = 360;
        const AUDIO_UNIT_MAX_SECS: u64 = 155;
        const CLIENT_UNIT_START_SECS: u64 = 175;
        const MONADO_UNIT_MAX_SECS: u64 = 190;
        const GFX_READY_SECS: u64 = 125;
        let gfx_post_wait = crate::graphics::XR_AUDIO_POST_REPAINT_WAIT.as_secs();
        const GFX_UNIT_MAX_SECS: u64 = 330;
        const WITNESS_UNIT_START_SECS: u64 = 340;

        let barrier_resume = BARRIER_RESUME_BUDGET.as_secs();
        let pre_reserve = BARRIER_PRE_RESUME_RESERVE.as_secs();
        let audio_ready_cap = BARRIER_AUDIO_READY_CAP.as_secs();
        let worker_ready = crate::audio::WORKER_READY_TIME_COMBINED.as_secs();
        let worker_hold = crate::audio::WORKER_HOLD_STOP_TIME_COMBINED.as_secs();
        let submit = CLIENT_SUBMIT_TIME.as_secs();
        let resume = CLIENT_RESUME_TIME.as_secs();
        let overall = COMBINED_XR_AUDIO_BUDGET.as_secs();

        // Phase B finishes with strict margin below renderer's 90s barrier wait.
        assert!(barrier_resume + 15 <= RENDERER_BARRIER_WAIT_SECS);
        // Audio worker classifies its own errors before witness audio_deadline fires,
        // and leaves full pre-resume reserve for live verification + pw-dump + atomic resume.
        assert!(worker_ready < audio_ready_cap);
        assert!(audio_ready_cap + pre_reserve <= barrier_resume);
        // Audio worker hold covers remaining Phase B verification + Phase C + final pw-dump/stop.
        assert!(worker_hold >= pre_reserve + resume + 15);
        // Audio unit ceiling covers ready + hold + client terminate grace.
        assert!(worker_ready + worker_hold + 10 < AUDIO_UNIT_MAX_SECS);
        // Client unit ceiling covers both overall nested budget and sum of phases.
        assert!(submit + barrier_resume + resume <= CLIENT_UNIT_START_SECS);
        assert!(overall < CLIENT_UNIT_START_SECS);
        // Monado and graphics post-repaint waits cover overall budget + audio finish + teardown.
        assert!(overall + 20 + STOP_TIME.as_secs() <= MONADO_UNIT_MAX_SECS);
        assert!(overall + 20 + 15 < gfx_post_wait);
        assert!(GFX_READY_SECS + gfx_post_wait + 8 < GFX_UNIT_MAX_SECS);
        // Witness unit ceiling covers prechecks + graphics ready + nested run + teardown under 360s.
        assert!(5 + GFX_READY_SECS + overall + 20 + 25 < WITNESS_UNIT_START_SECS);
        const {
            assert!(WITNESS_UNIT_START_SECS + 20 <= HOST_BOOT_CEILING_SECS);
        }
    }
}
