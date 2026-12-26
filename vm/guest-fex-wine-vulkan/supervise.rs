// SPDX-License-Identifier: MIT
//! PID 1 supervises fixed commands. Never block waiting for a descendant's pipe.
use super::{check, guard};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn fcntl(fd: i32, op: i32, ...) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}

const RAW: usize = 128 * 1024;
const TICK: Duration = Duration::from_millis(20);

pub fn cleanup() {
    // Only this disposable guest's PID 1 may terminate remaining workload processes.
    if std::process::id() != 1 {
        return;
    }
    use std::os::unix::fs::MetadataExt;
    for signal in [15, 9] {
        mark("cleanup", &format!("signal={signal}"));
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for e in entries.flatten() {
                if let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() {
                    if pid > 1 && e.metadata().is_ok_and(|m| m.uid() == 1000) {
                        // SAFETY: positive guest PID of a UID 1000 workload.
                        unsafe {
                            kill(pid, signal);
                        }
                    }
                }
            }
        }
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end {
            // SAFETY: guest PID 1, WNOHANG, no status pointer.
            match unsafe { waitpid(-1, std::ptr::null_mut(), 1) } {
                -1 => return,
                0 => thread::sleep(TICK),
                _ => (),
            }
        }
    }
    mark("cleanup", "reap deadline");
}

fn nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: Linux F_GETFL / F_SETFL and O_NONBLOCK on our own pipe.
    unsafe {
        let fd = pipe.as_raw_fd();
        let flags = fcntl(fd, 3);
        if flags < 0 || fcntl(fd, 4, flags | 0x800) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn elapsed_ms() -> u128 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis()
}

pub fn mark(phase: &str, event: &str) {
    println!("time: {} {phase} {event}", elapsed_ms());
}

// Wine 11.23 win32u/vulkan.c:641,3277 and d3dkmt.c:647. A Wine TID
// identifies the writer, not the caller of an untagged native loader message.
fn wine_warning(line: &str) -> Option<usize> {
    let msg = if line.starts_with("warn:") {
        line
    } else {
        let (tid, msg) = line.split_once(':')?;
        if !(4..=8).contains(&tid.len()) || !tid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        msg
    };
    if msg == "warn:d3dkmt:d3dkmt_init_vulkan Failed to create the vulkan instance" {
        return Some(2);
    }
    [
        "warn:vulkan:win32u_vkCreateInstance Failed to create vulkan instance, res ",
        "warn:vulkan:vulkan_instance_create Failed to create instance, res ",
    ]
    .iter()
    .position(|prefix| {
        msg.strip_prefix(prefix)
            .is_some_and(|n| n.len() <= 11 && n.parse::<i32>().is_ok_and(|v| v.to_string() == n))
    })
}

#[derive(Default)]
struct Diagnostics {
    entered: bool,
    raw: usize,
    lines: usize,
    shown: usize,
    omitted: usize,
    partial: Vec<u8>,
    previous: String,
    tail: String,
    heap_thread: String,
    recent: std::collections::VecDeque<String>,
    instance: bool,
    driver: bool,
    incompatible: bool,
    bridge: bool,
    loader: bool,
    ntdll: bool,
    milestones: Vec<&'static str>,
    missing_count: usize,
    last_missing_ms: u128,
    first_missing: Option<Instant>,
    samples: usize,
    warnings: [usize; 3],
}

impl Diagnostics {
    fn emit(&mut self, phase: &str, line: &str, limit: usize) -> bool {
        let text = format!("diag {phase}: #{} {line}", self.lines);
        if self.shown + text.len() + 2 > limit {
            return false;
        }
        self.shown += text.len() + 2;
        println!("{text}");
        true
    }
    fn line(&mut self, phase: &str, bytes: &[u8]) -> io::Result<()> {
        if matches!(phase, "render" | "missing-ICD") && bytes == guard::ENTER.as_bytes() {
            check(self.lines == 0 && !self.entered, "guard_order")?;
            self.entered = true;
        }
        if phase == "missing-bridge" {
            self.lines += 1;
            self.bridge = self.lines == 1 && bytes == guard::DENIED.as_bytes();
            if self.bridge {
                check(self.emit(phase, guard::DENIED, 1024), "guard_display")?;
            }
            return Ok(());
        }
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        let line = String::from_utf8_lossy(bytes);
        self.lines += 1;
        // Keep the first exact line per site in the timestamp stream, even
        // after ordinary display fills. Never feed warnings into the verdict.
        if phase == "missing-ICD"
            && let Some(site) = wine_warning(&line)
        {
            self.warnings[site] += 1;
            if self.warnings[site] == 1 {
                mark(phase, &format!("line={} wine {line}", self.lines));
            } else {
                self.omitted += 1;
            }
            self.previous.clear();
            return Ok(());
        }
        // Match on one complete original line, before sanitizing or shortening display.
        let missing_icd = !line.contains("warn:")
            && line
                .split_once(
                    "libvulkan_lvp.so: cannot open shared object file: No such file or directory",
                )
                .is_some_and(|(prefix, _)| {
                    prefix.is_empty() || prefix.ends_with(['/', ' ', ':', '\t'])
                });
        let missing_ntdll = line.contains(
            "/wine/x86_64-unix/ntdll.so: cannot open shared object file: No such file or directory",
        );
        // Count original, complete stderr records only. Context never re-enters this parser.
        let mut retain = false;
        if phase == "missing-ICD" {
            let lower = line.to_ascii_lowercase();
            let event = match line.as_ref() {
                "probe: load vulkan-1.dll" => "load",
                "probe: vkCreateInstance" => "create",
                "probe: instance VK_ERROR_INCOMPATIBLE_DRIVER" => "incompatible",
                "probe: instance failed" => "failed",
                "probe: enumerate" => "enumerate",
                _ if line.starts_with("probe: VkResult=") => "result",
                _ if missing_icd => "missing-library",
                _ if line.starts_with("[Vulkan Loader]") && lower.contains("found no drivers") => {
                    "no-drivers"
                }
                _ if ["exception", "unhandled page fault", "winedbg", ":err:seh:"]
                    .iter()
                    .any(|s| lower.contains(s)) =>
                {
                    "exception"
                }
                _ if ["dialog", "messagebox", "debugger"]
                    .iter()
                    .any(|s| lower.contains(s)) =>
                {
                    "dialog"
                }
                _ => "",
            };
            if missing_icd {
                self.missing_count += 1;
                self.last_missing_ms = elapsed_ms();
                self.first_missing.get_or_insert_with(Instant::now);
            }
            if !event.is_empty() && !self.milestones.contains(&event) {
                self.milestones.push(event);
                let origin = if phase != "missing-ICD" {
                    ""
                } else if line.starts_with("probe: ") {
                    "pe "
                } else if missing_icd || event == "no-drivers" {
                    "native-untagged "
                } else {
                    ""
                };
                mark(phase, &format!("line={} {origin}{event}", self.lines));
                retain = true;
            } else if missing_icd && self.missing_count <= 8 {
                mark(
                    phase,
                    &format!(
                        "line={} native-untagged missing-library n={}",
                        self.lines, self.missing_count
                    ),
                );
            }
        }
        let first = match phase {
            "missing-ICD" if line == "probe: vkCreateInstance" => {
                !std::mem::replace(&mut self.instance, true)
            }
            "missing-ICD" if self.instance && missing_icd => {
                !std::mem::replace(&mut self.driver, true)
            }
            "missing-ICD"
                if self.driver && line == "probe: instance VK_ERROR_INCOMPATIBLE_DRIVER" =>
            {
                !std::mem::replace(&mut self.incompatible, true)
            }
            "missing-ntdll" if line == "wine: could not load ntdll.so:" => {
                !std::mem::replace(&mut self.loader, true)
            }
            "missing-ntdll" if self.loader && missing_ntdll => {
                !std::mem::replace(&mut self.ntdll, true)
            }
            _ => false,
        };
        let clean: String = bytes
            .iter()
            .take(if first {
                2048
            } else if retain {
                640
            } else {
                384
            })
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let drain = phase.ends_with("-wait");
        if first {
            check(
                bytes.len() <= 2048
                    && bytes
                        .iter()
                        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t')),
                "cause_line",
            )?;
            if !self.previous.is_empty() {
                let context = std::mem::take(&mut self.previous);
                self.emit(phase, &format!("[context] {context}"), 6144);
            }
            check(self.emit(phase, &clean, 12000), "cause_display")?;
        } else if retain {
            if !self.emit(phase, &clean, if self.driver { 11600 } else { 9400 })
                || clean.len() != bytes.len()
            {
                self.omitted += 1;
            }
        } else {
            let heap = line.contains(":err:heap:");
            let next = !self.heap_thread.is_empty() && clean.starts_with(&self.heap_thread);
            let important = line.starts_with("probe:") || line.contains("ERROR:");
            let limit = if phase == "negative-wait" {
                1024
            } else if drain {
                2048
            } else if heap || next {
                5800
            } else if important {
                4400
            } else {
                3000
            };
            if next {
                self.heap_thread.clear();
            }
            if heap && let Some((id, _)) = clean.split_once(":err:heap:") {
                self.heap_thread = format!("{id}:");
                if let Some(context) = self
                    .recent
                    .iter()
                    .rev()
                    .find(|l| l.starts_with(&self.heap_thread))
                    .cloned()
                {
                    self.emit(phase, &format!("[context] {context}"), limit);
                }
            }
            if !self.emit(phase, &clean, limit) || clean.len() != bytes.len() {
                self.omitted += 1;
                self.tail = clean.clone();
            }
        }
        if clean.contains(":err:") {
            if self.recent.len() == 16 {
                self.recent.pop_front();
            }
            self.recent.push_back(clean.clone());
        }
        self.previous = clean;
        Ok(())
    }
    fn feed(&mut self, phase: &str, chunk: &[u8]) -> io::Result<()> {
        self.raw += chunk.len();
        let limit = if phase == "missing-ntdll" { 8192 } else { RAW };
        // Retain any decisive complete lines preceding an overflow, but never pass it.
        for &b in chunk
            .iter()
            .take(chunk.len().saturating_sub(self.raw.saturating_sub(limit)))
        {
            if b == b'\n' {
                let line = std::mem::take(&mut self.partial);
                self.line(phase, &line)?;
            } else {
                self.partial.push(b);
            }
        }
        if self.raw > limit && !phase.starts_with("missing-") && phase != "negative-wait" {
            self.omitted += 1;
            return Ok(());
        }
        check(self.raw <= limit, "stderr_overflow")
    }
    fn verdict(&self, phase: &str, code: Option<i32>, out: usize) -> bool {
        out == 0
            && self.raw <= RAW
            && self.partial.is_empty()
            && match phase {
                "missing-ntdll" => self.raw <= 8192 && self.ntdll && code == Some(1),
                "missing-ICD" => self.incompatible && code == Some(42),
                "missing-bridge" => {
                    self.bridge
                        && self.lines == 1
                        && self.raw == guard::DENIED.len() + 1
                        && code == Some(guard::REFUSED)
                }
                _ => false,
            }
    }
}

pub struct Task {
    child: Child,
    phase: &'static str,
    end: Instant,
    status: Option<ExitStatus>,
    pub output: Vec<u8>,
    max: usize,
    diag: Diagnostics,
    out_done: bool,
    err_done: bool,
}

impl Task {
    pub fn spawn(
        phase: &'static str,
        cmd: &mut Command,
        end: Instant,
        max: usize,
    ) -> io::Result<Self> {
        mark(phase, "spawning");
        check(Instant::now() < end, "spawn_deadline")?;
        let child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let task = Self {
            child,
            phase,
            end,
            status: None,
            output: Vec::new(),
            max,
            diag: Diagnostics::default(),
            out_done: false,
            err_done: false,
        };
        mark(phase, &format!("spawned pid={}", task.id()));
        nonblocking(task.child.stdout.as_ref().unwrap())?;
        nonblocking(task.child.stderr.as_ref().unwrap())?;
        check(Instant::now() < end, "spawn_deadline")?;
        Ok(task)
    }
    pub fn id(&self) -> u32 {
        self.child.id()
    }
    pub fn input(&mut self) -> std::process::ChildStdin {
        self.child.stdin.take().unwrap()
    }
    fn pump(&mut self) -> io::Result<()> {
        let mut buf = [0; 4096];
        for _ in 0..8 {
            match self.child.stderr.as_mut().unwrap().read(&mut buf) {
                Ok(0) => {
                    self.err_done = true;
                    break;
                }
                Ok(n) => self.diag.feed(self.phase, &buf[..n])?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        match self.child.stdout.as_mut().unwrap().read(&mut buf) {
            Ok(0) => self.out_done = true,
            Ok(n) => {
                self.output.extend_from_slice(&buf[..n]);
                check(self.output.len() <= self.max, "unexpected_stdout")?;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(e),
        }
        if self.status.is_none() {
            self.status = self.child.try_wait()?;
            if let Some(s) = self.status {
                mark(self.phase, &format!("exit {s}"));
            }
        }
        Ok(())
    }
    fn step(&mut self) -> io::Result<()> {
        self.pump()?;
        if self.phase == "missing-ICD"
            && self.status.is_none()
            && std::process::id() == 1
            && let Some(start) = self.diag.first_missing
            && let Some(delay) = [2, 30].get(self.diag.samples)
            && start.elapsed() >= Duration::from_secs(*delay)
            && Instant::now() < self.end
        {
            self.diag.samples += 1;
            let pid = self.id();
            let info = worker_state(pid).unwrap_or_else(|_| "unavailable".into());
            mark(self.phase, &format!("worker pid={pid} {info}"));
        }
        if Instant::now() >= self.end {
            mark(self.phase, "deadline");
        }
        check(Instant::now() < self.end, "child_deadline")
    }
    pub fn response(&mut self) -> io::Result<()> {
        while self.output.len() < self.max {
            self.step()?;
            check(self.status.is_none() && !self.out_done, "response")?;
            thread::sleep(TICK);
        }
        Ok(())
    }
    pub fn finish(
        &mut self,
        drain: Option<(&'static str, &mut Command)>,
    ) -> io::Result<ExitStatus> {
        while self.status.is_none() {
            self.step()?;
            thread::sleep(TICK);
        }
        let mut drain_raw = 0;
        if let Some((name, cmd)) = drain {
            let mut server = Self::spawn(
                name,
                cmd,
                self.end.min(Instant::now() + Duration::from_secs(45)),
                0,
            )?;
            while server.status.is_none() {
                self.step()?;
                server.step()?;
                thread::sleep(TICK);
            }
            check(server.status.unwrap().success(), "server_drain")?;
            server.close()?;
            if name == "negative-wait" {
                drain_raw = server.diag.raw;
            }
        }
        self.close()?;
        if matches!(self.phase, "render" | "missing-ICD") {
            check(self.diag.entered, "missing_guard_witness")?;
        }
        if self.phase.starts_with("missing-") {
            check(self.diag.raw + drain_raw <= RAW, "negative_stderr_overflow")?;
        }
        // No supervised child still outstanding. Reap adopted, exited children only.
        // SAFETY: WNOHANG with a null status pointer in guest PID 1.
        if std::process::id() == 1 {
            while unsafe { waitpid(-1, std::ptr::null_mut(), 1) } > 0 {}
        }
        Ok(self.status.unwrap())
    }
    fn close(&mut self) -> io::Result<()> {
        self.end = self.end.min(Instant::now() + Duration::from_secs(3));
        while !self.out_done || !self.err_done {
            self.step()?;
            thread::sleep(TICK);
        }
        check(Instant::now() < self.end, "stream_deadline")
    }
    pub fn refusal(&self) -> io::Result<()> {
        check(
            self.diag.verdict(
                self.phase,
                self.status.and_then(|s| s.code()),
                self.output.len(),
            ),
            self.phase,
        )
    }
}

// Only the unreaped direct child in the guest. No process enumeration.
fn worker_state(pid: u32) -> io::Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let read = |file: &str, limit| -> io::Result<String> {
        let mut text = String::new();
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x800)
            .open(format!("/proc/{pid}/{file}"))?
            .take(limit)
            .read_to_string(&mut text)?;
        Ok(text)
    };
    let status = read("status", 256)?;
    Ok(state_fields(&status, &read("wchan", 48)?))
}

fn state_fields(status: &str, wait: &str) -> String {
    let field = |s: &str| {
        s.trim()
            .chars()
            .take(32)
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._- ()".contains(c) {
                    c
                } else {
                    '?'
                }
            })
            .collect::<String>()
    };
    let get = |key: &str| {
        field(
            status
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or("?"),
        )
    };
    format!(
        "name={} parent={} state={} wait={}",
        get("Name:"),
        get("PPid:"),
        get("State:"),
        field(wait)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const ICD: &str = "missing-ICD";
    const HOST: &str = "missing-bridge";
    const GOOD:&[u8]=b"probe: vkCreateInstance\nERROR: libvulkan_lvp.so: cannot open shared object file: No such file or directory\nprobe: instance VK_ERROR_INCOMPATIBLE_DRIVER\n";
    const FAIL:&[u8]=b"E Failed to dlopen thunk library /usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so\n";

    #[test]
    fn warnings_only_for_icd_child() {
        use super::super::{SERVER, WINE, translated};
        let debug = |c: Command| {
            c.get_envs()
                .find(|(k, _)| *k == "WINEDEBUG")
                .unwrap()
                .1
                .unwrap()
                .to_owned()
        };
        for cmd in [translated(WINE), translated(SERVER), guard::workload(false)] {
            assert_eq!(debug(cmd), "-all,err+all");
        }
        assert_eq!(
            debug(guard::workload(true)),
            "-all,err+all,warn+vulkan,warn+d3dkmt"
        );
    }

    const WARNINGS: [&str; 3] = [
        "0094:warn:vulkan:win32u_vkCreateInstance Failed to create vulkan instance, res -9",
        "00ac:warn:vulkan:vulkan_instance_create Failed to create instance, res -9",
        "00ac:warn:d3dkmt:d3dkmt_init_vulkan Failed to create the vulkan instance",
    ];

    #[test]
    fn complete_warnings_never_substitute_for_a_probe_result() {
        let mut d = Diagnostics::default();
        d.feed(ICD,b"probe: vkCreateInstance\n[Vulkan Loader] ERROR: libvulkan_lvp.so: cannot open shared object file: No such file or directory\n[Vulkan Loader] ERROR | DRIVER: vkCreateInstance: Found no drivers!\n").unwrap();
        for (i, msg) in WARNINGS.iter().enumerate() {
            assert_eq!(wine_warning(&msg[5..]), Some(i));
            for part in msg.as_bytes().chunks(3) {
                d.feed(ICD, part).unwrap();
            }
            assert_eq!(d.warnings[i], 0);
            d.feed(ICD, b"\r\n").unwrap();
            d.feed(ICD, format!("{msg}\n").as_bytes()).unwrap();
            assert_eq!(d.warnings[i], 2);
        }
        for bad in [
            "warn:wrong:win32u_vkCreateInstance Failed to create vulkan instance, res -9",
            "0094:warn:vulkan:win32u_vkCreateInstance Failed to create vulkan instance, res -9x",
            "0094:warn:vulkan:win32u_vkCreateInstance Failed to create vulkan instance, res -\n9",
            "0094:warn:vulkan:probe: instance VK_ERROR_INCOMPATIBLE_DRIVER",
        ] {
            d.feed(ICD, format!("{bad}\n").as_bytes()).unwrap();
        }
        assert_eq!(d.warnings, [2, 2, 2]);
        assert_eq!(d.milestones, ["create", "missing-library", "no-drivers"]);
        assert!(!d.verdict(ICD, Some(42), 0));
        d.feed(ICD, b"probe: instance VK_ERROR_INCOMPATIBLE_DRIVER\n")
            .unwrap();
        assert!(d.verdict(ICD, Some(42), 0));
        assert!(!d.verdict(ICD, None, 0));
        let mut wrong = Diagnostics::default();
        wrong.feed(ICD,b"probe: vkCreateInstance\n0094:warn:vulkan:x libvulkan_lvp.so: cannot open shared object file: No such file or directory\nprobe: instance VK_ERROR_INCOMPATIBLE_DRIVER\n").unwrap();
        assert!(!wrong.verdict(ICD, Some(42), 0));
    }

    #[test]
    fn warning_flood_preserves_budget_and_cause() {
        let mut d = Diagnostics::default();
        let line = format!("{}\n", WARNINGS[0]);
        for _ in 0..1000 {
            d.feed(ICD, line.as_bytes()).unwrap();
        }
        assert_eq!(d.warnings, [1000, 0, 0]);
        assert_eq!(d.omitted, 999);
        let n = RAW - d.raw - GOOD.len();
        d.feed(ICD, &vec![b'\n'; n]).unwrap();
        d.feed(ICD, GOOD).unwrap();
        assert!(d.shown <= 12000 && d.verdict(ICD, Some(42), 0));
        assert!(d.feed(ICD, b"x").is_err());
        assert!(!d.verdict(ICD, Some(42), 0));
    }

    #[test]
    fn causal_records_are_distinct_from_context() {
        let mut d = Diagnostics::default();
        for _ in 0..250 {
            d.feed(ICD, b"ERROR: routine message\n").unwrap();
        }
        d.feed(ICD, b"probe: vkCreateInstance\n").unwrap();
        for _ in 0..20 {
            for chunk in b"ERROR: libvulkan_lvp.so: cannot open shared object file: No such file or directory\r\n".chunks(5) {
                d.feed(ICD,chunk).unwrap();
            }
        }
        assert_eq!(d.missing_count, 20);
        assert_eq!(d.lines, 271);
        let shown = d.shown;
        for msg in [
            "[Vulkan Loader] ERROR: vkCreateInstance: Found no drivers!",
            "wine: Unhandled page fault",
            "wine: dialog",
            "probe: instance failed",
        ] {
            d.feed(ICD, format!("{msg}\n").as_bytes()).unwrap();
        }
        assert_eq!(
            d.milestones,
            [
                "create",
                "missing-library",
                "no-drivers",
                "exception",
                "dialog",
                "failed"
            ]
        );
        assert!(d.shown > shown && d.shown <= 12000 && !d.verdict(ICD, Some(42), 0));
        let state = state_fields(
            "Name:\tworker\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1000\n",
            "futex_wait\n",
        );
        assert_eq!(
            state,
            "name=worker parent=1 state=S (sleeping) wait=futex_wait"
        );
    }

    #[test]
    fn raw_boundary_and_late_cause() {
        let mut d = Diagnostics::default();
        let mut noise = vec![b'x'; RAW - GOOD.len()];
        *noise.last_mut().unwrap() = b'\n';
        d.feed(ICD, &noise).unwrap();
        for chunk in GOOD.chunks(3) {
            d.feed(ICD, chunk).unwrap();
        }
        assert!(d.verdict(ICD, Some(42), 0) && d.shown <= 12000 && d.omitted > 0);
        assert!(!d.verdict(ICD, Some(44), 0) && !d.verdict(ICD, Some(42), 1));
        assert!(d.feed(ICD, b"x").is_err());
        assert!(!d.verdict(ICD, Some(42), 0));
    }

    #[test]
    fn no_partial_or_generic_failure() {
        let denied = format!("{}\n", guard::DENIED);
        for (phase, line, code) in [(ICD, GOOD, 42), (HOST, denied.as_bytes(), 43)] {
            let mut d = Diagnostics::default();
            d.feed(phase, &line[..line.len() - 1]).unwrap();
            assert!(!d.verdict(phase, Some(42), 0));
            d.feed(phase, b"\n").unwrap();
            assert!(d.verdict(phase, Some(code), 0));
            assert!(!d.verdict(phase, Some(code), 1));
            assert!(!d.verdict(phase, None, 0) && !d.verdict(phase, Some(0), 0));
        }
        for bad in [
            FAIL.to_vec(),
            denied.repeat(2).into_bytes(),
            format!("{}\n{denied}", guard::ENTER).into_bytes(),
            format!("{denied}garbage").into_bytes(),
        ] {
            let mut d = Diagnostics::default();
            d.feed(HOST, &bad).unwrap();
            assert!(!d.verdict(HOST, Some(43), 0));
        }
        for bad in [
            "Failed to dlopen thunk library\nlibvulkan-host.so\n",
            "Failed to dlopen thunk library unrelated-libvulkan-host.so\n",
            "dlopen failed\n",
        ] {
            let mut d = Diagnostics::default();
            d.feed(HOST, bad.as_bytes()).unwrap();
            assert!(!d.verdict(HOST, Some(1), 0));
        }
        for replacement in [
            "libvulkan_\nlvp.so",
            "otherlibvulkan_lvp.so",
            "unrelated.so",
        ] {
            let mut d = Diagnostics::default();
            d.feed(
                ICD,
                String::from_utf8_lossy(GOOD)
                    .replace("libvulkan_lvp.so", replacement)
                    .as_bytes(),
            )
            .unwrap();
            assert!(!d.verdict(ICD, Some(42), 0));
        }
    }

    #[test]
    fn controlled_child() {
        if std::env::var_os("WINVK_SLEEP").is_some() {
            thread::sleep(Duration::from_secs(4));
        }
    }
    fn fixture() -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.env_clear()
            .args(["--exact", "supervise::tests::controlled_child"]);
        c
    }
    #[test]
    fn bounded_child_and_drain() {
        let end = Instant::now() + Duration::from_secs(5);
        let mut child = Task::spawn("test", &mut fixture(), end, 4096).unwrap();
        assert!(child.finish(None).unwrap().success());
        let mut child = Task::spawn("test", &mut fixture(), end, 4096).unwrap();
        // An extra writer cannot force an indefinite wait for EOF.
        let (reader, _writer) = std::io::pipe().unwrap();
        nonblocking(&reader).unwrap();
        child.child.stderr = Some(std::process::ChildStderr::from(std::os::fd::OwnedFd::from(
            reader,
        )));
        child.end = Instant::now() + Duration::from_millis(300);
        assert!(child.finish(None).is_err());
        assert!(child.status.is_some());
        assert!(Task::spawn("test", &mut fixture(), Instant::now(), 0).is_err());
        let mut sleeper = Task::spawn(
            "test",
            fixture().env("WINVK_SLEEP", "1"),
            Instant::now() + Duration::from_millis(120),
            4096,
        )
        .unwrap();
        assert!(sleeper.finish(None).is_err());
        let pid = sleeper.id();
        drop(sleeper);
        // SAFETY: WNOHANG after the synthetic process was killed and reaped.
        assert_eq!(unsafe { waitpid(pid as i32, std::ptr::null_mut(), 1) }, -1);
    }

    #[test]
    fn restore_after_error() {
        let tmp = std::env::temp_dir().join(format!("held-{}", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        let path = tmp.join("file");
        let held = tmp.join("held");
        std::fs::write(&path, b"fixed").unwrap();
        let result = super::super::withheld(path.to_str().unwrap(), held.to_str().unwrap(), || {
            Err(io::Error::other("synthetic"))
        });
        assert!(result.is_err() && !held.exists() && std::fs::read(&path).unwrap() == b"fixed");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(tmp).unwrap();
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.child.kill();
            let end = Instant::now() + Duration::from_secs(2);
            while Instant::now() < end && matches!(self.child.try_wait(), Ok(None)) {
                thread::sleep(TICK);
            }
            mark(self.phase, &format!("cleanup {:?}", self.child.try_wait()));
        }
        let d = &mut self.diag;
        if self.phase == "missing-ICD" {
            let [create, internal, discovery] = d.warnings;
            mark(
                self.phase,
                &format!("wine totals win32u={create} internal={internal} d3dkmt={discovery}"),
            );
        }
        if d.missing_count > 0 {
            mark(
                self.phase,
                &format!(
                    "missing-library total={} last_guest_ms={}",
                    d.missing_count, d.last_missing_ms
                ),
            );
        }
        if !d.tail.is_empty() {
            let tail = std::mem::take(&mut d.tail);
            d.emit(
                self.phase,
                &format!("[tail replay] {tail}"),
                if self.phase == "negative-wait" {
                    1300
                } else if self.phase.starts_with("missing-") {
                    12000
                } else if self.phase.ends_with("-wait") {
                    2600
                } else {
                    12600
                },
            );
        }
        println!(
            "diag {}: raw={} lines={} displayed_bytes={} omitted_or_truncated={} partial={} stdout={} eof={}",
            self.phase,
            d.raw,
            d.lines,
            d.shown,
            d.omitted,
            d.partial.len(),
            self.output.len(),
            self.err_done && self.out_done
        );
    }
}
