// SPDX-License-Identifier: MIT

#[path = "fixture.rs"]
mod fixture;
#[path = "inputs.rs"]
mod inputs;
#[path = "score.rs"]
mod score;

use crate::protocol::{self as wire, Result, require};
use clap::Parser;
use inputs::{Elf, Pins};
use rustix::process::{Resource, Rlimit, setrlimit};
use serde_json::json;
use std::{
    ffi::{OsStr, OsString},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Seek, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const BUILD_LIMIT: u64 = 128 * 1024 * 1024;
const GUEST_TARGET: &str = "aarch64-unknown-linux-gnu";
const ZIG_TARGET: &str = "aarch64-linux-gnu.2.34";
const CONFIG_MARKER: &str = "Using VIO config /pico4-vio.json";
const HOST_LOADER: &str = "ld-linux-x86-64.so.2";
const QEMU: &str = "/usr/bin/qemu-aarch64";

#[derive(Parser)]
#[command(
    name = "vit-diagnostic",
    about = "Opt-in, offline ARM64 Basalt VIT software estimator diagnostic"
)]
struct Cli {
    #[arg(long)]
    base_root: PathBuf,
    #[arg(long)]
    target_stage: PathBuf,
    #[arg(long)]
    vit_header: PathBuf,
    #[arg(long)]
    work_dir: PathBuf,
    #[arg(long, help = "Verify pinned inputs without building or running")]
    verify_only: bool,
}

struct Work(Option<PathBuf>);

impl Work {
    fn create(parent: &Path) -> Result<Self> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = parent.join(format!("vit-diagnostic-{}-{now}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(Some(path)))
    }

    fn clean(&mut self) -> Result<()> {
        if let Some(path) = &self.0 {
            fs::remove_dir_all(path)?;
            self.0 = None;
        }
        Ok(())
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}

struct Completed {
    status: ExitStatus,
    output: Vec<u8>,
}

fn arguments(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn run_tool(
    work: &Path,
    program: &Path,
    args: &[OsString],
    seconds: u32,
    limit: u64,
    toolchain_home: Option<&Path>,
) -> Result<Completed> {
    let log = work.join("tool-output");
    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&log)?;
    // The open file stays readable only to this process and its producer.
    fs::remove_file(log)?;
    let mut command = Command::new("/usr/bin/timeout");
    command
        .current_dir(work)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("HOME", work)
        .env("TMPDIR", work)
        .env("XDG_CACHE_HOME", work.join("cache"))
        .env("XDG_CONFIG_HOME", work.join("config"))
        .env("XDG_DATA_HOME", work.join("data"))
        .env("ZIG_GLOBAL_CACHE_DIR", work.join("zig-global"))
        .env("ZIG_LOCAL_CACHE_DIR", work.join("zig-local"))
        .args(["--kill-after=5s", &format!("{seconds}s")])
        .arg(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out.try_clone()?);
    if let Some(home) = toolchain_home {
        // Locate the admin/user-installed toolchain, without using it for temporary writes.
        command
            .env("RUSTUP_HOME", home.join(".rustup"))
            .env("CARGO_HOME", home.join(".cargo"))
            .env("RUSTUP_AUTO_INSTALL", "0")
            .env("CARGO_NET_OFFLINE", "true")
            .env("SCCACHE_SERVER_PORT", "4226");
    }
    // SAFETY: Only async-signal-safe setrlimit operations execute in the forked
    // child before exec. GNU timeout owns the process group; bwrap additionally
    // kills its guest namespace on parent death.
    unsafe {
        command.pre_exec(move || {
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(0),
                    maximum: Some(0),
                },
            )?;
            setrlimit(
                Resource::Fsize,
                Rlimit {
                    current: Some(limit),
                    maximum: Some(limit),
                },
            )?;
            Ok(())
        });
    }
    let status = command.status()?;
    out.rewind()?;
    let mut output = Vec::new();
    out.take(score::REPORT_LIMIT as u64 + 1)
        .read_to_end(&mut output)?;
    Ok(Completed { status, output })
}

fn tool_ok(work: &Path, program: &str, args: &[OsString], seconds: u32) -> Result<String> {
    let outcome = run_tool(work, Path::new(program), args, seconds, BUILD_LIMIT, None)?;
    require(
        outcome.status.success() && outcome.output.len() <= score::REPORT_LIMIT,
        format!(
            "{program} failed or exceeded output bound ({})",
            outcome.status
        ),
    )?;
    Ok(String::from_utf8(outcome.output)?)
}

fn inspect_elf(work: &Path, path: &Path) -> Result<Elf> {
    let header = wire::read::<64>(&mut File::open(path)?)?;
    require(
        &header[..6] == b"\x7fELF\x02\x01" && header[18..20] == [0xb7, 0x00],
        "not ELF64 little-endian AArch64",
    )?;
    let args = [OsString::from("-lWd"), path.as_os_str().into()];
    Elf::parse(&tool_ok(work, "/usr/bin/readelf", &args, 15)?)
}

fn build_guest(work: &Path, pins: &Pins) -> Result<PathBuf> {
    fs::write(work.join("verify-vit-abi.c"), crate::abi::header_check())?;
    let abi_check = run_tool(
        work,
        Path::new("/usr/bin/zig"),
        &arguments(&[
            "cc",
            "-target",
            ZIG_TARGET,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            ".",
            "-c",
            "verify-vit-abi.c",
            "-o",
            "verify-vit-abi.o",
        ]),
        45,
        BUILD_LIMIT,
        None,
    )?;
    require(
        abi_check.status.success(),
        format!(
            "pinned VIT header failed the ARM64 ABI check ({}): {}",
            abi_check.status,
            String::from_utf8_lossy(&abi_check.output)
                .lines()
                .filter(|line| line.contains("error:"))
                .take(5)
                .collect::<Vec<_>>()
                .join("; ")
        ),
    )?;

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("missing host toolchain home")?;
    require(home.is_absolute(), "invalid host toolchain home")?;
    let sysroot = run_tool(
        work,
        Path::new("/usr/bin/rustc"),
        &arguments(&["+nightly", "--print", "sysroot"]),
        15,
        BUILD_LIMIT,
        Some(&home),
    )?;
    require(
        sysroot.status.success(),
        "installed nightly Rust toolchain is required",
    )?;
    let sysroot = PathBuf::from(String::from_utf8(sysroot.output)?.trim());
    let vendor = sysroot.join("lib/rustlib/src/rust/library/vendor");
    require(
        sysroot.is_absolute() && vendor.is_dir(),
        "nightly rust-src with vendored standard-library dependencies is required",
    )?;

    // The ARM64 entry point uses only std. Keep its build separate from the
    // workspace so it needs neither host-only dependencies nor a registry index.
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/vit-diagnostic.rs");
    let manifest = work.join("Cargo.toml");
    fs::write(
        &manifest,
        format!(
            "[package]\nname = \"vit-diagnostic\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\
             [[bin]]\nname = \"vit-diagnostic\"\npath = {}\n",
            serde_json::to_string(&source)?
        ),
    )?;
    let linker = work.join("zig-aarch64-linker");
    let mut script = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&linker)?;
    // Zig's linker rejects Rust's workaround for Cortex-A53 erratum 843419.
    // The guest is launched only with the Cortex-A76 CPU model.
    writeln!(
        script,
        "#!/bin/bash\n\
         args=()\n\
         for arg; do\n\
         [[ \"$arg\" == '-Wl,--fix-cortex-a53-843419' ]] || args+=(\"$arg\")\n\
         done\n\
         exec /usr/bin/zig cc -target {ZIG_TARGET} \"${{args[@]}}\""
    )?;
    script.set_permissions(fs::Permissions::from_mode(0o700))?;
    drop(script);
    let target = work.join("cargo-target");
    let linker = format!(
        "target.{GUEST_TARGET}.linker={}",
        serde_json::to_string(&linker)?
    );
    let vendor = format!(
        "source.rust-src.directory={}",
        serde_json::to_string(&vendor)?
    );
    let args = [
        OsStr::new("+nightly"),
        OsStr::new("build"),
        OsStr::new("--release"),
        OsStr::new("--offline"),
        OsStr::new("-Zbuild-std=std,panic_abort"),
        OsStr::new("--manifest-path"),
        manifest.as_os_str(),
        OsStr::new("--bin"),
        OsStr::new("vit-diagnostic"),
        OsStr::new("--target"),
        OsStr::new(GUEST_TARGET),
        OsStr::new("--target-dir"),
        target.as_os_str(),
        OsStr::new("-j"),
        OsStr::new("4"),
        OsStr::new("--config"),
        OsStr::new(&linker),
        OsStr::new("--config"),
        OsStr::new("source.crates-io.replace-with=\"rust-src\""),
        OsStr::new("--config"),
        OsStr::new(&vendor),
        OsStr::new("--config"),
        OsStr::new("target.aarch64-unknown-linux-gnu.rustflags=[\"-Zthreads=4\"]"),
    ]
    .map(OsStr::to_owned);
    let build = run_tool(
        work,
        Path::new("/usr/bin/cargo"),
        &args,
        240,
        BUILD_LIMIT,
        Some(&home),
    )?;
    if !build.status.success() {
        let tail = String::from_utf8_lossy(&build.output);
        let detail = tail
            .lines()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "offline ARM64 Rust build failed ({}):\n{detail}",
            build.status
        )
        .into());
    }
    let guest = target.join(GUEST_TARGET).join("release/vit-diagnostic");
    let elf = inspect_elf(work, &guest)?;
    require(
        elf.is_guest_probe(),
        "unexpected ARM64 Rust probe interpreter or runpath",
    )?;
    pins.probe_dependencies(&elf.needed)?;
    Ok(guest)
}

fn ldd_paths(
    text: &str,
    mut resolve: impl FnMut(&Path) -> Result<PathBuf>,
) -> Result<Vec<(PathBuf, String)>> {
    let mut paths = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with("linux-vdso.so.") {
            continue;
        }
        let (entry, address) = line
            .rsplit_once(" (")
            .ok_or("unexpected host QEMU linkage output")?;
        require(address.ends_with(')'), "malformed host QEMU linkage output")?;
        let (shown, filename) = entry.split_once(" => ").unwrap_or((entry, entry));
        require(
            Path::new(filename).is_absolute() && !filename.contains(char::is_whitespace),
            "noncanonical host QEMU dependency",
        )?;
        let name = Path::new(shown)
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or("missing QEMU library name")?;
        require(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+_-".contains(&b))
                && name != "."
                && name != ".."
                && !paths.iter().any(|(_, previous)| previous == name),
            "unexpected duplicate or invalid host QEMU library",
        )?;
        let path = resolve(Path::new(filename))?;
        require(
            path.starts_with("/usr/lib") || path.starts_with("/usr/lib64"),
            "host QEMU dependency outside system libraries",
        )?;
        paths.push((path, name.to_owned()));
    }
    require(
        paths.iter().any(|(_, name)| name == HOST_LOADER),
        "missing trusted host QEMU interpreter",
    )?;
    Ok(paths)
}

fn cpu_list() -> Result<String> {
    let status = fs::read_to_string("/proc/self/status")?;
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .ok_or("cannot determine current CPU affinity")?;
    let mut cpus = Vec::new();
    for segment in list.trim().split(',') {
        let (low, high) = segment.split_once('-').unwrap_or((segment, segment));
        let (low, high) = (low.parse::<u16>()?, high.parse::<u16>()?);
        require(low <= high, "invalid CPU affinity")?;
        for cpu in low..=high {
            cpus.push(cpu.to_string());
            if cpus.len() == 2 {
                return Ok(cpus.join(","));
            }
        }
    }
    require(!cpus.is_empty(), "empty CPU affinity")?;
    Ok(cpus.join(","))
}

fn bind(args: &mut Vec<OsString>, mode: &str, source: &Path, destination: &str) {
    args.extend([mode.into(), source.as_os_str().into(), destination.into()]);
}

fn sandbox(
    guest: &Path,
    probe: &Path,
    fixture: &Path,
    report: &Path,
    mode: &str,
    libs: &[(PathBuf, String)],
    cpus: &str,
) -> Vec<OsString> {
    let mut args = arguments(&[
        "-c",
        cpus,
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--cap-drop",
        "ALL",
        "--tmpfs",
        "/",
        "--dir",
        "/dev",
        "--dir",
        "/etc",
        "--dir",
        "/sys",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
    ]);
    bind(&mut args, "--ro-bind", &guest.join("usr"), "/usr");
    bind(
        &mut args,
        "--ro-bind",
        &guest.join("pico4-vio.json"),
        "/pico4-vio.json",
    );
    bind(&mut args, "--ro-bind", probe, "/probe");
    bind(&mut args, "--ro-bind", fixture, "/input.bin");
    bind(&mut args, "--bind", report, "/report");
    bind(
        &mut args,
        "--ro-bind",
        Path::new(QEMU),
        "/host-emu/qemu-aarch64",
    );
    for (path, name) in libs {
        bind(
            &mut args,
            "--ro-bind",
            path,
            &format!("/host-emu/lib/{name}"),
        );
    }
    args.extend(arguments(&[
        "--setenv",
        "PICO4_BASALT_VIO_CONFIG",
        "/pico4-vio.json",
        "--setenv",
        "HOME",
        "/tmp",
        "--chdir",
        "/",
        "/host-emu/lib/ld-linux-x86-64.so.2",
        "--library-path",
        "/host-emu/lib",
        "/host-emu/qemu-aarch64",
        "-cpu",
        "cortex-a76",
        "/probe",
        mode,
    ]));
    args
}

struct Sandbox<'a> {
    work: &'a Path,
    guest: &'a Path,
    probe: &'a Path,
    libs: Vec<(PathBuf, String)>,
    cpus: String,
}

impl Sandbox<'_> {
    fn run(&self, name: &str, fixture: &Path, frames: usize) -> Result<score::Evidence> {
        let report = self.work.join(format!("{name}.wire"));
        File::create_new(&report)?;
        let full = frames == wire::FRAMES;
        let args = sandbox(
            self.guest,
            self.probe,
            fixture,
            &report,
            if full { "score" } else { "lifecycle" },
            &self.libs,
            &self.cpus,
        );
        let outcome = run_tool(
            self.work,
            Path::new("/usr/bin/taskset"),
            &args,
            if full { 125 } else { 35 },
            score::REPORT_LIMIT as u64,
            None,
        )?;
        let mut data = Vec::new();
        File::open(report)?
            .take(score::REPORT_LIMIT as u64 + 1)
            .read_to_end(&mut data)?;
        if !outcome.status.success() {
            let text = String::from_utf8_lossy(&data);
            let event = text
                .lines()
                .find(|line| line.starts_with("FAIL "))
                .or_else(|| text.lines().rev().find(|line| line.starts_with("CALL ")))
                .unwrap_or("no VIT call reported");
            return Err(format!(
                "{name} ended with {}: {}",
                outcome.status,
                event.chars().take(160).collect::<String>()
            )
            .into());
        }
        require(
            outcome.output.len() <= score::REPORT_LIMIT
                && String::from_utf8_lossy(&outcome.output)
                    .lines()
                    .filter(|line| *line == CONFIG_MARKER)
                    .count()
                    == 1,
            format!("{name}: missing published-config load evidence or oversized diagnostics"),
        )?;
        score::parse_report(&data, frames).map_err(|error| format!("{name}: {error}").into())
    }
}

fn diagnostic(cli: &Cli, work: &Path) -> Result<bool> {
    let pins = Pins::load()?;
    let guest = pins.stage(&cli.base_root, &cli.target_stage, &cli.vit_header, work)?;
    pins.verify_closure(&guest, |path| inspect_elf(work, path))?;
    if cli.verify_only {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "passed": true, "guest_executed": false, "verified_base_elf_members": pins.base_count()
            }))?
        );
        return Ok(true);
    }
    let probe = build_guest(work, &pins)?;
    let discovered = tool_ok(work, "/usr/bin/ldd", &arguments(&[QEMU]), 15)?;
    let libs = ldd_paths(&discovered, |path| {
        let canonical = path.canonicalize()?;
        require(
            canonical.is_file(),
            "host QEMU dependency must be an individual regular file",
        )?;
        Ok(canonical)
    })?;
    let runner = Sandbox {
        work,
        guest: &guest,
        probe: &probe,
        libs,
        cpus: cpu_list()?,
    };
    let control = work.join("control.bin");
    fixture::generate(&control, fixture::Motion::YawOnly)?;
    let startup = runner.run("lifecycle", &control, wire::PREFLIGHT_FRAMES)?;
    let motion = work.join("motion.bin");
    fixture::generate(&motion, fixture::Motion::TranslateAndYaw)?;
    let imu = fixture::verify_pair(&motion, &control)?;
    let moving = runner.run("motion", &motion, wire::FRAMES)?;
    let stationary = runner.run("control", &control, wire::FRAMES)?;
    require(
        moving.l8 == startup.l8 && stationary.l8 == startup.l8,
        "inconsistent L8 capability results",
    )?;
    let report = score::report(
        score::score_run(&moving.poses, fixture::Motion::TranslateAndYaw)?,
        score::score_run(&stationary.poses, fixture::Motion::YawOnly)?,
        startup.l8,
        imu,
    );
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(report.passed)
}

pub fn main() -> Result<bool> {
    let mut cli = Cli::parse();
    cli.base_root = inputs::canonical(&cli.base_root)?;
    cli.target_stage = inputs::canonical(&cli.target_stage)?;
    cli.vit_header = inputs::canonical(&cli.vit_header)?;
    cli.work_dir = inputs::canonical(&cli.work_dir)?;
    inputs::validate_paths(
        &cli.base_root,
        &cli.target_stage,
        &cli.vit_header,
        &cli.work_dir,
    )?;
    let mut work = Work::create(&cli.work_dir)?;
    let outcome = diagnostic(
        &cli,
        work.0.as_deref().ok_or("missing private work directory")?,
    );
    work.clean()?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_dependencies_require_canonical_library_roots_and_recognize_merged_usr() {
        let text = "linux-vdso.so.1 (0x00)\nlibc.so.6 => /usr/lib/libc.so.6 (0x01)\n\
            /lib64/ld-linux-x86-64.so.2 => /usr/lib64/ld-linux-x86-64.so.2 (0x02)";
        let paths = ldd_paths(text, |path| Ok(path.to_path_buf())).unwrap();
        assert_eq!(
            paths[1],
            (
                PathBuf::from("/usr/lib64/ld-linux-x86-64.so.2"),
                HOST_LOADER.into()
            )
        );
        assert!(
            ldd_paths(text, |path| Ok(
                Path::new("/usr/lib").join(path.file_name().unwrap())
            ))
            .is_ok()
        );
        assert!(ldd_paths(text, |_| Ok(PathBuf::from("/opt/lib64/ld.so"))).is_err());
    }

    #[test]
    fn withholds_references_and_separates_report_channel() {
        let args = sandbox(
            Path::new("/guest"),
            Path::new("/work/probe"),
            Path::new("/work/input.bin"),
            Path::new("/work/out"),
            "score",
            &[],
            "0,1",
        );
        assert!(args.iter().any(|arg| arg == "--unshare-all"));
        assert!(
            !args
                .iter()
                .any(|arg| arg == "--dev" || arg == "--share-net")
        );
        assert!(
            !args
                .iter()
                .any(|arg| arg.to_string_lossy().contains(".ref"))
        );
        let writable: Vec<_> = args
            .windows(3)
            .filter(|window| window[0] == "--bind")
            .collect();
        assert_eq!(writable, &[arguments(&["--bind", "/work/out", "/report"])]);
    }
}
