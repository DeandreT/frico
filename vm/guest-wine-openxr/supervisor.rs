// SPDX-License-Identifier: MIT
use std::{
    fs, io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        process::ExitStatusExt,
    },
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};
const SERVICE: &str = "/usr/bin/monado-service";
const FEX: &str = "/usr/bin/FEX";
const SOCKET: &str = "/run/gfx/runtime/monado_comp_ipc";
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

fn command(exe: &str) -> Command {
    let mut c = Command::new(exe);
    c.env_clear()
        .current_dir("/")
        .env("HOME", "/run/gfx/home")
        .env("PATH", "/usr/bin")
        .env("USER", "fricogfx")
        .env("XDG_RUNTIME_DIR", "/run/gfx/runtime")
        .env("XDG_CACHE_HOME", "/run/gfx/xdg-cache")
        .env(
            "VK_DRIVER_FILES",
            "/usr/share/vulkan/icd.d/lvp_icd.aarch64.json",
        )
        .env("LP_NUM_THREADS", "1")
        .env("MESA_SHADER_CACHE_DISABLE", "true");
    c
}
fn wine(binary: &str) -> Command {
    let mut c = command(FEX);
    c.arg(binary)
        .env("FEX_ROOTFS", "/rootfs")
        .env(
            "FEX_THUNKHOSTLIBS",
            "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks",
        )
        .env(
            "FEX_APP_CONFIG_LOCATION",
            "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/",
        )
        .env("WINEPREFIX", "/run/gfx/home/prefix")
        .env("FONTCONFIG_FILE", "/etc/fonts/wine-desktop.conf")
        .env("WINEDLLOVERRIDES", "mscoree,mshtml=")
        .env("WINEDEBUG", "-all");
    c
}
fn until(seconds: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !f() {
        assert!(Instant::now() < end, "deadline");
        thread::sleep(Duration::from_millis(50));
    }
}
fn finish(mut child: Child) {
    until(45, || child.try_wait().unwrap().is_some());
    assert!(child.wait().unwrap().success());
}
fn mappings(pid: u32, paths: &[&str]) -> String {
    let root = format!("/proc/{pid}");
    let m = fs::metadata(&root).unwrap();
    assert_eq!((m.uid(), m.gid()), (12345, 992));
    let data = fs::read_to_string(format!("{root}/maps")).unwrap();
    assert!(data.len() < 2 << 20);
    for path in paths {
        assert!(
            data.lines()
                .any(|l| l.split_whitespace().nth(5) == Some(path)),
            "missing {path}"
        );
    }
    data
}
fn shared(maps: &str) -> impl Iterator<Item = (&str, &str)> {
    maps.lines().filter_map(|l| {
        let mut f = l.split_whitespace();
        if !f.nth(1)?.ends_with('s') || f.next()? != "00000000" {
            return None;
        }
        let dev = f.next()?;
        let inode = f.next()?;
        (inode != "0" && f.next()? == "/dev/shm/monado_shm").then_some((dev, inode))
    })
}
fn main() -> io::Result<()> {
    let m = fs::metadata("/proc/self")?;
    assert_eq!((m.uid(), m.gid()), (12345, 992));
    assert!(fs::read_to_string("/proc/self/status")?
        .lines()
        .any(|l| l == "CapEff:\t0000000000000000"));
    assert!(!Path::new(SOCKET).try_exists()?);
    let mut absent = wine("/usr/bin/wine")
        .args(["/winxr.exe", "absent"])
        .spawn()?;
    until(360, || absent.try_wait().unwrap().is_some());
    assert_eq!(absent.wait()?.code(), Some(42));
    assert!(!Path::new(SOCKET).try_exists()? && !Path::new("/run/gfx/located").try_exists()?);
    println!("WINXR absent XR_ERROR_RUNTIME_FAILURE");
    let mut service = command(SERVICE)
        .env("SIMULATED_ENABLE", "1")
        .env("XRT_COMPOSITOR_NULL", "1")
        .env("XRT_NO_STDIN", "1")
        .spawn()?;
    until(60, || {
        assert!(service.try_wait().unwrap().is_none());
        Path::new(SOCKET).exists()
    });
    let socket = fs::symlink_metadata(SOCKET)?;
    assert!(socket.file_type().is_socket() && socket.uid() == 12345);
    for (mode, frames) in [("headless", 0), ("stereo", 2)] {
        let mut app = wine("/usr/bin/wine").args(["/winxr.exe", mode]).spawn()?;
        until(360, || {
            if let Some(s) = app.try_wait().unwrap() {
                panic!("Windows client exited {s}")
            }
            assert!(service.try_wait().unwrap().is_none());
            Path::new("/run/gfx/located").exists()
        });
        let report = fs::read_to_string("/run/gfx/located")?;
        let values: Vec<u64> = report
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert!(
            values.len() == 5
                && values[4] == frames
                && values[..2] == [0, 2]
                && values[2] > 0
                && (1..250000).contains(&values[3])
        );
        let client = mappings(
            app.id(),
            &[
                FEX,
                "/winxr.exe",
                "/openxr_loader.dll",
                "/usr/lib/frico/fricoxr.dll",
                "/usr/lib/wine/x86_64-unix/fricoxr.so",
                "/rootfs/usr/lib/libopenxr_loader.so.1",
                "/rootfs/usr/lib/libopenxr_monado.so",
                "/rootfs/usr/lib/libjsoncpp.so.27",
            ],
        );
        let native = mappings(
            service.id(),
            &[
                SERVICE,
                "/usr/lib/libvulkan_lvp.so",
                "/usr/lib/libvulkan.so.1.4.328",
            ],
        );
        if frames == 2 {
            mappings(
                app.id(),
                &[
                    "/usr/lib/wine/x86_64-unix/winevulkan.so",
                    "/rootfs/usr/lib/libvulkan.so.1",
                    "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so",
                    "/usr/lib/libvulkan.so.1.4.328",
                    "/usr/lib/libvulkan_lvp.so",
                ],
            );
        }
        let (dev, ino) = shared(&native)
            .find(|key| shared(&client).any(|v| v == *key))
            .expect("live Monado IPC");
        println!(
            "WINXR live {} {} {dev} {ino} {report}",
            app.id(),
            service.id()
        );
        fs::write("/run/gfx/ack", "ok")?;
        finish(app);
        fs::remove_file("/run/gfx/ack")?;
        fs::remove_file("/run/gfx/located")?;
    }
    finish(wine("/usr/bin/wineserver").arg("-w").spawn()?);
    assert!(service.try_wait()?.is_none());
    // SAFETY: the unreaped service is our direct child.
    assert_eq!(unsafe { kill(service.id() as i32, 15) }, 0);
    until(15, || service.try_wait().unwrap().is_some());
    let status = service.wait()?;
    assert!(status.success() || status.signal() == Some(15));
    // FEXServer outlives the last translated process for its idle grace.
    until(12, || {
        !fs::read_dir("/proc").unwrap().any(|entry| {
            let entry = entry.unwrap();
            entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
                && fs::read_link(entry.path().join("exe"))
                    .is_ok_and(|p| p == Path::new("/usr/bin/FEXServer"))
        })
    });
    println!("WINXR destroyed drained stopped");
    Ok(())
}
