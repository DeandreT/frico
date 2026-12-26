// SPDX-License-Identifier: MIT
//! The compositor launches us after assigning DISPLAY. Keep Wine in that session.
use super::*;

const FEX: &str = "/usr/bin/FEX";
const READY: &str = "/run/gfx/painted";

fn translated(display: &str) -> Command {
    let mut cmd = command(if cfg!(feature = "wine-d3d11") {
        "/usr/bin/frico-wine-d3d11"
    } else if cfg!(feature = "wine-d3d9") {
        "/usr/bin/frico-wine-d3d9"
    } else {
        "/usr/bin/frico-wine"
    });
    // TCG + Lavapipe can spend more than five seconds on one submission.
    // Keep the guest deadlines while DXVK waits for actual GPU completion.
    #[cfg(feature = "wine-d3d9")]
    cmd.env("DXVK_CONFIG", "d3d9.reproducibleCommandStream = True");
    #[cfg(feature = "wine-d3d11")]
    cmd.env("DXVK_CONFIG", "d3d11.reproducibleCommandStream = True");
    cmd.current_dir("/")
        .env("DISPLAY", display)
        .env("WINEDLLOVERRIDES", "mscoree,mshtml=")
        .env("USER", "fricogfx")
        .env("MESA_SHADER_CACHE_DISABLE", "true");
    cmd
}

pub fn launch() -> ExitCode {
    let Ok(display) = std::env::var("DISPLAY") else {
        return ExitCode::FAILURE;
    };
    if !display.starts_with(':')
        || display[1..].parse::<u16>().is_err()
        || !unprivileged(Path::new("/proc/self/status"), UID)
    {
        return ExitCode::FAILURE;
    }
    let Ok(mut child) = translated(&display).arg("/desktop.exe").spawn() else {
        return ExitCode::FAILURE;
    };
    if fs::write("/run/gfx/client", format!("{} {display}", child.id())).is_err() {
        return ExitCode::FAILURE;
    }
    let result = child.wait();
    eprintln!("Wine desktop returned {result:?}");
    if !result.is_ok_and(|s| s.success())
        || !translated(&display)
            .arg("--wait")
            .status()
            .is_ok_and(|s| s.success())
        || fs::write("/run/gfx/done", b"ok").is_err()
    {
        let _ = fs::write("/run/gfx/failed", b"failed");
        return ExitCode::FAILURE;
    }
    std::thread::sleep(Duration::from_secs(45));
    ExitCode::SUCCESS
}

pub struct Live {
    client: Task,
    xwayland: Task,
    xwayland_args: Vec<u8>,
}

impl Live {
    fn inspect(&self, game: &Process) -> Check<()> {
        let leader = game.pid();
        if !Task::read(leader).is_some_and(|t| t.proves(UID, Path::new(GAMESCOPE)))
            || !self.client.proves(UID, Path::new(FEX))
            || !still_owned(&self.client, leader)
            || !self.xwayland.proves(UID, Path::new(XWAYLAND))
            || !owns_xwayland(&self.xwayland, leader)
        {
            return Err("desktop_owner");
        }
        if !self.xwayland.argv_matches(&self.xwayland_args) {
            return Err("display");
        }
        let maps = bounded(
            Path::new(&format!("/proc/{}/maps", self.client.pid)),
            1 << 20,
        )
        .map_err(|_| "desktop_maps")?;
        for path in [
            "/desktop.exe",
            "/usr/lib/wine/x86_64-unix/winex11.so",
            "/rootfs/usr/lib/libX11.so.6",
            "/rootfs/usr/lib/libxcb.so.1",
            "/rootfs/usr/lib/libfreetype.so.6",
            "/rootfs/usr/lib/libfontconfig.so.1",
        ] {
            if !maps
                .split(|b| *b == b'\n')
                .any(|l| l.rsplit(|b| *b == b' ').next() == Some(path.as_bytes()))
            {
                return Err(path);
            }
        }
        #[cfg(any(feature = "wine-d3d9", feature = "wine-d3d11"))]
        {
            let mapped = |path: &str| {
                maps.split(|b| *b == b'\n')
                    .any(|l| l.rsplit(|b| *b == b' ').next() == Some(path.as_bytes()))
            };
            for path in [
                #[cfg(not(feature = "wine-d3d11"))]
                "/usr/lib/frico/dxvk/d3d9.dll",
                #[cfg(feature = "wine-d3d11")]
                "/usr/lib/frico/dxvk/d3d11.dll",
                #[cfg(feature = "wine-d3d11")]
                "/usr/lib/frico/dxvk/dxgi.dll",
                "/usr/lib/wine/x86_64-unix/winevulkan.so",
                "/rootfs/usr/lib/libvulkan.so.1",
                "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so",
                "/usr/lib/libvulkan.so.1.4.370",
                "/usr/lib/libvulkan_lvp.so",
            ] {
                if !mapped(path) {
                    return Err(path);
                }
            }
            // DXVK loads winevulkan directly, with vulkan-1 as a fallback.
            if !mapped("/usr/lib/wine/x86_64-windows/winevulkan.dll")
                && !mapped(if cfg!(feature = "wine-d3d11") {
                    "/run/gfx/home/.frico-wine-d3d11/drive_c/windows/system32/winevulkan.dll"
                } else {
                    "/run/gfx/home/.frico-wine-d3d9/drive_c/windows/system32/winevulkan.dll"
                })
            {
                return Err("winevulkan.dll");
            }
        }
        Ok(())
    }

    pub fn finish(self, game: &Process, log: &mut Log, out: &mut impl Write) -> Check<()> {
        self.inspect(game)?;
        fs::write("/run/gfx/captured", b"ok").map_err(|_| "capture_ack")?;
        let end = Instant::now() + Duration::from_secs(60);
        while !Path::new("/run/gfx/done").exists() {
            running(game, log, "desktop_exit")?;
            if Instant::now() >= end {
                return Err("wine_drain");
            }
            pause_until(end);
        }
        log.drain().map_err(|_| "wine_log")?;
        #[cfg(any(feature = "wine-d3d9", feature = "wine-d3d11"))]
        if device_lost(|s| log.contains(s)) {
            return Err("dxvk_device_lost");
        }
        if log.contains("Wine cannot find the FreeType font library")
            || !owns_xwayland(&self.xwayland, game.pid())
        {
            return Err("desktop_runtime");
        }
        writeln!(out, "FRICO_WINE_EXIT=0,drained").map_err(|_| "receipt")
    }
}

#[cfg(any(feature = "wine-d3d9", feature = "wine-d3d11"))]
fn device_lost(contains: impl Fn(&str) -> bool) -> bool {
    [
        "VK_ERROR_DEVICE_LOST",
        "DxvkSubmissionQueue: Timeout",
        "DXGI_ERROR_DEVICE_REMOVED",
        "DXGI_ERROR_DEVICE_HUNG",
        "DXGI_ERROR_DEVICE_RESET",
    ]
    .into_iter()
    .any(contains)
}

#[cfg(all(test, feature = "wine-d3d11"))]
#[test]
fn reject_device_loss_even_after_present() {
    for error in [
        "VK_ERROR_DEVICE_LOST",
        "DXGI_ERROR_DEVICE_REMOVED",
        "DXGI_ERROR_DEVICE_RESET",
        "DXGI_ERROR_DEVICE_HUNG",
        "DxvkSubmissionQueue: Timeout",
    ] {
        let log = format!("D3D11: presented\n{error}");
        assert!(device_lost(|s| log.contains(s)));
    }
    assert!(!device_lost(|s| "D3D11: presented".contains(s)));
}

pub fn ready(game: &Process, log: &mut Log, socket: &Path, out: &mut impl Write) -> Check<Live> {
    let end = Instant::now() + Duration::from_secs(385);
    while !Path::new(READY).exists() {
        running(game, log, "desktop_early_exit")?;
        if Path::new("/run/gfx/failed").exists() {
            return Err("wine_client_failed");
        }
        if Instant::now() >= end {
            return Err("desktop_timeout");
        }
        pause_until(end);
    }
    running(game, log, "desktop_exited")?;
    #[cfg(any(feature = "wine-d3d9", feature = "wine-d3d11"))]
    if !log.contains("Presenter: Actual swapchain properties:")
        || !log.contains(if cfg!(feature = "wine-d3d11") {
            "D3D11: presented"
        } else {
            "D3D9: presented"
        })
        || device_lost(|s| log.contains(s))
    {
        return Err("dxvk_swapchain");
    }
    if !log.contains("selecting physical device 'llvmpipe (")
        || !log.contains("Starting Xwayland")
        || !fs::symlink_metadata(socket).is_ok_and(|m| m.file_type().is_socket())
        || Path::new("/run/gfx/frame.png").exists()
    {
        return Err("desktop_session");
    }
    let record = fs::read_to_string("/run/gfx/client").map_err(|_| "client")?;
    let (pid, display) = record.split_once(' ').ok_or("client")?;
    let client = Task::read(pid.parse().map_err(|_| "client")?).ok_or("client")?;
    let [xwayland]: [Task; 1] = named_children(game.pid())
        .map_err(|_| "tree")?
        .try_into()
        .map_err(|_| "xwayland")?;
    let xwayland_args = bounded(Path::new(&format!("/proc/{}/cmdline", xwayland.pid)), 4096)
        .map_err(|_| "display")?;
    if !xwayland_args
        .split(|b| *b == 0)
        .any(|s| s == display.as_bytes())
    {
        return Err("display");
    }
    let live = Live {
        client,
        xwayland,
        xwayland_args,
    };
    live.inspect(game)?;
    #[cfg(feature = "wine-d3d11")]
    writeln!(
        out,
        "FRICO_WINE_D3D11=DXGI,DXVK,WineVulkan,FEX,X11,Lavapipe"
    )
    .map_err(|_| "receipt")?;
    #[cfg(all(feature = "wine-d3d9", not(feature = "wine-d3d11")))]
    writeln!(out, "FRICO_WINE_D3D9=DXVK,WineVulkan,FEX,X11,Lavapipe").map_err(|_| "receipt")?;
    #[cfg(not(any(feature = "wine-d3d9", feature = "wine-d3d11")))]
    writeln!(out, "FRICO_WINE_DESKTOP=FEX,X11,FreeType,Fontconfig").map_err(|_| "receipt")?;
    Ok(live)
}
