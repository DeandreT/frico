// SPDX-License-Identifier: MIT
//! Windows client observation inside the visible supervisor's XR root.
use super::*;
#[path = "launch.rs"]
mod launch;

fn client_process(mode: &str) -> io::Result<Child> {
    let file = fs::File::create_new(format!("/run/gfx/wine-{mode}"))?;
    launch::wine("/usr/bin/wine")
        .args(["/winxr.exe", mode])
        .stdout(Stdio::null())
        .stderr(file)
        .spawn()
}

fn failed(mode: &str) -> io::Error {
    if let Ok(log) = read(&format!("/run/gfx/wine-{mode}"), 1 << 20) {
        for line in log
            .lines()
            .rev()
            .filter(|s| !s.starts_with("Linking address"))
            .take(24)
        {
            eprintln!("Wine {mode}: {line:?}");
        }
    }
    io::Error::other("Windows client failed")
}

pub(super) fn absent() -> io::Result<()> {
    let mut control = client_process("absent")?;
    until(after(350), || Ok(control.try_wait()?.is_some()))?;
    if control.wait()?.code() != Some(42) || Path::new(SOCKET).try_exists()? {
        return Err(failed("absent"));
    }
    println!("WX absent XR_ERROR_RUNTIME_FAILURE");
    Ok(())
}

pub(super) fn exercise(service: &mut Child, display: &str, xcb: &AtomicBool) -> io::Result<()> {
    ready_service(service)?;
    let mut app = client_process("stereo")?;
    let deadline = after(220);
    let challenge: [u8; 16] = crate::wire::read_regular_bounded(Path::new("/challenge"), 16)?
        .try_into()
        .map_err(|_| io::Error::other("challenge size"))?;
    for (first, phase) in [true, false].into_iter().zip(challenge.chunks_exact(8)) {
        let words = std::array::from_fn(|i| {
            u32::from_le_bytes(phase[i * 4..i * 4 + 4].try_into().unwrap())
        });
        let mut ready_since = None;
        until(deadline, || {
            if app.try_wait()?.is_some() || service.try_wait()?.is_some() {
                return Err(failed("stereo"));
            }
            let n = read_u64_file(Path::new("/run/xr/count")).unwrap_or(0);
            if n < 8
                || (!first && !Path::new("/run/xr/second").try_exists()?)
                || !xcb.load(Ordering::Acquire)
            {
                return Ok(false);
            }
            if ready_since.get_or_insert_with(Instant::now).elapsed() < Duration::from_secs(4) {
                return Ok(false);
            }
            if !crate::x11::ready(display, Some(words)).unwrap_or(false) {
                thread::sleep(Duration::from_millis(450));
                return Ok(false);
            }
            identities(service.id(), app.id())?;
            let native = maps(service.id(), &["/usr/lib/libxcb.so.1.1.0"])?;
            let client = maps(
                app.id(),
                &[
                    "/winxr.exe",
                    "/openxr_loader.dll",
                    "/usr/lib/frico/fricoxr.dll",
                    "/usr/lib/wine/x86_64-unix/fricoxr.so",
                    "/rootfs/usr/lib/libopenxr_loader.so.1",
                    "/rootfs/usr/lib/libopenxr_monado.so",
                    "/rootfs/usr/lib/libjsoncpp.so.27",
                    "/usr/lib/wine/x86_64-unix/winevulkan.so",
                    "/rootfs/usr/lib/libvulkan.so.1",
                    "/usr/lib/aarch64-linux-gnu/fex-emu/HostThunks/libvulkan-host.so",
                ],
            )?;
            let (dev, ino) = launch::shared(&native)
                .find(|key| launch::shared(&client).any(|k| k == *key))
                .ok_or_else(|| io::Error::other("missing live IPC"))?;
            println!("WX live {} {} {dev} {ino}", app.id(), service.id());
            println!("FRICO_VISIBLE_XCB verified");
            let path = if first {
                "/run/xr/inspect-ready-first"
            } else {
                "/run/xr/inspect-ready"
            };
            atomic_write(Path::new(path), format!("{n}\n").as_bytes())?;
            Ok(true)
        })?;
    }
    until(deadline, || Ok(app.try_wait()?.is_some()))?;
    if !app.wait()?.success() || !Path::new("/run/xr/captured").try_exists()? {
        return Err(failed("stereo"));
    }
    let mut server = launch::wine("/usr/bin/wineserver")
        .arg("-w")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    until(after(45), || Ok(server.try_wait()?.is_some()))?;
    if !server.wait()?.success() {
        return Err(io::Error::other("wineserver drain"));
    }
    healthy(service)?;
    Ok(())
}
