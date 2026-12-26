// SPDX-License-Identifier: MIT
use std::process::Command;
pub(super) fn command(exe: &str) -> Command {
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
pub(super) fn wine(binary: &str) -> Command {
    let mut c = command("/usr/bin/FEX");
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
pub(super) fn shared(maps: &str) -> impl Iterator<Item = (&str, &str)> {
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
