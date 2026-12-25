// SPDX-License-Identifier: MIT
//! Fixed dispatch for children that must use the private ARM64 loader too.

use std::{
    env,
    ffi::OsStr,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, ExitCode},
};

const ROOT: &str = "/run/frico-gfx";

fn stock_binary(name: &OsStr) -> Option<&'static str> {
    match name.to_str()? {
        "gamescope" => Some("gamescope"),
        "gamescopectl" => Some("gamescopectl"),
        "gamescopereaper" => Some("gamescopereaper"),
        "Xwayland" => Some("Xwayland"),
        "xkbcomp" => Some("xkbcomp"),
        _ => None,
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let Some(argv0) = args.next() else {
        return ExitCode::FAILURE;
    };
    let Some(role) = Path::new(&argv0).file_name().and_then(stock_binary) else {
        return ExitCode::FAILURE;
    };
    let program = format!("{ROOT}/usr/bin/{role}");
    let icd = format!("{ROOT}/usr/share/vulkan/icd.d/lvp_icd.json");
    let error = Command::new(format!("{ROOT}/usr/lib/ld-linux-aarch64.so.1"))
        .arg("--inhibit-cache")
        .arg("--library-path")
        .arg(format!("{ROOT}/usr/lib"))
        .arg("--argv0")
        .arg(&program)
        .arg(&program)
        .args(args)
        .env_remove("LD_AUDIT")
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .env("PATH", format!("{ROOT}/bin:/usr/bin"))
        .env("WLR_XWAYLAND", format!("{ROOT}/bin/Xwayland"))
        .env("VK_DRIVER_FILES", &icd)
        .env("VK_ICD_FILENAMES", &icd)
        .env("LP_NUM_THREADS", "2")
        .env(
            "GAMESCOPE_SCRIPT_PATH",
            format!("{ROOT}/usr/share/gamescope/scripts"),
        )
        .env(
            "XKB_CONFIG_ROOT",
            format!("{ROOT}/usr/share/xkeyboard-config-2"),
        )
        .env("LIBGL_DRIVERS_PATH", format!("{ROOT}/usr/lib/dri"))
        .env("GBM_BACKENDS_PATH", format!("{ROOT}/usr/lib/gbm"))
        .env(
            "__EGL_VENDOR_LIBRARY_FILENAMES",
            format!("{ROOT}/usr/share/glvnd/egl_vendor.d/50_mesa.json"),
        )
        .exec();
    eprintln!("graphics launch: {error}");
    ExitCode::FAILURE
}
