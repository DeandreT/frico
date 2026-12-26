// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Build as a native static executable for the installed-helper namespace.

use std::env::{args_os, var_os};
use std::ffi::OsString;
use std::process::ExitCode;

fn env_is(name: &str, expected: &str) -> bool {
    var_os(name).is_some_and(|value| value == expected)
}

fn systemctl(args: &[OsString]) -> u8 {
    let [system, no_pager, show, unit, properties] = args else {
        return 99;
    };
    if system != "--system"
        || no_pager != "--no-pager"
        || show != "show"
        || properties != "--property=LoadState,ActiveState,SubState,MainPID,ExecMainPID"
        || !env_is("PATH", "/usr/bin")
        || !env_is("LC_ALL", "C")
        || var_os("HOME").is_some()
    {
        return 99;
    }
    let pid = match unit.to_str() {
        Some("pico4-fan.service") => 201,
        Some("pico4-battery-guard.service") => 202,
        _ => return 99,
    };
    println!(
        "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID={pid}\nExecMainPID={pid}"
    );
    0
}

fn main() -> ExitCode {
    let mut argv = args_os();
    let program = argv.next();
    let args: Vec<_> = argv.collect();
    let code = match program.as_deref().and_then(|name| name.to_str()) {
        // Keep identity pending while the fixture injects the battery fault.
        Some("/usr/libexec/frico/pico4-xr-identity") => {
            std::thread::sleep(std::time::Duration::from_secs(30));
            99
        }
        Some("/usr/bin/systemctl") => systemctl(&args),
        Some("/usr/libexec/pico4/monado-service")
            if (args == ["--fixture", "forwarded"] || args == ["--fixture", "guarded"])
                && env_is("PICO4_SLAM_BACKEND", "basalt")
                && env_is("SIMULATED_ENABLE", "false")
                && env_is(
                    "VK_DRIVER_FILES",
                    "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
                )
                && env_is("XDG_RUNTIME_DIR", "/run/user/1000")
                && var_os("HOME").is_none()
                && var_os("LD_PRELOAD").is_none() =>
        {
            if args[1] == "guarded" {
                let path = std::path::Path::new("/run/user/1000/stub.pid");
                let tmp = path.with_extension("tmp");
                std::fs::write(&tmp, std::process::id().to_string()).unwrap();
                std::fs::rename(tmp, path).unwrap();
                std::thread::sleep(std::time::Duration::from_secs(30));
                return ExitCode::from(99);
            }
            println!("Synthetic wrapper observed fixed argv and sanitized environment.");
            73
        }
        _ => 99,
    };
    ExitCode::from(code)
}
