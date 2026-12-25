// SPDX-License-Identifier: MIT

use std::{env, path::PathBuf, process::Command};

fn main() {
    for key in [
        "OPENVR_SMOKE_SRC",
        "OPENVR_SMOKE_INCLUDE",
        "OPENVR_SMOKE_CXX",
        "OPENVR_SMOKE_GLIBC",
    ] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let source = env::var_os("OPENVR_SMOKE_SRC").map_or_else(
        || PathBuf::from("../src/frico_driver_smoke.cpp"),
        PathBuf::from,
    );
    let include = env::var_os("OPENVR_SMOKE_INCLUDE").map(PathBuf::from);
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    println!("cargo:rerun-if-changed={}", source.display());
    println!(
        "cargo:rerun-if-changed={}",
        include
            .as_deref()
            .unwrap_or(std::path::Path::new("/usr/include"))
            .join("openvr/openvr_driver.h")
            .display()
    );
    let object = out.join("openvr.o");
    compile(&source, include.as_deref(), &object);
    println!("cargo:rustc-link-arg={}", object.display());

    if env::var_os("CARGO_FEATURE_OPENVR_LIFECYCLE").is_some() {
        let source = std::path::Path::new("../src/frico_openvr_lifecycle.cpp");
        let object = out.join("openvr-lifecycle.o");
        println!("cargo:rerun-if-changed={}", source.display());
        compile(source, include.as_deref(), &object);
        println!(
            "cargo:rustc-link-arg-bin=frico-openvr-lifecycle={}",
            object.display()
        );
    }
}

fn compile(source: &std::path::Path, include: Option<&std::path::Path>, object: &std::path::Path) {
    let mut compiler =
        Command::new(env::var_os("OPENVR_SMOKE_CXX").unwrap_or_else(|| "c++".into()));
    if let Some(target) = env::var_os("OPENVR_SMOKE_GLIBC") {
        compiler.args(["c++", "-target"]).arg(target);
    }
    compiler.args([
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O2",
        "-fPIC",
        "-fno-exceptions",
        "-fno-rtti",
    ]);
    if let Some(include) = include {
        compiler.arg("-isystem").arg(include);
    }
    let status = compiler
        .arg("-c")
        .arg(source)
        .arg("-o")
        .arg(object)
        .status()
        .expect("run the OpenVR ABI boundary compiler");
    assert!(
        status.success(),
        "OpenVR ABI boundary compilation failed: {status}"
    );
}
