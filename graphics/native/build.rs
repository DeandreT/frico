// SPDX-License-Identifier: MIT

use std::{
    env,
    path::{Path, PathBuf},
};

fn main() {
    let source = Path::new(file!())
        .parent()
        .expect("path to graphics native sources");
    let src = if source.is_absolute() {
        source.to_path_buf()
    } else {
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory")).join(source)
    };
    for file in [
        "abi.h",
        "abi.c",
        "../src/frico_pico4_gfx.h",
        "../src/frico_stereo_shaders.h",
    ] {
        println!("cargo:rerun-if-changed={}", src.join(file).display());
    }
    println!("cargo:rerun-if-env-changed=GFX_CLANG_ARGS");
    println!("cargo:rerun-if-env-changed=GFX_VULKAN_INCLUDE_ROOT");
    let mut abi = bindgen::Builder::default()
        .header(src.join("abi.h").to_string_lossy())
        .allowlist_type("Frico.*|drm_version|drm_mode_(card_res|get_connector|modeinfo)")
        .allowlist_var("FRICO_.*|DRM_MODE_TYPE_PREFERRED")
        .prepend_enum_name(false)
        .derive_default(true)
        .generate_comments(false)
        .layout_tests(false);
    if let Ok(args) = env::var("GFX_CLANG_ARGS") {
        abi = abi.clang_args(args.split_whitespace());
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("binding output directory"));
    if env::var_os("CARGO_FEATURE_STEREO_DIAGNOSTIC").is_some() {
        for stage in ["vert", "frag"] {
            let input = src.join(format!("../shaders/stereo_eye.{stage}"));
            println!("cargo:rerun-if-changed={}", input.display());
            let spv = output.join(format!("{stage}.spv"));
            assert!(
                std::process::Command::new("glslangValidator")
                    .args(["-V", "--target-env", "vulkan1.0", "-o"])
                    .arg(&spv)
                    .arg(input)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                std::process::Command::new("spirv-val")
                    .args(["--target-env", "vulkan1.0"])
                    .arg(spv)
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    abi.generate()
        .expect("first-party graphics and Linux DRM ABI")
        .write_to_file(output.join("gfx_abi.rs"))
        .expect("write graphics bindings");
    let mut compiler = cc::Build::new();
    if env::var_os("CARGO_FEATURE_DISPLAY_TEST").is_some() {
        let kms = src.join("src/proof/kms.c");
        println!("cargo:rerun-if-changed={}", kms.display());
        compiler.file(kms);
    }
    compiler.std("c11").file(src.join("abi.c"));
    if let Some(include) = env::var_os("GFX_VULKAN_INCLUDE_ROOT") {
        compiler.include(include);
    }
    compiler.compile("gfx_native_abi");
}
