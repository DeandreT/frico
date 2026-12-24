// SPDX-License-Identifier: MIT

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=OPENXR_BINDING_INCLUDE");
    println!("cargo:rerun-if-changed=frico_xr_probe.h");

    let target = env::var("TARGET").expect("Cargo target");
    let include = env::var("OPENXR_BINDING_INCLUDE").unwrap_or_else(|_| "/usr/include".into());
    let mut header = String::from("#include \"frico_xr_probe.h\"\n");
    let android = target.contains("android");
    if android {
        header.push_str("#include <jni.h>\n#define XR_USE_PLATFORM_ANDROID\n#include <openxr/openxr_platform.h>\n");
    }

    // Only the read-only probe's commands, their dependent Khronos types, and
    // the existing Frico ABI. No SDK source or generated bindings are shipped.
    let mut bindings = bindgen::Builder::default()
        .header_contents("probe_bindings.h", &header)
        .clang_args([
            format!("--target={target}"),
            "-ffreestanding".into(),
            format!("-I{include}"),
        ])
        .derive_default(true)
        .use_core()
        .ctypes_prefix("core::ffi")
        .prepend_enum_name(false)
        .allowlist_type("FricoXr.*")
        .allowlist_var("FRICO_XR_.*")
        .allowlist_type("XrSystem(HandTracking|EyeGazeInteraction|UserPresence)PropertiesEXT")
        .allowlist_type(concat!(
            "PFN_xr(EnumerateInstanceExtensionProperties|CreateInstance|DestroyInstance|",
            "GetInstanceProperties|GetSystem|GetSystemProperties|EnumerateViewConfigurations|",
            "GetViewConfigurationProperties|EnumerateViewConfigurationViews|",
            "EnumerateEnvironmentBlendModes|StringToPath|CreateActionSet|DestroyActionSet|",
            "CreateAction|DestroyAction|SuggestInteractionProfileBindings|CreateSession|",
            "DestroySession|EnumerateDisplayRefreshRatesFB|GetDisplayRefreshRateFB)"
        ))
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));

    if android {
        println!("cargo:rerun-if-env-changed=ANDROID_NDK_SYSROOT");
        let sysroot = env::var("ANDROID_NDK_SYSROOT")
            .expect("set ANDROID_NDK_SYSROOT to the API 29 NDK sysroot");
        bindings = bindings
            .clang_arg(format!("--sysroot={sysroot}"))
            .allowlist_type("PFN_xrInitializeLoaderKHR")
            .allowlist_type("XrLoaderInitInfoAndroidKHR|XrInstanceCreateInfoAndroidKHR");
    }
    if env::var_os("CARGO_FEATURE_LINKED_LOADER").is_some() {
        bindings = bindings.allowlist_function("xrGetInstanceProcAddr");
        println!("cargo:rustc-link-lib=openxr_loader");
    }
    if env::var_os("CARGO_FEATURE_DLOPEN").is_some() {
        println!("cargo:rustc-link-lib=dl");
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    bindings
        .generate()
        .expect("Khronos headers")
        .write_to_file(out.join("bindings.rs"))
        .expect("write generated bindings");
}
