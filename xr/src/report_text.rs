// SPDX-License-Identifier: MIT

use super::*;

pub(super) fn render(view: &ReportView<'_>) -> Vec<u8> {
    let mut out = Output::default();
    let r = view.raw;
    out.value(format_args!(
        "Frico OpenXR Capability Probe (schema {SCHEMA}, target {})\n",
        ascii(labels::target_platform()),
    ));
    out.text("=================================================================\n");
    out.value(format_args!(
        "Loader:  mode={} available={} status={}\n",
        ascii(labels::loader_mode(r.loader_mode)),
        r.loader_available,
        ascii(labels::loader_status(r.loader_status)),
    ));
    if r.android_init_attempted {
        out.value(format_args!(
            "Android: xrInitializeLoaderKHR={}\n",
            ascii(labels::result(r.android_init_result))
        ));
    }
    runtime(&mut out, view);
    out.value(format_args!(
        "\nHMD Form Factor: available={} (xrGetSystem={})\n",
        r.hmd_available,
        if r.has_get_system_result {
            ascii(labels::result(r.get_system_result))
        } else {
            "not_called"
        },
    ));
    identity(&mut out, r);
    tracking(&mut out, view);
    stereo(&mut out, view);
    refresh(&mut out, view);
    extensions(&mut out, view);
    profiles(&mut out, r);
    out.text(concat!(
        "\nScope & Privacy Guarantees:\n",
        "  - Read-only OpenXR query; never changes active runtime or display refresh rate.\n",
        "  - Omits systemId, vendorId, systemName, serials, camera feeds, poses, and room data.\n",
    ));
    if r.pico4_identity_requested {
        out.text(
            "  - Opt-in --require-pico4 mode omits raw runtime and system names from output.\n",
        );
    }
    out.text("  - Does NOT verify live 6DoF tracking, paired controllers, Vulkan/GL rendering, or panel scanout.\n");
    out.0
}

fn runtime(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    out.value(format_args!("Runtime: available={}", r.runtime_available));
    if r.has_instance_properties {
        if r.pico4_identity_requested {
            out.text(" name=<omitted>");
        } else {
            out.text(" name=\"");
            out.bytes(c_bytes(&r.runtime_name));
            out.text("\"");
        }
        out.value(format_args!(" version={}", view.version()));
    }
    if r.has_negotiated_api_version {
        out.value(format_args!(" api={}", view.api()));
    }
    out.text("\n");
    if !r.runtime_available {
        if r.has_enumerate_extensions_result {
            out.value(format_args!(
                "  xrEnumerateInstanceExtensionProperties={}\n",
                ascii(labels::result(r.enumerate_extensions_result)),
            ));
        }
        if r.has_create_instance_result {
            out.value(format_args!(
                "  xrCreateInstance={}\n",
                ascii(labels::result(r.create_instance_result))
            ));
        }
    }
}

fn identity(out: &mut Output, r: &FricoXrReport) {
    if !r.pico4_identity_requested {
        return;
    }
    out.text("\nPICO 4 Identity Check (--require-pico4, opt-in):\n");
    out.value(format_args!(
        "  passed:          {}\n  status:          {}\n  matched_profile: {}\n",
        r.pico4_identity_passed,
        ascii(labels::pico4_identity_status(r.pico4_identity_status)),
        if r.pico4_identity_passed {
            "pico4_monado_openxr"
        } else {
            "none"
        },
    ));
    out.text(concat!(
        "  evidence_source: openxr_loader_runtime_and_system_properties\n",
        "  physical_proof:  false (identity only; NOT tracking, rendering, or scanout)\n",
    ));
}

fn tracking(out: &mut Output, view: &ReportView<'_>) {
    out.text("\nReported Tracking Capabilities (API flags only, NOT live tracking):\n");
    for (name, flag) in view.tracking() {
        let value = match tristate(flag) {
            Some(true) => "true",
            Some(false) => "false",
            None => "n/a (not queried or extension absent)",
        };
        out.value(format_args!("  {:32}{value}\n", format!("{name}:")));
    }
    let r = view.raw;
    if r.has_system_properties {
        out.value(format_args!(
            "  max_swapchain_image:            {}x{} (max_layers={})\n",
            r.max_swapchain_image_width, r.max_swapchain_image_height, r.max_layer_count,
        ));
    }
}

fn stereo(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    out.text(
        "\nStereo View Configuration (recommended render sizes, NOT physical panel validation):\n",
    );
    out.value(format_args!(
        "  primary_stereo_available: {}\n",
        r.primary_stereo_available
    ));
    if r.has_stereo_properties {
        out.value(format_args!(
            "  fov_mutable:              {}\n",
            r.stereo_fov_mutable
        ));
    }
    if r.blend_mode_count > 0 {
        out.text("  environment_blend_modes:  ");
        out.separated(view.blend_modes(), ", ", |out, label| {
            out.bytes(label.to_bytes())
        });
        out.text("\n");
    }
    for (index, view) in view.views().iter().enumerate() {
        out.value(format_args!(
            "  view[{index}]: recommended={}x{} (samples={}), max={}x{} (samples={})\n",
            view.recommended_image_rect_width,
            view.recommended_image_rect_height,
            view.recommended_swapchain_sample_count,
            view.max_image_rect_width,
            view.max_image_rect_height,
            view.max_swapchain_sample_count,
        ));
    }
}

fn refresh(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    let advertised = |present| if present { "advertised" } else { "absent" };
    out.text("\nDisplay Refresh Rate (read-only API query, NOT physical panel scanout):\n");
    out.value(format_args!(
        "  XR_FB_display_refresh_rate: {}\n  XR_MND_headless:            {}\n  query_status:               {}",
        advertised(r.refresh_rate_extension_advertised), advertised(r.headless_extension_advertised),
        ascii(labels::refresh_status(r.refresh_query_status)),
    ));
    if r.has_refresh_xr_result {
        out.value(format_args!(
            " ({})",
            ascii(labels::result(r.refresh_xr_result))
        ));
    }
    out.text("\n");
    if !view.rates().is_empty() {
        out.text("  supported_rates_hz:         ");
        out.separated(view.rates().iter().copied(), ", ", |out, rate| {
            out.value(format_args!("{} Hz", hz(rate)));
        });
        out.text("\n");
    }
    if r.has_current_refresh_rate {
        out.value(format_args!(
            "  current_rate_hz:            {} Hz\n",
            hz(r.current_refresh_rate_hz)
        ));
    }
}

fn extensions(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    let truncated = if r.extensions_truncated {
        ", truncated"
    } else {
        ""
    };
    out.value(format_args!(
        "\nRuntime-Advertised Extensions (total={}{truncated}):\n",
        r.extension_count
    ));
    for (_, label, names) in groups::GROUPS {
        out.value(format_args!("  {label}:\n"));
        for name in *names {
            if let Some(version) = view.extension_version(name) {
                out.value(format_args!("    [YES] {} (v{version})\n", ascii(name)));
            } else {
                out.value(format_args!("    [no ] {}\n", ascii(name)));
            }
        }
    }
}

fn profiles(out: &mut Output, r: &FricoXrReport) {
    out.text("\nInteraction Profile Schema Checks (API schema only, NOT live controller input):\n");
    for check in &r.profile_checks {
        let name = c_label(&check.profile_path).map_or(b"(null)".as_slice(), CStr::to_bytes);
        out.text("  ");
        out.bytes(name);
        for _ in name.len()..50 {
            out.text(" ");
        }
        out.value(format_args!(
            " {}",
            ascii(labels::profile_status(check.status))
        ));
        if check.has_xr_result {
            out.value(format_args!(
                " ({})",
                ascii(labels::result(check.xr_result))
            ));
        }
        out.text("\n");
    }
}
