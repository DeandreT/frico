// SPDX-License-Identifier: MIT

use super::*;

impl Output {
    fn quoted(&mut self, bytes: &[u8]) {
        self.text("\"");
        for &byte in bytes {
            match byte {
                b'"' => self.text("\\\""),
                b'\\' => self.text("\\\\"),
                b'\x08' => self.text("\\b"),
                b'\x0c' => self.text("\\f"),
                b'\n' => self.text("\\n"),
                b'\r' => self.text("\\r"),
                b'\t' => self.text("\\t"),
                0..=31 => self.value(format_args!("\\u{byte:04x}")),
                _ => self.0.push(byte),
            }
        }
        self.text("\"");
    }

    fn label(&mut self, label: &CStr) {
        self.quoted(label.to_bytes());
    }

    fn field(&mut self, key: &str, value: impl Display) {
        self.value(format_args!("\"{key}\": {value}"));
    }

    fn optional_value(&mut self, value: Option<impl Display>) {
        if let Some(value) = value {
            self.value(value);
        } else {
            self.text("null");
        }
    }

    fn optional_string(&mut self, value: Option<&[u8]>) {
        if let Some(value) = value {
            self.quoted(value);
        } else {
            self.text("null");
        }
    }

    fn result(&mut self, present: bool, result: XrResult) {
        self.optional_string(present.then(|| labels::result(result).to_bytes()));
    }
}

pub(super) fn render(view: &ReportView<'_>) -> Vec<u8> {
    let mut out = Output::default();
    out.value(format_args!("{{\n  \"schema_version\": \"{SCHEMA}\",\n"));
    out.text("  \"tool\": \"frico-xr-probe\",\n  \"target_platform\": ");
    out.label(labels::target_platform());
    out.text(",\n");
    loader(&mut out, view.raw);
    runtime(&mut out, view);
    hmd(&mut out, view);
    stereo(&mut out, view);
    refresh(&mut out, view);
    extensions(&mut out, view);
    profiles(&mut out, view.raw);
    identity(&mut out, view.raw);
    scope(&mut out, view.raw.pico4_identity_requested);
    out.0
}

fn loader(out: &mut Output, r: &FricoXrReport) {
    out.text("  \"loader\": {\n    \"mode\": ");
    out.label(labels::loader_mode(r.loader_mode));
    out.value(format_args!(
        ",\n    \"available\": {},\n    \"status\": ",
        r.loader_available
    ));
    out.label(labels::loader_status(r.loader_status));
    out.value(format_args!(
        ",\n    \"android_init_attempted\": {},\n    \"android_init_result\": ",
        r.android_init_attempted
    ));
    out.result(r.android_init_attempted, r.android_init_result);
    out.text("\n  },\n");
}

fn runtime(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    out.value(format_args!(
        "  \"runtime\": {{\n    \"available\": {},\n    \"enumerate_extensions_result\": ",
        r.runtime_available
    ));
    out.result(
        r.has_enumerate_extensions_result,
        r.enumerate_extensions_result,
    );
    out.text(",\n    \"create_instance_result\": ");
    out.result(r.has_create_instance_result, r.create_instance_result);
    out.value(format_args!(
        ",\n    \"create_instance_fallback_minimal\": {},\n    \"negotiated_api_version\": ",
        r.create_instance_fallback_minimal
    ));
    out.optional_string(
        r.has_negotiated_api_version
            .then(|| view.api())
            .as_deref()
            .map(str::as_bytes),
    );
    out.text(",\n    \"name\": ");
    out.optional_string(
        (r.has_instance_properties && !r.pico4_identity_requested)
            .then(|| c_bytes(&r.runtime_name)),
    );
    out.text(",\n    \"version\": ");
    out.optional_string(
        r.has_instance_properties
            .then(|| view.version())
            .as_deref()
            .map(str::as_bytes),
    );
    for (key, component) in [
        ("version_major", u32::from(r.runtime_version_major)),
        ("version_minor", u32::from(r.runtime_version_minor)),
        ("version_patch", r.runtime_version_patch),
    ] {
        out.value(format_args!(",\n    \"{key}\": "));
        out.optional_value(r.has_instance_properties.then_some(component));
    }
    out.text("\n  },\n");
}

fn hmd(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    out.value(format_args!(
        "  \"hmd\": {{\n    \"available\": {},\n    \"get_system_result\": ",
        r.hmd_available
    ));
    out.result(r.has_get_system_result, r.get_system_result);
    out.text(",\n    \"system_properties_result\": ");
    out.result(r.hmd_available, r.system_properties_result);
    out.text(",\n    \"tracking_capabilities\": {\n");
    out.text("      \"scope_note\": \"Runtime-reported API flags only; does not verify live 6DoF/3DoF tracking, SLAM cameras, or pose accuracy.\"");
    for (key, flag) in view.tracking() {
        out.value(format_args!(",\n      \"{key}\": "));
        out.optional_value(tristate(flag));
    }
    out.text("\n    },\n    \"graphics_limits\": {\n");
    out.separated(
        [
            ("max_swapchain_image_width", r.max_swapchain_image_width),
            ("max_swapchain_image_height", r.max_swapchain_image_height),
            ("max_layer_count", r.max_layer_count),
        ],
        ",\n",
        |out, (key, value)| {
            out.value(format_args!("      \"{key}\": "));
            out.optional_value(r.has_system_properties.then_some(value));
        },
    );
    out.text("\n    }\n  },\n");
}

fn stereo(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    out.text("  \"stereo_view_configuration\": {\n");
    out.text("    \"scope_note\": \"Runtime-reported swapchain render recommendations only; does not measure physical panel resolution, optics, or display output.\",\n");
    out.value(format_args!(
        "    \"available\": {},\n    \"supported_view_configurations\": [",
        r.primary_stereo_available
    ));
    let configs = bounded(&r.view_configs, r.view_config_count)
        .iter()
        .copied()
        .map(labels::view_config);
    out.separated(configs, ", ", Output::label);
    out.text("],\n    \"fov_mutable\": ");
    out.optional_value(r.has_stereo_properties.then_some(r.stereo_fov_mutable));
    out.text(",\n    \"environment_blend_modes\": [");
    out.separated(view.blend_modes(), ", ", Output::label);
    out.value(format_args!(
        "],\n    \"view_count\": {},\n    \"views\": [",
        r.stereo_view_count
    ));
    if !view.views().is_empty() {
        out.text("\n");
        out.separated(view.views().iter().enumerate(), ",\n", |out, (index, v)| {
            out.text("      {");
            out.separated(
                [
                    ("index", index as u32),
                    (
                        "recommended_image_rect_width",
                        v.recommended_image_rect_width,
                    ),
                    (
                        "recommended_image_rect_height",
                        v.recommended_image_rect_height,
                    ),
                    ("max_image_rect_width", v.max_image_rect_width),
                    ("max_image_rect_height", v.max_image_rect_height),
                    (
                        "recommended_swapchain_sample_count",
                        v.recommended_swapchain_sample_count,
                    ),
                    ("max_swapchain_sample_count", v.max_swapchain_sample_count),
                ],
                ", ",
                |out, (key, value)| out.field(key, value),
            );
            out.text("}");
        });
        out.text("\n    ");
    }
    out.text("]\n  },\n");
}

fn refresh(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    out.text("  \"display_refresh_rate\": {\n");
    out.text("    \"scope_note\": \"Runtime-reported API values only (read-only); never calls xrRequestDisplayRefreshRateFB and does not verify physical panel scanout.\",\n");
    out.value(format_args!(
        "    \"extension_advertised\": {},\n    \"extension_version\": ",
        r.refresh_rate_extension_advertised
    ));
    out.optional_value(
        r.refresh_rate_extension_advertised
            .then_some(r.refresh_rate_extension_version),
    );
    out.value(format_args!(
        ",\n    \"headless_extension_advertised\": {},\n    \"query_status\": ",
        r.headless_extension_advertised
    ));
    out.label(labels::refresh_status(r.refresh_query_status));
    out.text(",\n    \"xr_result\": ");
    out.result(r.has_refresh_xr_result, r.refresh_xr_result);
    out.text(",\n    \"supported_rates_hz\": [");
    out.separated(view.rates().iter().copied(), ", ", |out, rate| {
        out.text(&hz(rate))
    });
    out.text("],\n    \"current_rate_hz\": ");
    out.optional_value(
        r.has_current_refresh_rate
            .then(|| hz(r.current_refresh_rate_hz)),
    );
    out.text("\n  },\n");
}

fn extensions(out: &mut Output, view: &ReportView<'_>) {
    let r = view.raw;
    out.value(format_args!(
        "  \"extensions\": {{\n    \"total_count\": {},\n    \"truncated\": {},\n    \"highlights\": {{\n",
        r.extension_count, r.extensions_truncated,
    ));
    out.separated(groups::GROUPS, ",\n", |out, (key, _, names)| {
        out.value(format_args!("      \"{key}\": {{\n"));
        out.separated(*names, ",\n", |out, name| {
            let version = view.extension_version(name);
            out.value(format_args!(
                "        \"{}\": {{\"supported\": {}, \"version\": ",
                ascii(name),
                version.is_some()
            ));
            out.optional_value(version);
            out.text("}");
        });
        out.text("\n      }");
    });
    out.text("\n    },\n    \"all\": [");
    if !view.extensions.is_empty() {
        out.text("\n");
        out.separated(view.extensions, ",\n", |out, entry| {
            out.text("      {\"name\": ");
            out.quoted(c_bytes(&entry.name));
            out.value(format_args!(", \"version\": {}}}", entry.version));
        });
        out.text("\n    ");
    }
    out.text("]\n  },\n");
}

fn profiles(out: &mut Output, r: &FricoXrReport) {
    out.text("  \"interaction_profile_checks\": {\n");
    out.text("    \"scope_note\": \"API schema acceptance via xrSuggestInteractionProfileBindings only; does not verify paired controllers, tracking, or live input.\",\n");
    out.text("    \"profiles\": [\n");
    out.separated(&r.profile_checks, ",\n", |out, check| {
        out.text("      {\"profile\": ");
        out.optional_string(c_label(&check.profile_path).map(CStr::to_bytes));
        out.text(", \"prerequisite\": ");
        out.optional_string(c_label(&check.prerequisite).map(CStr::to_bytes));
        out.text(", \"status\": ");
        out.label(labels::profile_status(check.status));
        out.text(", \"xr_result\": ");
        out.result(check.has_xr_result, check.xr_result);
        out.text("}");
    });
    out.text("\n    ]\n  },\n");
}

fn identity(out: &mut Output, r: &FricoXrReport) {
    if !r.pico4_identity_requested {
        return;
    }
    out.value(format_args!("  \"pico4_identity_check\": {{\n    \"requested\": true,\n    \"passed\": {},\n    \"status\": ", r.pico4_identity_passed));
    out.label(labels::pico4_identity_status(r.pico4_identity_status));
    out.text(",\n    \"matched_runtime_profile\": ");
    out.optional_string(r.pico4_identity_passed.then_some(b"pico4_monado_openxr"));
    out.text(concat!(
        ",\n    \"evidence_source\": \"openxr_loader_runtime_and_system_properties\"",
        ",\n    \"physical_tracking_or_rendering_verified\": false",
        ",\n    \"scope_note\": \"Opt-in exact match against pinned upstream pico4-monado OpenXR runtimeName and systemName via loader API only; rejects simulated, dummy, mock, unknown, and other hardware names. Identity alone does not verify physical tracking, controller input, rendering, or panel scanout; proprietary SteamVR and stock PICO OS OpenXR identities remain unverified.\"\n",
        "  },\n",
    ));
}

fn scope(out: &mut Output, identity: bool) {
    out.text(concat!(
        "  \"validation_scope\": {\n    \"verified\": [\n",
        "      \"openxr_loader_discovery_and_negotiation\",\n",
        "      \"runtime_name_version_and_api_level\",\n",
        "      \"hmd_form_factor_availability_api\",\n",
        "      \"runtime_reported_tracking_capability_flags\",\n",
        "      \"runtime_reported_stereo_view_recommended_and_max_render_sizes\",\n",
        "      \"runtime_advertised_extensions_and_interaction_profile_schemas\",\n",
        "      \"runtime_reported_refresh_rates_if_headless_supported\"",
    ));
    if identity {
        out.text(",\n      \"pico4_openxr_runtime_and_system_identity_check\"");
    }
    out.text(concat!(
        "\n    ],\n    \"not_verified\": [\n",
        "      \"live_6dof_or_3dof_pose_tracking_accuracy_or_drift\",\n",
        "      \"camera_feeds_slam_passthrough_or_room_guardian_data\",\n",
        "      \"physical_controller_pairing_button_input_or_haptics\",\n",
        "      \"graphics_session_vulkan_opengl_swapchain_rendering_or_compositor_output\",\n",
        "      \"physical_panel_resolution_optics_ipd_or_actual_scanout_refresh_rate\"\n",
        "    ],\n    \"privacy_and_safety\": {\n",
        "      \"read_only_no_settings_changes\": true,\n",
        "      \"omits_device_and_system_identifiers\": true,\n",
        "      \"no_camera_pose_or_room_queries\": true",
    ));
    if identity {
        out.text(",\n      \"omits_raw_runtime_and_system_names\": true");
    }
    out.text("\n    }\n  }\n}\n");
}
