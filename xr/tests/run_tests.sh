#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# Offline functional test suite for Frico's userspace OpenXR capability probe,
# upstream SteamVR/PICO 4 contract validator, and OpenVR 2.18+ contract fixture.
#
# Honors TMPDIR (defaults to standard OS /tmp) for disposable build outputs and
# removes all temporary build directories automatically on exit.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
XR_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
OPENXR_INCLUDE_DIR="${OPENXR_INCLUDE_DIR:-/usr/include/openxr}"
OPENVR_INCLUDE_DIR="${OPENVR_INCLUDE_DIR:-/usr/include/openvr}"
QEMU_CPU="cortex-a76"

if [[ ! -f "${OPENXR_INCLUDE_DIR}/openxr.h" ]]; then
    echo "ERROR: Khronos OpenXR headers not found at ${OPENXR_INCLUDE_DIR}/openxr.h" >&2
    exit 1
fi

SCRATCH_ROOT="${TMPDIR:-/tmp}"
mkdir -p "${SCRATCH_ROOT}"
TMPD="$(mktemp -d "${SCRATCH_ROOT%/}/frico-xr-test.XXXXXX")"
cleanup() {
    rm -rf "${TMPD}"
}
trap cleanup EXIT
echo "Using disposable scratch directory: ${TMPD}"

# Isolated include directories prevent host libc header leakage on cross-builds
mkdir -p "${TMPD}/oxr_inc" "${TMPD}/ovr_inc" "${TMPD}/empty_xdg_cfg" "${TMPD}/empty_xdg_data" "${TMPD}/empty_layers" "${TMPD}/empty_home"
ln -s "${OPENXR_INCLUDE_DIR}" "${TMPD}/oxr_inc/openxr"
if [[ -f "${OPENVR_INCLUDE_DIR}/openvr_driver.h" ]]; then
    ln -s "${OPENVR_INCLUDE_DIR}" "${TMPD}/ovr_inc/openvr"
fi

# Common isolated environment for every real OpenXR loader invocation
run_isolated() {
    env -i \
        PATH="/usr/bin:/bin" \
        HOME="${TMPD}/empty_home" \
        XDG_CONFIG_HOME="${TMPD}/empty_xdg_cfg" \
        XDG_CONFIG_DIRS="${TMPD}/empty_xdg_cfg" \
        XDG_DATA_HOME="${TMPD}/empty_xdg_data" \
        XDG_DATA_DIRS="${TMPD}/empty_xdg_data" \
        XR_API_LAYER_PATH="${TMPD}/empty_layers" \
        "$@"
}

CFLAGS_STRICT="-std=c11 -Wall -Wextra -Werror -Wpedantic -O2"
CXXFLAGS_STRICT="-std=c++17 -Wall -Wextra -Werror -O2"
CC_HOST="${CC:-gcc}"
CXX_HOST="${CXX:-g++}"

echo "=== [1/8] Building host OpenXR probe (direct + dlopen) and Khronos-ABI mock runtime ==="
${CC_HOST} ${CFLAGS_STRICT} -I"${XR_DIR}/src" -I"${TMPD}/oxr_inc" \
    "${XR_DIR}/src/frico_xr_probe.c" \
    "${XR_DIR}/src/frico_xr_json.c" \
    "${XR_DIR}/src/main_linux.c" \
    -lopenxr_loader \
    -o "${TMPD}/frico-xr-probe-direct"

${CC_HOST} ${CFLAGS_STRICT} -DFRICO_XR_DLOPEN_LOADER -I"${XR_DIR}/src" -I"${TMPD}/oxr_inc" \
    "${XR_DIR}/src/frico_xr_probe.c" \
    "${XR_DIR}/src/frico_xr_json.c" \
    "${XR_DIR}/src/main_linux.c" \
    -ldl \
    -o "${TMPD}/frico-xr-probe-dlopen"

${CC_HOST} ${CFLAGS_STRICT} -shared -fPIC -fvisibility=hidden -I"${TMPD}/oxr_inc" \
    "${XR_DIR}/tests/mock_openxr_runtime.c" \
    -o "${TMPD}/libfrico_mock_openxr_runtime.so"

EXPORTED_XR_SYMS="$(nm -D --defined-only "${TMPD}/libfrico_mock_openxr_runtime.so" | awk '$3 ~ /^xr/ {print $3}')"
if [[ "${EXPORTED_XR_SYMS}" != "xrNegotiateLoaderRuntimeInterface" ]]; then
    echo "ERROR: mock runtime exported unexpected xr* symbols: ${EXPORTED_XR_SYMS}" >&2
    exit 1
fi
echo "PASS: mock runtime exports only xrNegotiateLoaderRuntimeInterface"

cat > "${TMPD}/mock_runtime.json" <<EOF
{
  "file_format_version": "1.0.0",
  "runtime": {
    "name": "Frico Deterministic Mock OpenXR Runtime",
    "library_path": "${TMPD}/libfrico_mock_openxr_runtime.so"
  }
}
EOF

printf '{invalid json\n' > "${TMPD}/broken_runtime.json"

echo "=== [2/8] Running real libopenxr_loader.so functional tests (direct link) ==="
set +e
run_isolated XR_RUNTIME_JSON="${TMPD}/does_not_exist_runtime.json" \
    "${TMPD}/frico-xr-probe-direct" --format json > "${TMPD}/no_runtime.json" 2> "${TMPD}/no_runtime.err"
RC_NO_RT=$?
set -e
if [[ "${RC_NO_RT}" -ne 1 ]]; then
    echo "ERROR: expected exit 1 for missing runtime, got ${RC_NO_RT}" >&2
    exit 1
fi

set +e
run_isolated XR_RUNTIME_JSON="${TMPD}/broken_runtime.json" \
    "${TMPD}/frico-xr-probe-direct" --format json > "${TMPD}/broken_runtime_out.json" 2> "${TMPD}/broken_runtime.err"
RC_BROKEN=$?
set -e
if [[ "${RC_BROKEN}" -ne 1 ]]; then
    echo "ERROR: expected exit 1 for malformed runtime manifest, got ${RC_BROKEN}" >&2
    exit 1
fi

for profile in steam_frame_ref pico4_baseline hmd_unavailable no_headless headless_refresh_error three_dof_only monado_simulated_hmd; do
    run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="${profile}" \
        "${TMPD}/frico-xr-probe-direct" --format json > "${TMPD}/${profile}.json"
done

run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="steam_frame_ref" \
    "${TMPD}/frico-xr-probe-direct" --format json --no-headless-refresh > "${TMPD}/opt_no_refresh.json"

run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="steam_frame_ref" \
    "${TMPD}/frico-xr-probe-direct" --format json --api-version 1.0 > "${TMPD}/opt_api_1_0.json"

run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="steam_frame_ref" \
    "${TMPD}/frico-xr-probe-direct" --format text > "${TMPD}/steam_frame_ref.txt"

# Opt-in --require-pico4 positive and fail-closed negative runs via real libopenxr_loader.so
for profile in pico4_monado_identity pico4_monado_git_tag; do
    run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="${profile}" \
        "${TMPD}/frico-xr-probe-direct" --format json --require-pico4 > "${TMPD}/req_${profile}.json"
done

run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="pico4_monado_identity" \
    "${TMPD}/frico-xr-probe-direct" --format text --require-pico4 > "${TMPD}/req_pico4_monado_identity.txt"

for profile in \
    monado_simulated_hmd \
    monado_dummy_hmd \
    monado_pico4_simulated \
    mock_claims_pico4 \
    pico4_baseline \
    monado_pico4_pro \
    monado_pico4_ultra \
    monado_pico4_slam_serial \
    monado_bare_pico4 \
    monado_untagged_runtime \
    steamvr_unverified_pico4 \
    canary_raw_names \
    monado_empty_system_name \
    monado_control_char_system_name \
    monado_non_nul_system_name \
    monado_sys_props_error \
    monado_inst_props_error \
    hmd_unavailable; do
    set +e
    run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" \
        FRICO_MOCK_PROFILE="${profile}" \
        SIMULATED_ENABLE="false" \
        "${TMPD}/frico-xr-probe-direct" --format json --require-pico4 \
        > "${TMPD}/req_${profile}.json" 2> "${TMPD}/req_${profile}.err"
    RC_REQ=$?
    set -e
    if [[ "${RC_REQ}" -ne 1 ]]; then
        echo "ERROR: expected exit 1 for --require-pico4 profile=${profile}, got ${RC_REQ}" >&2
        exit 1
    fi
done

set +e
run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="canary_raw_names" \
    "${TMPD}/frico-xr-probe-direct" --format text --require-pico4 > "${TMPD}/req_canary_raw_names.txt" 2> "${TMPD}/req_canary_raw_names.err"
RC_CANARY_TXT=$?
set -e
if [[ "${RC_CANARY_TXT}" -ne 1 ]]; then
    echo "ERROR: expected exit 1 for --require-pico4 text canary_raw_names, got ${RC_CANARY_TXT}" >&2
    exit 1
fi

set +e
run_isolated XR_RUNTIME_JSON="${TMPD}/does_not_exist_runtime.json" \
    "${TMPD}/frico-xr-probe-direct" --format json --require-pico4 \
    > "${TMPD}/req_no_runtime.json" 2> "${TMPD}/req_no_runtime.err"
RC_REQ_NORT=$?
set -e
if [[ "${RC_REQ_NORT}" -ne 1 ]]; then
    echo "ERROR: expected exit 1 for --require-pico4 missing runtime, got ${RC_REQ_NORT}" >&2
    exit 1
fi

echo "=== [3/8] Running real libopenxr_loader.so functional tests (dlopen indirect link) ==="
run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="steam_frame_ref" \
    "${TMPD}/frico-xr-probe-dlopen" --format json > "${TMPD}/dlopen_steam_frame.json"

run_isolated XR_RUNTIME_JSON="${TMPD}/mock_runtime.json" FRICO_MOCK_PROFILE="pico4_monado_identity" \
    "${TMPD}/frico-xr-probe-dlopen" --format json --require-pico4 > "${TMPD}/dlopen_req_pico4.json"

set +e
run_isolated "${TMPD}/frico-xr-probe-dlopen" --loader "/nonexistent/libopenxr_loader.so" --format json \
    > "${TMPD}/dlopen_missing.json" 2> "${TMPD}/dlopen_missing.err"
RC_DL_MISS=$?
set -e
if [[ "${RC_DL_MISS}" -ne 1 ]]; then
    echo "ERROR: expected exit 1 for missing dlopen loader, got ${RC_DL_MISS}" >&2
    exit 1
fi

set +e
run_isolated "${TMPD}/frico-xr-probe-dlopen" --loader "/nonexistent/libopenxr_loader.so" --format json --require-pico4 \
    > "${TMPD}/dlopen_req_missing.json" 2> "${TMPD}/dlopen_req_missing.err"
RC_DL_REQ_MISS=$?
set -e
if [[ "${RC_DL_REQ_MISS}" -ne 1 ]]; then
    echo "ERROR: expected exit 1 for --require-pico4 missing dlopen loader, got ${RC_DL_REQ_MISS}" >&2
    exit 1
fi

echo "=== [4/8] Validating JSON reports, privacy/canary guards, and compare_reports.py ==="
python3 "${XR_DIR}/tools/compare_reports.py" \
    "${TMPD}/steam_frame_ref.json" "${TMPD}/pico4_baseline.json" \
    --format json > "${TMPD}/diff_ref_vs_pico4.json"

python3 "${XR_DIR}/tools/compare_reports.py" \
    "${TMPD}/steam_frame_ref.json" "${TMPD}/pico4_baseline.json" \
    --format text > "${TMPD}/diff_ref_vs_pico4.txt"

python3 "${XR_DIR}/tools/compare_reports.py" \
    "${TMPD}/steam_frame_ref.json" "${TMPD}/no_runtime.json" \
    --format json > "${TMPD}/diff_ref_vs_nort.json"

python3 "${XR_DIR}/tools/compare_reports.py" \
    "${TMPD}/steam_frame_ref.json" "${TMPD}/hmd_unavailable.json" \
    --format text > "${TMPD}/diff_ref_vs_nohmd.txt"

python3 - "${TMPD}" <<'PY'
import json
import sys
from pathlib import Path

tmp = Path(sys.argv[1])

def load(name: str) -> dict:
    raw = (tmp / name).read_text(encoding="utf-8")
    for forbidden in (
        "CANARY-SERIAL-DO-NOT-LEAK",
        "998877",
        "3735892305",
        "dead5151",
        "5eedbeef",
        "6840331637184746872",
        str(tmp),
        "/nonexistent/libopenxr_loader.so",
    ):
        assert forbidden.lower() not in raw.lower(), f"Forbidden token {forbidden!r} leaked in {name}"
    return json.loads(raw)

no_rt = load("no_runtime.json")
assert no_rt["loader"]["available"] is True
assert no_rt["loader"]["mode"] == "direct"
assert no_rt["runtime"]["available"] is False
assert no_rt["runtime"]["enumerate_extensions_result"] in (
    "XR_ERROR_FILE_ACCESS_ERROR",
    "XR_ERROR_RUNTIME_UNAVAILABLE",
)
assert no_rt["hmd"]["available"] is False
assert no_rt["display_refresh_rate"]["query_status"] == "skipped_no_runtime"

broken = load("broken_runtime_out.json")
assert broken["loader"]["available"] is True
assert broken["runtime"]["available"] is False
assert broken["runtime"]["enumerate_extensions_result"] in (
    "XR_ERROR_FILE_CONTENTS_INVALID",
    "XR_ERROR_RUNTIME_UNAVAILABLE",
)

sf = load("steam_frame_ref.json")
assert sf["runtime"]["available"] is True
assert sf["runtime"]["name"] == "Frico Mock SteamFrame Ref"
assert sf["runtime"]["version"] == "2.19.0"
assert sf["runtime"]["negotiated_api_version"] == "1.1"
assert sf["hmd"]["available"] is True
assert sf["hmd"]["tracking_capabilities"]["orientation_tracking"] is True
assert sf["hmd"]["tracking_capabilities"]["position_tracking"] is True
assert sf["hmd"]["tracking_capabilities"]["hand_tracking_supported"] is True
assert sf["hmd"]["tracking_capabilities"]["eye_gaze_interaction_supported"] is True
assert sf["hmd"]["tracking_capabilities"]["user_presence_supported"] is True
assert sf["stereo_view_configuration"]["available"] is True
assert sf["stereo_view_configuration"]["view_count"] == 2
assert sf["stereo_view_configuration"]["views"][0]["recommended_image_rect_width"] == 2160
assert sf["stereo_view_configuration"]["views"][0]["max_image_rect_width"] == 4096
assert sf["stereo_view_configuration"]["environment_blend_modes"] == ["OPAQUE", "ALPHA_BLEND"]
assert sf["display_refresh_rate"]["extension_advertised"] is True
assert sf["display_refresh_rate"]["query_status"] == "enumerated_headless"
assert sf["display_refresh_rate"]["supported_rates_hz"] == [72.0, 90.0, 120.0, 144.0]
assert sf["display_refresh_rate"]["current_rate_hz"] == 90.0
sf_profiles = {p["profile"]: p["status"] for p in sf["interaction_profile_checks"]["profiles"]}
assert sf_profiles["/interaction_profiles/khr/simple_controller"] == "accepted"
assert sf_profiles["/interaction_profiles/bytedance/pico4_controller"] == "accepted"
assert sf_profiles["/interaction_profiles/valve/index_controller"] == "accepted"
assert sf_profiles["/interaction_profiles/khr/generic_controller"] == "accepted"
assert sf["validation_scope"]["privacy_and_safety"]["read_only_no_settings_changes"] is True
assert sf["validation_scope"]["privacy_and_safety"]["omits_device_and_system_identifiers"] is True

p4 = load("pico4_baseline.json")
assert p4["runtime"]["available"] is True
assert p4["runtime"]["name"] == "Frico Mock PICO4 Baseline"
assert p4["runtime"]["version"] == "5.11.0"
assert p4["runtime"]["negotiated_api_version"] == "1.0"
assert p4["hmd"]["tracking_capabilities"]["hand_tracking_supported"] is True
assert p4["hmd"]["tracking_capabilities"]["eye_gaze_interaction_supported"] is False
assert p4["hmd"]["tracking_capabilities"]["user_presence_supported"] is None
assert p4["stereo_view_configuration"]["views"][0]["recommended_image_rect_width"] == 2160
assert p4["stereo_view_configuration"]["views"][0]["max_image_rect_width"] == 3120
assert p4["stereo_view_configuration"]["environment_blend_modes"] == ["OPAQUE"]
assert p4["display_refresh_rate"]["supported_rates_hz"] == [72.0, 90.0]
assert p4["display_refresh_rate"]["current_rate_hz"] == 72.0
assert p4["extensions"]["highlights"]["controller_interaction"]["XR_BD_controller_interaction"]["supported"] is True
p4_profiles = {p["profile"]: p["status"] for p in p4["interaction_profile_checks"]["profiles"]}
assert p4_profiles["/interaction_profiles/bytedance/pico4_controller"] == "accepted"
assert p4_profiles["/interaction_profiles/valve/index_controller"] == "unsupported"
assert p4_profiles["/interaction_profiles/khr/generic_controller"] == "skipped_missing_extension"

nh = load("hmd_unavailable.json")
assert nh["runtime"]["available"] is True
assert nh["hmd"]["available"] is False
assert nh["hmd"]["get_system_result"] == "XR_ERROR_FORM_FACTOR_UNAVAILABLE"
assert nh["display_refresh_rate"]["query_status"] == "skipped_no_hmd"
assert nh["extensions"]["total_count"] > 0

nhl = load("no_headless.json")
assert nhl["display_refresh_rate"]["extension_advertised"] is True
assert nhl["display_refresh_rate"]["headless_extension_advertised"] is False
assert nhl["display_refresh_rate"]["query_status"] == "skipped_extension_unavailable"
assert nhl["stereo_view_configuration"]["fov_mutable"] is True
assert nhl["stereo_view_configuration"]["views"][0]["recommended_image_rect_width"] == 1832

re_rep = load("headless_refresh_error.json")
assert re_rep["hmd"]["available"] is True
assert re_rep["display_refresh_rate"]["query_status"] == "query_failed"
assert re_rep["display_refresh_rate"]["xr_result"] == "XR_ERROR_FEATURE_UNSUPPORTED"

td = load("three_dof_only.json")
assert td["hmd"]["tracking_capabilities"]["orientation_tracking"] is True
assert td["hmd"]["tracking_capabilities"]["position_tracking"] is False
assert td["stereo_view_configuration"]["views"][0]["recommended_image_rect_width"] == 1440

opt_nr = load("opt_no_refresh.json")
assert opt_nr["display_refresh_rate"]["query_status"] == "skipped_by_option"
assert opt_nr["display_refresh_rate"]["supported_rates_hz"] == []

opt_10 = load("opt_api_1_0.json")
assert opt_10["runtime"]["negotiated_api_version"] == "1.0"
opt_10_profiles = {p["profile"]: p["status"] for p in opt_10["interaction_profile_checks"]["profiles"]}
assert opt_10_profiles["/interaction_profiles/bytedance/pico4_controller"] == "skipped_missing_extension"

txt = (tmp / "steam_frame_ref.txt").read_text(encoding="utf-8")
assert "NOT live tracking" in txt
assert "NOT physical panel validation" in txt
assert "NOT live controller input" in txt
assert "CANARY-SERIAL-DO-NOT-LEAK" not in txt

dl_sf = load("dlopen_steam_frame.json")
assert dl_sf["loader"]["mode"] == "dlopen"
assert dl_sf["loader"]["available"] is True
assert dl_sf["runtime"]["name"] == "Frico Mock SteamFrame Ref"
assert dl_sf["display_refresh_rate"]["supported_rates_hz"] == [72.0, 90.0, 120.0, 144.0]

dl_miss = load("dlopen_missing.json")
assert dl_miss["loader"]["mode"] == "dlopen"
assert dl_miss["loader"]["available"] is False
assert dl_miss["loader"]["status"] == "open_failed"
assert dl_miss["runtime"]["available"] is False

diff = json.loads((tmp / "diff_ref_vs_pico4.json").read_text(encoding="utf-8"))
assert diff["stereo_view_configuration"]["recommended_sizes_match"] is True
assert diff["display_refresh_rate"]["shared_rates_hz"] == [72.0, 90.0]
assert "XR_BD_controller_interaction" in diff["extensions"]["only_in_target"]
assert "XR_KHR_generic_controller" in diff["extensions"]["only_in_reference"]
diff_txt = (tmp / "diff_ref_vs_pico4.txt").read_text(encoding="utf-8")
assert "XR_BD_controller_interaction" in diff_txt
assert "NOT live tracking" in diff_txt

diff_nort = json.loads((tmp / "diff_ref_vs_nort.json").read_text(encoding="utf-8"))
assert diff_nort["target"]["runtime_available"] is False
assert diff_nort["target"]["hmd_available"] is False
assert diff_nort["extensions"]["target_count"] == 0

diff_nohmd = (tmp / "diff_ref_vs_nohmd.txt").read_text(encoding="utf-8")
assert "hmd=False" in diff_nohmd

def check(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"ASSERTION FAILED: {msg}")

# Default mode must preserve simulated profile behavior and omit pico4_identity_check.
sim_default = load("monado_simulated_hmd.json")
check(sim_default["runtime"]["available"] is True, "sim_default runtime available")
check(sim_default["runtime"]["name"] == "Monado(XRT) by Collabora et al 'v25.1.0'", "sim_default runtime name")
check(sim_default["hmd"]["available"] is True, "sim_default hmd available")
check("pico4_identity_check" not in sim_default, "default report omits pico4_identity_check")
check("pico4_identity_check" not in sf, "steam_frame_ref default report omits pico4_identity_check")

# Opt-in --require-pico4 positive and fail-closed negative assertions + raw-name redaction.
req_forbidden_global = (
    "Monado(XRT)",
    "Collabora",
    "v25.1.0",
    "g1234abc",
    "Monado: PICO 4",
    "Monado: Simulated HMD",
    "Monado: Dummy HMD",
    "PICO 4 Simulated",
    "PICO 4 Pro",
    "PICO 4 Ultra",
    "(SLAM)",
    "Frico Mock",
    "SteamVR/OpenXR",
    "CANARY-RT",
    "CANARY-SYS",
    "/secret/home",
    "SN778899",
    "/dev/hmd",
    "ROOM-UUID-4455",
    "XXXXXXXX",
)

def load_req_json(name: str) -> dict:
    data = load(name)
    raw = (tmp / name).read_text(encoding="utf-8")
    for token in req_forbidden_global:
        check(token not in raw, f"raw token {token!r} leaked in {name}")
    check(data["runtime"]["name"] is None, f"{name}: runtime.name must be null in --require-pico4 mode")
    check(
        data["validation_scope"]["privacy_and_safety"].get("omits_raw_runtime_and_system_names") is True,
        f"{name}: omits_raw_runtime_and_system_names must be true",
    )
    pic = data.get("pico4_identity_check")
    check(isinstance(pic, dict), f"{name}: pico4_identity_check object missing")
    check(pic["requested"] is True, f"{name}: requested must be true")
    check(pic["evidence_source"] == "openxr_loader_runtime_and_system_properties", f"{name}: evidence_source")
    check(pic["physical_tracking_or_rendering_verified"] is False, f"{name}: physical proof must be false")
    return data

for pos_name in ("req_pico4_monado_identity.json", "req_pico4_monado_git_tag.json", "dlopen_req_pico4.json"):
    rep = load_req_json(pos_name)
    pic = rep["pico4_identity_check"]
    check(pic["passed"] is True, f"{pos_name}: expected passed=True")
    check(pic["status"] == "matched_pico4_monado", f"{pos_name}: expected matched_pico4_monado")
    check(pic["matched_runtime_profile"] == "pico4_monado_openxr", f"{pos_name}: matched_runtime_profile")

req_pos_txt = (tmp / "req_pico4_monado_identity.txt").read_text(encoding="utf-8")
check("PICO 4 Identity Check (--require-pico4, opt-in):" in req_pos_txt, "text header present")
check("passed:          true" in req_pos_txt, "text passed=true")
check("status:          matched_pico4_monado" in req_pos_txt, "text status matched")
check("name=<omitted>" in req_pos_txt, "text runtime name omitted")
for token in req_forbidden_global:
    check(token not in req_pos_txt, f"raw token {token!r} leaked in req_pico4_monado_identity.txt")

expected_negatives = {
    "req_monado_simulated_hmd.json": "rejected_simulated",
    "req_monado_dummy_hmd.json": "rejected_simulated",
    "req_monado_pico4_simulated.json": "rejected_simulated",
    "req_mock_claims_pico4.json": "rejected_simulated",
    "req_pico4_baseline.json": "rejected_simulated",
    "req_monado_pico4_pro.json": "rejected_unrecognized",
    "req_monado_pico4_ultra.json": "rejected_unrecognized",
    "req_monado_pico4_slam_serial.json": "rejected_unrecognized",
    "req_monado_bare_pico4.json": "rejected_unrecognized",
    "req_monado_untagged_runtime.json": "rejected_unrecognized",
    "req_steamvr_unverified_pico4.json": "rejected_unrecognized",
    "req_canary_raw_names.json": "rejected_unrecognized",
    "req_monado_empty_system_name.json": "failed_missing_properties",
    "req_monado_control_char_system_name.json": "failed_missing_properties",
    "req_monado_non_nul_system_name.json": "failed_missing_properties",
    "req_monado_sys_props_error.json": "failed_missing_properties",
    "req_monado_inst_props_error.json": "failed_missing_properties",
    "req_hmd_unavailable.json": "failed_no_hmd",
    "req_no_runtime.json": "failed_no_runtime",
    "dlopen_req_missing.json": "failed_no_runtime",
}
for fname, expected_status in expected_negatives.items():
    rep = load_req_json(fname)
    pic = rep["pico4_identity_check"]
    check(pic["passed"] is False, f"{fname}: expected passed=False")
    check(pic["status"] == expected_status, f"{fname}: expected {expected_status!r}, got {pic['status']!r}")
    check(pic["matched_runtime_profile"] is None, f"{fname}: matched_runtime_profile must be None")

req_canary_txt = (tmp / "req_canary_raw_names.txt").read_text(encoding="utf-8")
check("passed:          false" in req_canary_txt, "canary text passed=false")
check("status:          rejected_unrecognized" in req_canary_txt, "canary text status")
for token in req_forbidden_global:
    check(token not in req_canary_txt, f"raw token {token!r} leaked in req_canary_raw_names.txt")

print("PASS: all host OpenXR loader, mock profile, --require-pico4, privacy guard, and diff assertions succeeded")
PY

echo "=== [5/8] Checking OpenXR Linux ARM64 cross-build and qemu-aarch64 execution ==="
if command -v zig >/dev/null 2>&1; then
    export ZIG_LOCAL_CACHE_DIR="${TMPD}/zig-local"
    export ZIG_GLOBAL_CACHE_DIR="${TMPD}/zig-global"

    zig cc -target aarch64-linux-gnu.2.31 ${CFLAGS_STRICT} -DFRICO_XR_DLOPEN_LOADER \
        -I"${XR_DIR}/src" -I"${TMPD}/oxr_inc" \
        "${XR_DIR}/src/frico_xr_probe.c" \
        "${XR_DIR}/src/frico_xr_json.c" \
        "${XR_DIR}/src/main_linux.c" \
        -ldl \
        -o "${TMPD}/frico-xr-probe-aarch64-linux-gnu"

    FILE_ARM64="$(file "${TMPD}/frico-xr-probe-aarch64-linux-gnu")"
    echo "Built: ${FILE_ARM64}"
    echo "${FILE_ARM64}" | grep -q "ELF 64-bit LSB"
    echo "${FILE_ARM64}" | grep -q "ARM aarch64"

    if command -v qemu-aarch64 >/dev/null 2>&1; then
        zig cc -target aarch64-linux-musl -static ${CFLAGS_STRICT} -DFRICO_XR_DLOPEN_LOADER \
            -I"${XR_DIR}/src" -I"${TMPD}/oxr_inc" \
            "${XR_DIR}/src/frico_xr_probe.c" \
            "${XR_DIR}/src/frico_xr_json.c" \
            "${XR_DIR}/tests/mock_openxr_runtime.c" \
            "${XR_DIR}/tests/test_aarch64_harness.c" \
            -o "${TMPD}/test_aarch64_harness"
        qemu-aarch64 -cpu "${QEMU_CPU}" "${TMPD}/test_aarch64_harness"
    else
        echo "SKIP: qemu-aarch64 not found; skipped OpenXR ARM64 emulated execution"
    fi
else
    echo "SKIP: zig not found; skipped Linux ARM64 cross-compile check"
fi

echo "=== [6/8] Checking supplementary Android arm64-v8a (PICO OS baseline) NDK build ==="
ANDROID_CLANG=""
if [[ -n "${ANDROID_NDK_HOME:-}" && -x "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang" ]]; then
    ANDROID_CLANG="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
else
    for candidate in "${HOME}/Android/Sdk/ndk"/*/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang; do
        if [[ -x "${candidate}" ]]; then
            ANDROID_CLANG="${candidate}"
            break
        fi
    done
fi

if [[ -n "${ANDROID_CLANG}" ]]; then
    "${ANDROID_CLANG}" -shared -fPIC ${CFLAGS_STRICT} \
        -DXR_USE_PLATFORM_ANDROID -DFRICO_XR_DLOPEN_LOADER \
        -I"${XR_DIR}/src" -I"${TMPD}/oxr_inc" \
        "${XR_DIR}/src/frico_xr_probe.c" \
        "${XR_DIR}/src/frico_xr_json.c" \
        "${XR_DIR}/android/frico_xr_android_jni.c" \
        -ldl \
        -o "${TMPD}/libfrico_xr_probe.so"

    FILE_AND="$(file "${TMPD}/libfrico_xr_probe.so")"
    echo "Built: ${FILE_AND}"
    echo "${FILE_AND}" | grep -q "ELF 64-bit LSB shared object"
    echo "${FILE_AND}" | grep -q "ARM aarch64"
    nm -D --defined-only "${TMPD}/libfrico_xr_probe.so" | grep -q "Java_dev_frico_xr_FricoXrProbe_nativeRunProbeJson"
    echo "PASS: Android arm64-v8a JNI library compiled and exports nativeRunProbeJson"
else
    echo "SKIP: Android NDK aarch64-linux-android29-clang not found; skipped Android baseline compile check"
fi

echo "=== [7/8] Testing OpenVR 2.18 contract fixture & pinned 2026.12.6 SteamVR contracts ==="
if [[ -f "${OPENVR_INCLUDE_DIR}/openvr_driver.h" ]]; then
    ${CC_HOST} ${CFLAGS_STRICT} -fPIC -c \
        -I"${XR_DIR}/bridge" \
        "${XR_DIR}/bridge/frico_pico4_contract.c" \
        -o "${TMPD}/frico_pico4_contract.o"

    ${CXX_HOST} ${CXXFLAGS_STRICT} -shared -fPIC -fvisibility=hidden \
        -I"${XR_DIR}/bridge" -isystem "${TMPD}/ovr_inc" \
        "${XR_DIR}/bridge/frico_pico4_openvr_bridge.cpp" \
        "${TMPD}/frico_pico4_contract.o" \
        -lm \
        -o "${TMPD}/libfrico_pico4_openvr_bridge.so"

    nm -D --defined-only "${TMPD}/libfrico_pico4_openvr_bridge.so" | grep -q " T HmdDriverFactory$"
    echo "PASS: libfrico_pico4_openvr_bridge.so (test fixture) exports HmdDriverFactory"

    ${CXX_HOST} ${CXXFLAGS_STRICT} \
        -I"${XR_DIR}/bridge" -isystem "${TMPD}/ovr_inc" \
        "${XR_DIR}/tests/test_openvr_bridge.cpp" \
        "${TMPD}/frico_pico4_contract.o" \
        -ldl -lm \
        -o "${TMPD}/test_openvr_bridge"

    "${TMPD}/test_openvr_bridge" "${TMPD}/libfrico_pico4_openvr_bridge.so" "${TMPD}"
else
    echo "SKIP: openvr_driver.h not found at ${OPENVR_INCLUDE_DIR}; skipped OpenVR fixture build/test"
fi

python3 "${XR_DIR}/bridge/validate_steamvr_contract.py" \
    --self-test \
    --fixture-dir "${XR_DIR}/tests/fixtures/overpressure-2026.12.6"

python3 "${XR_DIR}/tools/real_monado_openxr_diag.py" self-test
python3 "${XR_DIR}/tools/real_monado_service_diag.py" self-test

${CC_HOST} ${CFLAGS_STRICT} \
    "${XR_DIR}/tests/frico_xr_sandbox_exec.c" \
    -o "${TMPD}/frico-xr-sandbox-exec"
${CC_HOST} ${CFLAGS_STRICT} -I"${TMPD}/oxr_inc" \
    "${XR_DIR}/tests/frico_xr_headless_session_check.c" \
    -ldl -lm -o "${TMPD}/frico-xr-headless-session-check"
echo "PASS: sandbox supervisor and headless session check compile cleanly on host"

echo "=== [8/8] Checking PICO 4 OpenVR fixture Linux ARM64 cross-build & qemu-aarch64 contract test ==="
if command -v zig >/dev/null 2>&1; then
    export ZIG_LOCAL_CACHE_DIR="${TMPD}/zig-local"
    export ZIG_GLOBAL_CACHE_DIR="${TMPD}/zig-global"

    zig cc -target aarch64-linux-gnu.2.31 ${CFLAGS_STRICT} -I"${TMPD}/oxr_inc" \
        "${XR_DIR}/tests/frico_xr_headless_session_check.c" \
        -ldl -lm -o "${TMPD}/frico-xr-headless-session-check-aarch64"
    file "${TMPD}/frico-xr-headless-session-check-aarch64" | grep -q "ARM aarch64"
    echo "PASS: frico-xr-headless-session-check-aarch64 cross-compiled cleanly"

    if [[ -f "${OPENVR_INCLUDE_DIR}/openvr_driver.h" ]]; then
        zig cc -target aarch64-linux-gnu.2.31 ${CFLAGS_STRICT} -fPIC -c \
            -I"${XR_DIR}/bridge" \
            "${XR_DIR}/bridge/frico_pico4_contract.c" \
            -o "${TMPD}/frico_pico4_contract_arm64.o"

        zig c++ -target aarch64-linux-gnu.2.31 ${CXXFLAGS_STRICT} -shared -fPIC -fvisibility=hidden \
            -I"${XR_DIR}/bridge" -isystem "${TMPD}/ovr_inc" \
            "${XR_DIR}/bridge/frico_pico4_openvr_bridge.cpp" \
            "${TMPD}/frico_pico4_contract_arm64.o" \
            -lm \
            -o "${TMPD}/libfrico_pico4_openvr_fixture_arm64.so"

        FILE_OVR_ARM64="$(file "${TMPD}/libfrico_pico4_openvr_fixture_arm64.so")"
        echo "Built: ${FILE_OVR_ARM64}"
        echo "${FILE_OVR_ARM64}" | grep -q "ELF 64-bit LSB shared object"
        echo "${FILE_OVR_ARM64}" | grep -q "ARM aarch64"
        nm -D --defined-only "${TMPD}/libfrico_pico4_openvr_fixture_arm64.so" | grep -q " T HmdDriverFactory$"
        echo "PASS: libfrico_pico4_openvr_fixture_arm64.so (ARM64 OpenVR 2.18 fixture) exports HmdDriverFactory"
    fi

    if command -v qemu-aarch64 >/dev/null 2>&1; then
        zig cc -target aarch64-linux-musl -static ${CFLAGS_STRICT} \
            -I"${XR_DIR}/bridge" \
            "${XR_DIR}/bridge/frico_pico4_contract.c" \
            "${XR_DIR}/tests/test_pico4_contract_aarch64.c" \
            -lm \
            -o "${TMPD}/test_pico4_contract_aarch64"
        qemu-aarch64 -cpu "${QEMU_CPU}" "${TMPD}/test_pico4_contract_aarch64"
    fi
else
    echo "SKIP: zig not found; skipped ARM64 OpenVR fixture cross-build"
fi

echo "=== ALL FRICO XR TESTS PASSED ==="
