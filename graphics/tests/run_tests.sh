#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# Offline, host-GPU-isolated test suite for Frico's `graphics/` subtree.
#
# Guarantees:
#   - Uses explicit Mesa lavapipe ICD only (never touches host GPU or display).
#   - Stages all disposable builds/caches under ${TMPDIR:-/tmp} and cleans them
#     unconditionally on exit.
#   - Never claims hardware Turnip/Adreno 650/SteamVR/scanout pass from
#     software lavapipe or synthetic fixtures.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GFX_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
VULKAN_INCLUDE_DIR="${VULKAN_INCLUDE_DIR:-/usr/include/vulkan}"
LVP_ICD="${LVP_ICD:-/usr/share/vulkan/icd.d/lvp_icd.json}"
PYTHON_CHECK="${PYTHON:-python3}"
QEMU_CPU="cortex-a76"

if [[ ! -f "${VULKAN_INCLUDE_DIR}/vulkan.h" ]]; then
    echo "ERROR: Khronos Vulkan headers not found at ${VULKAN_INCLUDE_DIR}/vulkan.h" >&2
    exit 1
fi
if [[ ! -f "${LVP_ICD}" ]]; then
    echo "ERROR: Mesa lavapipe ICD manifest not found at ${LVP_ICD}" >&2
    exit 1
fi

SCRATCH_PARENT="${TMPDIR:-/tmp}"
mkdir -p "${SCRATCH_PARENT}"
TMPD="$(mktemp -d "${SCRATCH_PARENT%/}/frico-gfx-test.XXXXXX")"
cleanup() {
    rm -rf "${TMPD}"
}
trap cleanup EXIT
echo "Using disposable scratch directory: ${TMPD}"

cc -std=c11 -Wall -Wextra -Werror "${SCRIPT_DIR}/test_proof_kms.c" -o "${TMPD}/test-proof-kms"
"${TMPD}/test-proof-kms"

# Only the explicit CPU ICD manifest is visible. An absent manifest stays absent.
run_with_icd() {
    local manifest="$1" binary="$2"
    shift 2
    local -a icd_bind=()
    if [[ -f "$manifest" ]]; then icd_bind=(--ro-bind "$manifest" /icd.json); fi
    bwrap --unshare-all --die-with-parent --clearenv \
        --ro-bind /usr/lib /usr/lib --ro-bind-try /usr/lib64 /usr/lib64 \
        --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
        --dev /dev --proc /proc --tmpfs /tmp \
        --ro-bind "${GFX_DIR}/tests/fixtures" "${GFX_DIR}/tests/fixtures" \
        --ro-bind "$binary" /check "${icd_bind[@]}" --chdir / \
        --setenv HOME /tmp --setenv XDG_CONFIG_HOME /tmp \
        --setenv XDG_CACHE_HOME /tmp --setenv XDG_DATA_HOME /tmp \
        --setenv VK_DRIVER_FILES /icd.json --setenv VK_ICD_FILENAMES /icd.json \
        --setenv VK_LOADER_LAYERS_DISABLE '~all~' /check "$@"
}

run_lavapipe_isolated() {
    run_with_icd "${LVP_ICD}" "$@"
}

echo "=== [1/7] Verifying GLSL -> SPIR-V reproducibility & spirv-val ==="
if command -v glslangValidator >/dev/null 2>&1; then
    "${PYTHON_CHECK}" -B "${GFX_DIR}/tools/gen_shader_header.py" \
        --vert "${GFX_DIR}/shaders/stereo_eye.vert" \
        --frag "${GFX_DIR}/shaders/stereo_eye.frag" \
        --out "${TMPD}/frico_stereo_shaders.regen.h" \
        --scratch-dir "${TMPD}"
    diff -u "${GFX_DIR}/src/frico_stereo_shaders.h" "${TMPD}/frico_stereo_shaders.regen.h"
    echo "PASS: embedded SPIR-V header matches GLSL sources and passes spirv-val"
else
    echo "SKIP: glslangValidator not found; using checked-in SPIR-V header"
fi

echo "=== [2/7] Building host frico-gfx-check (direct -lvulkan and dlopen) ==="
make -C "${GFX_DIR}" linux linux-dlopen OUT_DIR="${TMPD}"
bash "${GFX_DIR}/native/build.sh" host-nextest "${TMPD}"
readelf -d "${TMPD}/frico-gfx-check" | grep 'Shared library: \[libvulkan.so.1\]' >/dev/null
if readelf -d "${TMPD}/frico-gfx-check-dlopen" | grep 'Shared library: \[libvulkan' >/dev/null; then
    echo "ERROR: dlopen mode must not link the Vulkan loader" >&2
    exit 1
fi
echo "PASS: built direct and dlopen host binaries cleanly"

echo "=== [3/7] Real Vulkan loader + isolated Mesa lavapipe 4320x2160 stereo render + readback ==="
for bin in "${TMPD}/frico-gfx-check" "${TMPD}/frico-gfx-check-dlopen"; do
    out_json="${TMPD}/$(basename "${bin}").lavapipe.json"
    run_lavapipe_isolated "${bin}" --mode lavapipe-test > "${out_json}"
    "${PYTHON_CHECK}" -IB - "${out_json}" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
data = json.load(open(sys.argv[1]))
req(data["schema_version"] == 2, data["schema_version"])
req(data["mode"] == "lavapipe-test", data["mode"])
req(data["verdict"] == "software_lavapipe_only", data["verdict"])
req(data["gpu_offscreen_ready"] is False, "gpu_offscreen_ready")
req(data["live_display_mode_advertised"] is False, "live_display_mode_advertised")
req(data["hardware_ready"] is False, "hardware_ready")
req(data["scanout_verified"] is False, "scanout_verified")
req(data["software_test_passed"] is True, "software_test_passed")
req(data["vulkan_loaded"] is True, "vulkan_loaded")
req(len(data["devices"]) == 1, data["devices"])
dev = data["devices"][0]
req(dev["path_class"] == "software_lavapipe", dev)
req(dev["driver_id"] == 13 and dev["device_type"] == "cpu", dev)
req_order = [
    "VK_KHR_external_memory_fd",
    "VK_EXT_external_memory_dma_buf",
    "VK_KHR_external_semaphore_fd",
    "VK_EXT_robustness2",
]
for ge in (dev["gamescope_required_extensions"], data["gamescope_required_extensions"]):
    req(ge["scope"] == "required_extensions_only", ge)
    req(ge["queried"] is True and ge["device_extensions_enum_result"] == 0, ge)
    req(ge["device_extension_count"] > 0, ge)
    expected_missing = [name for name in req_order if ge["required"][name] is False]
    for name in req_order:
        req(isinstance(ge["required"][name], bool), (name, ge))
        req(dev["extensions"][name] is ge["required"][name], (name, dev["extensions"], ge))
    req(ge["missing"] == expected_missing, (ge, expected_missing))
    req(ge["all_required_present"] is (len(expected_missing) == 0), ge)
    req(ge["status"] == ("ready" if len(expected_missing) == 0 else "missing_required_extensions"), ge)
req(data["gamescope_required_extensions"]["device_index"] == 0, data["gamescope_required_extensions"])
req(data["gamescope_required_extensions"]["reason"] == "selected_device", data["gamescope_required_extensions"])
rr = data["render"]
req(rr["attempted"] is True and rr["passed"] is True, rr)
req(rr["native_pico4_geometry"] is True, rr)
req(rr["surface_width"] == 4320 and rr["surface_height"] == 2160, rr)
req(rr["eye_width"] == 2160 and rr["eye_height"] == 2160, rr)
req(rr["total_pixels"] == 9331200, rr)
req(rr["verified_pixels"] == 9331200 and rr["bad_pixels"] == 0, rr)
req(rr["left_eye_verified"] == 4665600 and rr["left_eye_bad"] == 0, rr)
req(rr["right_eye_verified"] == 4665600 and rr["right_eye_bad"] == 0, rr)
req(rr["seam_verified"] == 17280 and rr["seam_bad"] == 0, rr)
sp = rr["sample_pixels"]
req(sp["left_outer"]["rgba"] == [255, 64, 32, 255], sp)
req(sp["left_seam"]["x"] == 2159 and sp["left_seam"]["rgba"] == [64, 64, 96, 255], sp)
req(sp["right_seam"]["x"] == 2160 and sp["right_seam"]["rgba"] == [96, 192, 255, 255], sp)
req(sp["right_outer"]["rgba"] == [32, 64, 64, 255], sp)
PY
    echo "PASS: $(basename "${bin}") verified 9,331,200/9,331,200 stereo pixels on isolated lavapipe (hardware_ready=false)"
done

checker="${TMPD}/frico-gfx-check-dlopen"
run_lavapipe_isolated "$checker" --dxvk-status --mode lavapipe-test > "$TMPD/dxvk.json"
run_lavapipe_isolated "$TMPD/frico-gfx-check" --dxvk-status --mode lavapipe-test > "$TMPD/dxvk-linked.json"
run_lavapipe_isolated "$checker" --dxvk-status > "$TMPD/dxvk-hardware.json"
run_lavapipe_isolated "$checker" --dxvk-status --mode gpu-only > "$TMPD/dxvk-gpu.json"
run_with_icd "$TMPD/absent.json" "$checker" --dxvk-status > "$TMPD/dxvk-empty.json"
run_lavapipe_isolated "$checker" --dxvk-status --probe-vk-display >/dev/null 2>&1 && exit 1 || test "$?" -eq 2
test "$(run_lavapipe_isolated "$checker" --turnip-status)" = 'manifest ?????????????'
run_lavapipe_isolated "$checker" --vkd3d-status --mode lavapipe-test > "$TMPD/vkd.json"
run_lavapipe_isolated "$checker" --vkd3d-status > "$TMPD/vkd-other.json"
run_with_icd "$TMPD/absent.json" "$checker" --vkd3d-status > "$TMPD/vkd-empty.json"
"${PYTHON_CHECK}" -IB - "$TMPD" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
ref = json.loads((root / "frico-gfx-check-dlopen.lavapipe.json").read_text())
report = json.loads((root / "vkd.json").read_text())
dev = report["selected_device"]
checks = report["required"]["checks"]
limits = report["descriptor_set_path"]["limits"]
if (dev["index"] != ref["selected_device_index"] or dev["path_class"] != "software_lavapipe"
        or dev["device_name"] != ref["devices"][dev["index"]]["device_name"]
        or checks["VK_EXT_robustness2"] != ref["devices"][dev["index"]]["extensions"]["VK_EXT_robustness2"]
        or checks["descriptorIndexing"] is None or len(limits) != 3
        or "hardware_ready" in report or "render" in report):
    raise SystemExit(report)
print("Selected Lavapipe:", json.dumps(report, sort_keys=True))
dxvk = json.loads((root / "dxvk.json").read_text())
adapter = dxvk["selected_device"]
required = dxvk["required"]
flags = required["checks"]
if (dxvk != json.loads((root / "dxvk-linked.json").read_text())
        or dxvk["revision"] != "a6764047e587178283fcde4073ae6e1410af594f"
        or adapter["index"] != dev["index"] or adapter["device_name"] != dev["device_name"]
        or adapter["storageBuffer8BitAccess"] != ref["devices"][dev["index"]]["storage_buffer_8bit_access"]
        or "storageBuffer8BitAccess" in flags or len(flags) != 53
        or not flags["graphicsComputeQueue"] or flags["descriptorIndexing"] != checks["descriptorIndexing"]
        or flags["pushConstantsWithoutHeap"] != (dxvk["push_constants"]["maxPushConstantsSize"] >= 256)
        or required["missing"] != sorted(k for k, v in flags.items() if v is False)
        or required["unavailable"] != sorted(k for k, v in flags.items() if v is None)
        or "hardware_ready" in dxvk or "render" in dxvk):
    raise SystemExit(dxvk)
print("DXVK adapter prerequisites:", required["status"], required["missing"], required["unavailable"],
      dxvk["push_constants"], "storageBuffer8BitAccess:", adapter["storageBuffer8BitAccess"])
for name in ("dxvk-hardware.json", "dxvk-gpu.json", "dxvk-empty.json"):
    result = json.loads((root / name).read_text())
    if (result["selected_device"] is not None or not result["error"]
            or result["required"]["status"] != "unavailable"
            or result["push_constants"]["maxPushConstantsSize"] is not None):
        raise SystemExit(result)
for name in ("vkd-other.json", "vkd-empty.json"):
    result = json.loads((root / name).read_text())
    if (result["selected_device"] is not None or not result["error"]
            or result["required"]["status"] != "unavailable"
            or result["descriptor_set_path"]["status"] != "unavailable"):
        raise SystemExit(result)
PY

echo "=== [4/7] Negative regressions (no false hardware pass, routing/seam faults, isolation gates) ==="
# 4a: Hardware & gpu-only gates MUST reject lavapipe
for gate in hardware gpu-only; do
    set +e
    run_lavapipe_isolated "${TMPD}/frico-gfx-check-dlopen" --mode "${gate}" > "${TMPD}/neg_${gate}_lvp.json"
    rc=$?
    set -e
    if [[ "${rc}" -eq 0 ]]; then
        echo "ERROR: ${gate} mode falsely passed on Mesa lavapipe!" >&2
        exit 1
    fi
    "${PYTHON_CHECK}" -IB - "${TMPD}/neg_${gate}_lvp.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
d = json.load(open(sys.argv[1]))
req(d["hardware_ready"] is False and d["gpu_offscreen_ready"] is False and d["scanout_verified"] is False, d)
req(d["verdict"] == "fallback_software_rejected", d["verdict"])
req(d["render"]["attempted"] is False, d["render"])
req(d["devices"][0]["gamescope_required_extensions"]["queried"] is True, d["devices"][0])
ge = d["gamescope_required_extensions"]
req(ge["status"] == "unqueried" and ge["reason"] == "no_selected_device_for_mode", ge)
req(ge["queried"] is False and ge["all_required_present"] is False and ge["missing"] == [], ge)
req(all(v is None for v in ge["required"].values()), ge)
PY
done
echo "PASS: hardware and gpu-only gates strictly rejected Mesa lavapipe"

# 4b: Eye-swap fault on real lavapipe MUST fail pixel readback
set +e
run_lavapipe_isolated "${TMPD}/frico-gfx-check-dlopen" --mode lavapipe-test --inject-corrupt-eye swap > "${TMPD}/neg_swap.json"
rc=$?
set -e
[[ "${rc}" -ne 0 ]] || { echo "ERROR: eye swap fault unexpectedly passed!" >&2; exit 1; }
"${PYTHON_CHECK}" -IB - "${TMPD}/neg_swap.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
d = json.load(open(sys.argv[1]))
req(d["hardware_ready"] is False and d["software_test_passed"] is False, d)
req(d["verdict"] == "render_failed", d["verdict"])
req(d["render"]["left_eye_bad"] == 4665600, d["render"])
req(d["render"]["right_eye_bad"] == 4665600, d["render"])
PY
echo "PASS: eye-swap fault caught on real lavapipe (left_bad=4665600, right_bad=4665600)"

# 4c: Cross-eye seam bleed fault (64 cols) on real lavapipe
set +e
run_lavapipe_isolated "${TMPD}/frico-gfx-check-dlopen" --mode lavapipe-test --inject-corrupt-eye bleed > "${TMPD}/neg_bleed.json"
rc=$?
set -e
[[ "${rc}" -ne 0 ]] || { echo "ERROR: seam bleed fault unexpectedly passed!" >&2; exit 1; }
"${PYTHON_CHECK}" -IB - "${TMPD}/neg_bleed.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
d = json.load(open(sys.argv[1]))
req(d["hardware_ready"] is False and d["verdict"] == "render_failed", d)
req(d["render"]["left_eye_bad"] == 0, d["render"])
req(d["render"]["right_eye_bad"] == 64 * 2160, d["render"])
req(d["render"]["seam_bad"] == 4 * 2160, d["render"])
PY
echo "PASS: cross-eye seam bleed caught on real lavapipe (left_bad=0, right_bad=138240, seam_bad=8640)"

# 4d: Blank right-eye fault on real lavapipe
set +e
run_lavapipe_isolated "${TMPD}/frico-gfx-check-dlopen" --mode lavapipe-test --inject-corrupt-eye zero > "${TMPD}/neg_zero.json"
rc=$?
set -e
[[ "${rc}" -ne 0 ]] || { echo "ERROR: blank right-eye fault unexpectedly passed!" >&2; exit 1; }
"${PYTHON_CHECK}" -IB - "${TMPD}/neg_zero.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
d = json.load(open(sys.argv[1]))
req(d["render"]["left_eye_bad"] == 0 and d["render"]["right_eye_bad"] == 4665600, d["render"])
PY
echo "PASS: blank right-eye fault caught on real lavapipe (left_bad=0, right_bad=4665600)"

# 4e: Forbidden live display/DRM probes in lavapipe-test mode refused cleanly (exit 2)
set +e
run_lavapipe_isolated "${TMPD}/frico-gfx-check-dlopen" --mode lavapipe-test --probe-vk-display >/dev/null 2>&1
rc_vk=$?
run_lavapipe_isolated "${TMPD}/frico-gfx-check-dlopen" --mode lavapipe-test --drm-card /dev/null >/dev/null 2>&1
rc_drm=$?
set -e
[[ "${rc_vk}" -eq 2 && "${rc_drm}" -eq 2 ]] || { echo "ERROR: lavapipe-test failed to refuse live display probes" >&2; exit 1; }
echo "PASS: lavapipe-test refuses --probe-vk-display and --drm-card (exit 2)"

# 4f: Missing/invalid ICD fails cleanly without crashing
set +e
run_with_icd "${TMPD}/nonexistent_icd.json" \
    "${TMPD}/frico-gfx-check-dlopen" --mode hardware > "${TMPD}/neg_noicd.json"
rc=$?
set -e
[[ "${rc}" -ne 0 ]] || { echo "ERROR: missing ICD unexpectedly passed!" >&2; exit 1; }
"${PYTHON_CHECK}" -IB - "${TMPD}/neg_noicd.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
d = json.load(open(sys.argv[1]))
req(d["hardware_ready"] is False and d["gpu_offscreen_ready"] is False, d)
req(d["verdict"] == "vulkan_init_failed", d["verdict"])
req(d["icd_probe"]["attempted"] is True and d["icd_probe"]["manifest_ok"] is False, d["icd_probe"])
ge = d["gamescope_required_extensions"]
req(ge["status"] == "unqueried" and ge["reason"] == "vulkan_init_failed", ge)
req(ge["queried"] is False and ge["all_required_present"] is False and ge["missing"] == [], ge)
req(all(v is None for v in ge["required"].values()), ge)
PY
echo "PASS: missing ICD fails cleanly (verdict=vulkan_init_failed, icd_probe.manifest_ok=false)"

echo "=== [5/7] Non-mutating PICO 4 display mode selection & fixture validation ==="
FIX="${GFX_DIR}/tests/fixtures"
"${TMPD}/frico-gfx-check-dlopen" --skip-render --target-hz 90 --modes-file "${FIX}/modes_pico4_full.txt" > "${TMPD}/disp_90.json"
"${TMPD}/frico-gfx-check-dlopen" --skip-render --target-hz 72 --modes-file "${FIX}/modes_pico4_full.txt" > "${TMPD}/disp_72.json"
"${PYTHON_CHECK}" -IB - "${TMPD}/disp_90.json" "${TMPD}/disp_72.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
d90 = json.load(open(sys.argv[1]))
d72 = json.load(open(sys.argv[2]))
for d, hz, vt, rmhz in [(d90, 90, 2225, 90000), (d72, 72, 2781, 72006)]:
    req(d["hardware_ready"] is False and d["gpu_offscreen_ready"] is False, d)
    req(d["live_display_mode_advertised"] is False and d["scanout_verified"] is False, d)
    req(d["verdict"] == "display_fixture_ok", d)
    ge = d["gamescope_required_extensions"]
    req(ge["status"] == "unqueried" and ge["reason"] == "render_skipped", ge)
    req(ge["queried"] is False and ge["all_required_present"] is False and ge["missing"] == [], ge)
    req(all(v is None for v in ge["required"].values()), ge)
    disp = d["display"]
    req(disp["ready"] is True and disp["is_live_source"] is False and disp["mode_advertised"] is False, disp)
    req(disp["driver_is_msm"] is True and disp["connector_is_dsi"] is True, disp)
    req(disp["physical_size_matches"] is True and disp["timing_exact_match"] is True, disp)
    req(disp["has_mode_90hz"] is True and disp["has_mode_72hz"] is True, disp)
    sm = disp["selected_mode"]
    req(sm["hdisplay"] == 4320 and sm["vdisplay"] == 2160, sm)
    req(sm["clock_khz"] == 907932 and sm["htotal"] == 4534 and sm["vtotal"] == vt, sm)
    req(sm["refresh_mhz"] == rmhz, sm)
PY
echo "PASS: published Sharp LS026B3SA 90 Hz (vtotal=2225) and 72 Hz (vtotal=2781) fixture selection"

# Combined lavapipe render + offline display fixture
run_lavapipe_isolated "${TMPD}/frico-gfx-check-dlopen" --mode lavapipe-test --target-hz 72 \
    --modes-file "${FIX}/modes_pico4_full.txt" > "${TMPD}/combo_lvp_disp.json"
"${PYTHON_CHECK}" -IB - "${TMPD}/combo_lvp_disp.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
d = json.load(open(sys.argv[1]))
req(d["hardware_ready"] is False and d["live_display_mode_advertised"] is False and d["software_test_passed"] is True, d)
req(d["verdict"] == "software_lavapipe_only", d)
req(d["render"]["passed"] is True and d["display"]["ready"] is True, d)
req(d["display"]["selected_mode"]["vtotal"] == 2781, d)
PY
echo "PASS: combined lavapipe stereo render + 72 Hz display fixture verification"

# Passive DRM sysfs regressions: legacy msm, Phoenix msm_dpu (uevent + driver symlink),
# driver/card mismatches, unrelated/missing drivers, and non-sysfs strictness.
"${TMPD}/frico-gfx-check-dlopen" --skip-render --drm-sysfs-dir "${FIX}/drm_sysfs_pico4_ok" > "${TMPD}/disp_sysfs_msm.json"
"${TMPD}/frico-gfx-check-dlopen" --skip-render --drm-sysfs-dir "${FIX}/drm_sysfs_pico4_msm_dpu_ok" > "${TMPD}/disp_sysfs_msm_dpu.json"

"${PYTHON_CHECK}" -IB - "${TMPD}" "${TMPD}/frico-gfx-check-dlopen" "${TMPD}/disp_sysfs_msm.json" "${TMPD}/disp_sysfs_msm_dpu.json" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

tmpd = Path(sys.argv[1])
binary = sys.argv[2]

def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")

def check_sysfs_ok(doc, expected_driver, expected_connector):
    req(doc["verdict"] == "display_fixture_ok", doc)
    req(doc["hardware_ready"] is False and doc["gpu_offscreen_ready"] is False, doc)
    req(doc["live_display_mode_advertised"] is False and doc["scanout_verified"] is False, doc)
    disp = doc["display"]
    req(disp["source"] == "drm_sysfs" and disp["driver"] == expected_driver, disp)
    req(disp["connector"] == expected_connector and disp["driver_is_msm"] is True, disp)
    req(disp["ready"] is True and disp["is_live_source"] is False, disp)
    req(disp["refresh_verified"] is False and disp["mode_advertised"] is False, disp)

check_sysfs_ok(json.load(open(sys.argv[3])), "msm", "card0-DSI-1")
check_sysfs_ok(json.load(open(sys.argv[4])), "msm_dpu", "card0-DSI-1")

# Phoenix platform driver symlink layout (matching ae01000.display-controller -> msm_dpu)
sym_root = tmpd / "sysfs_phoenix_symlink"
dpu = sym_root / "sys/devices/platform/soc@0/ae00000.display-subsystem/ae01000.display-controller"
drv = sym_root / "sys/bus/platform/drivers/msm_dpu"
primary = dpu / "drm/card7"
dsi = primary / "card7-DSI-2"
drm = sym_root / "drm"
drv.mkdir(parents=True)
dsi.mkdir(parents=True)
drm.mkdir(parents=True)
(dpu / "driver").symlink_to(drv)
(primary / "device").symlink_to(dpu)
(dsi / "device").symlink_to(primary)
(dsi / "status").write_text("connected\n", encoding="utf-8")
(dsi / "modes").write_text("4320x2160\n", encoding="utf-8")
(drm / "card7").symlink_to(primary)
(drm / "card7-DSI-2").symlink_to(dsi)

# Unrelated card0 alongside Phoenix card7 must select Phoenix without mixing cards.
(drm / "card0/device").mkdir(parents=True)
(drm / "card0/device/uevent").write_text("DRIVER=simpledrm\n", encoding="utf-8")
(drm / "card0-DSI-1").mkdir(parents=True)
(drm / "card0-DSI-1/status").write_text("connected\n", encoding="utf-8")
(drm / "card0-DSI-1/modes").write_text("4320x2160\n", encoding="utf-8")

res_sym = subprocess.run(
    [binary, "--skip-render", "--drm-sysfs-dir", str(drm)],
    capture_output=True, text=True, check=False,
)
req(res_sym.returncode == 0, res_sym.stdout + res_sym.stderr)
check_sysfs_ok(json.loads(res_sym.stdout), "msm_dpu", "card7-DSI-2")

res_txt = subprocess.run(
    [binary, "--skip-render", "--drm-sysfs-dir", str(drm), "--format", "text"],
    capture_output=True, text=True, check=False,
)
req(res_txt.returncode == 0 and "driver=msm_dpu " in res_txt.stdout and "hardware_ready=false" in res_txt.stdout, res_txt.stdout)

# Negative 1: uevent DRIVER vs driver symlink mismatch must fail closed.
mismatch = tmpd / "sysfs_mismatch"
(mismatch / "card0/device").mkdir(parents=True)
(mismatch / "card0/device/uevent").write_text("DRIVER=msm_dpu\n", encoding="utf-8")
(mismatch / "card0/device/driver").symlink_to("../../../../bus/platform/drivers/amdgpu")
(mismatch / "card0-DSI-1").mkdir(parents=True)
(mismatch / "card0-DSI-1/status").write_text("connected\n", encoding="utf-8")
(mismatch / "card0-DSI-1/modes").write_text("4320x2160\n", encoding="utf-8")
res_mis = subprocess.run(
    [binary, "--skip-render", "--drm-sysfs-dir", str(mismatch)],
    capture_output=True, text=True, check=False,
)
req(res_mis.returncode != 0, res_mis.stdout)
doc_mis = json.loads(res_mis.stdout)
req(doc_mis["display"]["ready"] is False and "conflicting DRM sysfs driver" in doc_mis["display"]["diagnostic"], doc_mis)

# Negative 2: connector device symlink pointing at a different card must fail closed.
mixed = tmpd / "sysfs_mixed_cards"
(mixed / "card0/device").mkdir(parents=True)
(mixed / "card0/device/uevent").write_text("DRIVER=msm_dpu\n", encoding="utf-8")
(mixed / "card1/device").mkdir(parents=True)
(mixed / "card1/device/uevent").write_text("DRIVER=simpledrm\n", encoding="utf-8")
(mixed / "card0-DSI-1").mkdir(parents=True)
(mixed / "card0-DSI-1/device").symlink_to(mixed / "card1")
(mixed / "card0-DSI-1/status").write_text("connected\n", encoding="utf-8")
(mixed / "card0-DSI-1/modes").write_text("4320x2160\n", encoding="utf-8")
res_mix = subprocess.run(
    [binary, "--skip-render", "--drm-sysfs-dir", str(mixed)],
    capture_output=True, text=True, check=False,
)
req(res_mix.returncode != 0, res_mix.stdout)
doc_mix = json.loads(res_mix.stdout)
req(doc_mix["display"]["ready"] is False and "does not belong to 'card0'" in doc_mix["display"]["diagnostic"], doc_mix)

# Negative 3: unrelated driver alone and missing driver on sysfs must fail closed.
for tag, uevent, expected_diag in [
    ("unrelated", "DRIVER=simpledrm\n", "incompatible_drm_driver:simpledrm (expected msm or msm_dpu)"),
    ("missing", None, "missing_drm_driver (expected msm or msm_dpu)"),
]:
    neg = tmpd / f"sysfs_{tag}"
    (neg / "card0-DSI-1").mkdir(parents=True)
    (neg / "card0-DSI-1/status").write_text("connected\n", encoding="utf-8")
    (neg / "card0-DSI-1/modes").write_text("4320x2160\n", encoding="utf-8")
    if uevent is not None:
        (neg / "card0/device").mkdir(parents=True)
        (neg / "card0/device/uevent").write_text(uevent, encoding="utf-8")
    res_neg = subprocess.run(
        [binary, "--skip-render", "--drm-sysfs-dir", str(neg)],
        capture_output=True, text=True, check=False,
    )
    req(res_neg.returncode != 0, res_neg.stdout)
    doc_neg = json.loads(res_neg.stdout)
    req(
        doc_neg["display"]["ready"] is False
        and doc_neg["display"]["driver_is_msm"] is False
        and doc_neg["display"]["diagnostic"] == expected_diag,
        doc_neg,
    )

# Negative 4: non-sysfs modes-file with driver=msm_dpu must be rejected (expects DRM_VERSION "msm").
modes_dpu = tmpd / "modes_msm_dpu.txt"
modes_dpu.write_text(
    "driver=msm_dpu\nconnector=card0-DSI-1\nconnector_type=DSI\nstatus=connected\n"
    "size_mm=92x46\nmode name=4320x2160@90 clock_khz=907932 h=4320,4428,4468,4534 "
    "v=2160,2217,2221,2225 preferred=1\n",
    encoding="utf-8",
)
res_mf = subprocess.run(
    [binary, "--skip-render", "--modes-file", str(modes_dpu)],
    capture_output=True, text=True, check=False,
)
req(res_mf.returncode != 0, res_mf.stdout)
doc_mf = json.loads(res_mf.stdout)
req(
    doc_mf["display"]["ready"] is False
    and doc_mf["display"]["driver"] == "msm_dpu"
    and doc_mf["display"]["driver_is_msm"] is False
    and "expected msm)" in doc_mf["display"]["diagnostic"],
    doc_mf,
)
PY
echo "PASS: passive DRM sysfs msm/msm_dpu, symlink, mismatch, mixed-card, and non-sysfs version regressions"

# Negative display regressions: unprobed 1024x768 DSI hazard & incompatible modes
set +e
"${TMPD}/frico-gfx-check-dlopen" --skip-render --drm-sysfs-dir "${FIX}/drm_sysfs_unprobed" > "${TMPD}/disp_unprobed.json"
rc_unp=$?
"${TMPD}/frico-gfx-check-dlopen" --skip-render --modes-file "${FIX}/modes_incompatible.txt" > "${TMPD}/disp_incompat.json"
rc_inc=$?
set -e
[[ "${rc_unp}" -ne 0 && "${rc_inc}" -ne 0 ]] || { echo "ERROR: negative display fixtures unexpectedly passed!" >&2; exit 1; }
"${PYTHON_CHECK}" -IB - "${TMPD}/disp_unprobed.json" "${TMPD}/disp_incompat.json" <<'PY'
import json, sys
def req(cond, msg=""):
    if not cond:
        raise SystemExit(f"CHECK FAILED: {msg}")
u = json.load(open(sys.argv[1]))
inc = json.load(open(sys.argv[2]))
req(u["display"]["ready"] is False and u["display"]["unprobed_1024x768_hazard"] is True, u)
req(inc["display"]["ready"] is False and inc["display"]["has_mode_90hz"] is False, inc)
PY
echo "PASS: unprobed 1024x768 DSI hazard and incompatible modes rejected"

echo "=== [6/7] Cross-compiling Linux ARM64 binary & executing ARM64 harness under qemu-aarch64 ==="
if command -v "${ZIG:-zig}" >/dev/null 2>&1; then
    make -C "${GFX_DIR}" linux-arm64 OUT_DIR="${TMPD}"
    FILE_ARM64="$(file "${TMPD}/frico-gfx-check-aarch64")"
    echo "Built: ${FILE_ARM64}"
    echo "${FILE_ARM64}" | grep -q "ELF 64-bit LSB"
    echo "${FILE_ARM64}" | grep -q "ARM aarch64"
    readelf -lW "${TMPD}/frico-gfx-check-aarch64" | grep 'Requesting program interpreter: /lib/ld-linux-aarch64.so.1'
    arm_dynamic="$(readelf -dW "${TMPD}/frico-gfx-check-aarch64")"
    grep -E "NEEDED" <<<"${arm_dynamic}"
    if grep -E 'libvulkan|RUNPATH|RPATH' <<<"${arm_dynamic}" >/dev/null; then
        echo "ERROR: unexpected ARM64 loader dependency or runtime path" >&2
        exit 1
    fi
    echo "PASS: Linux ARM64 deliverable frico-gfx-check-aarch64 compiled cleanly"

    if command -v qemu-aarch64 >/dev/null 2>&1; then
        bash "${GFX_DIR}/native/build.sh" arm64-harness "${TMPD}"

        FILE_HARNESS="$(file "${TMPD}/test_aarch64_harness")"
        echo "Built: ${FILE_HARNESS}"
        echo "${FILE_HARNESS}" | grep -q "ARM aarch64"
        qemu-aarch64 -cpu "${QEMU_CPU}" "${TMPD}/test_aarch64_harness" "${FIX}"
    else
        echo "SKIP: qemu-aarch64 not found; skipped ARM64 runtime execution"
    fi
else
    echo "ERROR: zig not found; cannot cross-compile Linux ARM64 target" >&2
    exit 1
fi

echo "=== [7/7] Offline security & manifest checks for ARM64 guest runner (PYTHONOPTIMIZE=1) ==="
RUNNER="${GFX_DIR}/tools/run_arm64_guest_lavapipe.py"
"${PYTHON_CHECK}" -IB -O - "${GFX_DIR}" "${TMPD}" <<'PY'
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

gfx_dir = Path(sys.argv[1])
tmpd = Path(sys.argv[2])
runner_path = gfx_dir / "tools" / "run_arm64_guest_lavapipe.py"

prev = sys.dont_write_bytecode
sys.dont_write_bytecode = True
try:
    spec = importlib.util.spec_from_file_location("_guest_runner_chk", runner_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
finally:
    sys.dont_write_bytecode = prev

# 1. Verify require() is NOT stripped under PYTHONOPTIMIZE=1 / python3 -O
raised = False
try:
    mod.require(False, "must raise under -O")
except RuntimeError:
    raised = True
if not raised:
    raise SystemExit("FAIL: require(False) did not raise under -O")

# 2. Verify both shipped manifests pass strict FOSS, basename, SHA-256, HTTPS host & 350 MiB cap validation
frico_dev = mod.load_frico_dev_readonly(gfx_dir.parent)
loaded, plan, total_bytes = mod.deduplicate_plan(frico_dev, ["turnip", "lavapipe"])
if len(loaded["turnip"][1]) != 20 or len(loaded["lavapipe"][1]) != 24:
    raise SystemExit("FAIL: unexpected package counts in shipped manifests")
if len(plan) != 30 or total_bytes > mod.MAX_COMPRESSED_BYTES:
    raise SystemExit(f"FAIL: unexpected deduplicated plan len={len(plan)} bytes={total_bytes}")

# 3. Verify CLI refuses silent fetch, removed --manifest, existing/in-repo --dest, and symlinked --inputs-dir
def expect_fail(args):
    env = os.environ.copy()
    env["PYTHONOPTIMIZE"] = "1"
    res = subprocess.run([sys.executable, "-O", str(runner_path), *args], env=env, capture_output=True, text=True, timeout=30)
    if res.returncode == 0:
        raise SystemExit(f"FAIL: expected non-zero exit for args={args}")

existing_dir = tmpd / "existing_dir"
existing_dir.mkdir()
sym_dir = tmpd / "sym_dir"
os.symlink(existing_dir, sym_dir)

expect_fail(["--profile", "turnip"])
expect_fail(["--manifest", "/etc/passwd", "--inputs-dir", str(existing_dir)])
expect_fail(["--fetch-only", "--dest", str(existing_dir), "--profile", "turnip"])
expect_fail(["--fetch-only", "--dest", str(gfx_dir / ".forbidden_dest"), "--profile", "turnip"])
expect_fail(["--inputs-dir", str(sym_dir), "--profile", "turnip"])
expect_fail(["--inputs-dir", str(existing_dir), "--fetch-ephemeral", "--profile", "turnip"])

# Reject special files before a data open: a blocking open of a FIFO would hang.
os.mkfifo(existing_dir / loaded["turnip"][1][0].filename)
fifo = subprocess.run(
    [sys.executable, "-O", str(runner_path), "--inputs-dir", str(existing_dir), "--profile", "turnip"],
    capture_output=True, text=True, timeout=10,
)
if fifo.returncode != 1 or "Input path is not a regular file:" not in fifo.stderr:
    raise SystemExit("FAIL: offline guest runner did not reject a FIFO at the archive boundary")
PY
echo "PASS: ARM64 guest runner shipped manifests, symlink/path guards, and -O enforcement verified offline"

echo "=== ALL FRICO GRAPHICS OFFLINE TESTS PASSED ==="
