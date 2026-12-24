# SPDX-License-Identifier: MIT
"""Verified offline SteamOS Manager (26.4.1-2) PICO 4 identity-only profile & DTB matcher.

Aligned with the actual Valve ``steamos-manager`` package pinned by Overpressure's
PICO 4 ``packages.lock`` (commit ``a78867170d00cbc4cfc6854eb6968813da10eaf3``):
  - Package: ``steamos-manager-26.4.1-2-aarch64.pkg.tar.zst`` (MIT license)
  - Channel: ``https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x/``
  - SHA-256: ``7b48224c305685487896434ca253250b9c63104ca22d6fd3ce4b497b9cc72931``

Key runtime facts verified directly from the shipped ``26.4.1-2`` binary and source:
  - Scans ONLY ``/usr/share/steamos-manager/devices/*.toml`` (unsorted ``read_dir``;
    first matching profile wins). ``/etc/steamos-manager/devices`` is NOT loaded.
  - Reads Devicetree root compatible list from ``/proc/device-tree/compatible``
    (NUL-separated string list) and optional relative nodes under ``/proc/device-tree``.
  - Ships ``steam-frame.toml`` (SM8650 Deckard) plus 27 DMI device profiles, and
    ships NO PICO 4 (``pico,phoenix``) profile.
  - All hardware tuning tables (``tdp_limit``, ``fan_speed``, ``gpu_performance``,
    ``gpu_power_profile``, ``battery_charge_limit``, ``performance_profile``,
    ``inputplumber``, ``cec_hw``, ``firmware_debug``) are optional; an identity-only
    ``[[device]]`` profile is valid in both shipped ``26.4.1-2`` and GitLab ``main``
    without activating any unverified power, thermal, GPU, or sysfs controls.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from typing import AbstractSet, Any

try:
    import tomllib  # Python 3.11+ stdlib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from .catalog import PICO4_BOARD_COMPATIBLE, PICO4_SOC_COMPATIBLE, REMAINING_HARD_BLOCKERS
from .elf_audit import ELFParseError, EM_AARCH64, analyze_elf
from .overlay import OverlayStageError, _create_confined_fresh_root, _write_confined_new_file

REPO_ROOT = Path(__file__).resolve().parents[3]
SIBLING_VM_DIR = REPO_ROOT / "vm"

STEAMOS_MANAGER_DEVICES_DIR = "usr/share/steamos-manager/devices"
STEAMOS_MANAGER_IGNORED_ETC_DEVICES_DIR = "etc/steamos-manager/devices"
PICO4_PROFILE_RELPATH = f"{STEAMOS_MANAGER_DEVICES_DIR}/pico-phoenix.toml"

PINNED_STEAMOS_MANAGER_BIN_RELPATH = "usr/lib/steamos-manager"
PINNED_STEAMOS_MANAGER_BIN_SIZE = 7485056
PINNED_STEAMOS_MANAGER_BIN_SHA256 = (
    "8b1d225dfa4b7053b55f3ee45ccae84d011decb891ae3231ddb6753516534665"
)
PINNED_STEAMOSCTL_BIN_RELPATH = "usr/bin/steamosctl"
PINNED_STEAMOSCTL_BIN_SIZE = 3939912
PINNED_STEAMOSCTL_BIN_SHA256 = (
    "450c4159f3888d11025032f1f5e31dda88f918f868cecd58505de397e6c4cfe4"
)
RELEASED_PICO4_DTB_SHA256 = (
    "d084fcacf2960c4ba52f7479c530b2f073efa57dadd421e19fea1e0d01466e69"
)
RELEASED_PICO4_DTB_SIZE = 156848
DEFAULT_QEMU_CPU = "cortex-a76"

DEVICE_MODEL_RE = re.compile(r'Manager2\.DeviceModel:\s*\("([^"]*)",\s*"([^"]*)"\)')
HOST_LIB_SEARCH_DIRS: tuple[Path, ...] = (
    Path("/usr/lib"),
    Path("/lib64"),
    Path("/usr/lib64"),
    Path("/lib"),
)

STEAMOS_MANAGER_TARGET: dict[str, Any] = {
    "package_name": "steamos-manager",
    "package_version": "26.4.1-2",
    "package_arch": "aarch64",
    "package_license": "MIT",
    "package_filename": "steamos-manager-26.4.1-2-aarch64.pkg.tar.zst",
    "package_size": 2990176,
    "package_sha256": "7b48224c305685487896434ca253250b9c63104ca22d6fd3ce4b497b9cc72931",
    "manager_binary_relpath": PINNED_STEAMOS_MANAGER_BIN_RELPATH,
    "manager_binary_size": PINNED_STEAMOS_MANAGER_BIN_SIZE,
    "manager_binary_sha256": PINNED_STEAMOS_MANAGER_BIN_SHA256,
    "steamosctl_binary_relpath": PINNED_STEAMOSCTL_BIN_RELPATH,
    "steamosctl_binary_size": PINNED_STEAMOSCTL_BIN_SIZE,
    "steamosctl_binary_sha256": PINNED_STEAMOSCTL_BIN_SHA256,
    "channel_url": (
        "https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/"
        "release/0.3.x/steamos-manager-26.4.1-2-aarch64.pkg.tar.zst"
    ),
    "overpressure_lock_commit": "a78867170d00cbc4cfc6854eb6968813da10eaf3",
    "runtime_devices_dir": f"/{STEAMOS_MANAGER_DEVICES_DIR}",
    "runtime_dt_compatible_path": "/proc/device-tree/compatible",
    "profile_relpath": PICO4_PROFILE_RELPATH,
    "shipped_pico4_profile_exists": False,
    "schema_version_note": (
        "GitLab tag v26.4.1 predates DeviceTreeMatch, while GitLab main later refactored "
        "[performance_profile]. The shipped archlinux-deckard-hotfixes/release/0.3.x binary "
        "(26.4.1-2) implements DeviceMatch (dmi, dt, device, variant, friendly_name, oui) "
        "and DeviceTreeMatch (compatible, present, matches), so an identity-only [[device]] "
        "profile is verified compatible with shipped 26.4.1-2 and main without tuning drift."
    ),
}

TUNING_CONFIG_SECTIONS: tuple[str, ...] = (
    "tdp_limit",
    "fan_speed",
    "gpu_performance",
    "gpu_power_profile",
    "battery_charge_limit",
    "performance_profile",
    "inputplumber",
    "cec_hw",
    "firmware_debug",
)

# Ambiguous/generic compatibles that must never be used alone to identify PICO 4.
AMBIGUOUS_PICO4_COMPATIBLES: frozenset[str] = frozenset(
    {
        PICO4_SOC_COMPATIBLE,  # "qcom,sm8250" (shared across all mainline SM8250 boards)
        "qcom,kona-mtp",       # Stock Qualcomm ABL overlay compatible (shared across Kona boards)
        "qcom,kona",           # Downstream Qualcomm SoC compatible
    }
)

# Host system directories that private staging must never target.
FORBIDDEN_HOST_PREFIXES: tuple[Path, ...] = tuple(
    Path(p)
    for p in (
        "/usr",
        "/etc",
        "/var",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/boot",
        "/sys",
        "/proc",
        "/dev",
        "/run",
        "/opt",
    )
)

OUI_PATTERN = re.compile(r"^[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}$")

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 0x00000001
FDT_END_NODE = 0x00000002
FDT_PROP = 0x00000003
FDT_NOP = 0x00000004
FDT_END = 0x00000009
MAX_DTB_BYTES = 16 * 1024 * 1024
MAX_DTB_TOKENS = 200_000


class SteamosManagerError(ValueError):
    """Raised on invalid steamos-manager profile, DTB input, staging path, or check failure."""


@dataclass(frozen=True)
class FdtDeviceTreeIdentity:
    root_compatible: tuple[str, ...]
    root_model: str | None
    present_paths: frozenset[str]
    string_properties: dict[str, str]


def render_pico4_identity_profile() -> str:
    """Return the verified minimal identity-only PICO 4 profile for steamos-manager 26.4.1-2."""
    return f"""\
# SPDX-License-Identifier: MIT
# Frico minimal identity-only steamos-manager device profile for PICO 4 (A8110, phoenix).
# Target package: Valve steamos-manager 26.4.1-2 (archlinux-deckard-hotfixes/release/0.3.x).
# Target rootfs path: /{PICO4_PROFILE_RELPATH}
#
# Identity-only by design: omits all power, thermal, TDP, fan, battery, CPU, GPU,
# InputPlumber, CEC, and sysfs tuning tables so no unverified hardware controls run.
# Matches ONLY exact Devicetree compatible "{PICO4_BOARD_COMPATIBLE}" via /proc/device-tree/compatible;
# excludes generic "{PICO4_SOC_COMPATIBLE}", Steam Frame "qcom,sm8650", and stock/ABL "qcom,kona-mtp".

[[device]]
dt.compatible = "{PICO4_BOARD_COMPATIBLE}"
device = "pico_4"
variant = "phoenix"
friendly_name = "PICO 4"
"""


_UNSET = object()


def validate_device_config_toml(
    rel_path: str,
    text: str,
    *,
    toml_module: Any = _UNSET,
) -> dict[str, Any]:
    """Validate a steamos-manager DeviceConfig TOML against shipped 26.4.1-2 Serde rules.

    Enforces exact requirements verified against the shipped ``steamos-manager 26.4.1-2``
    binary and ``steamos-manager/src/hardware.rs``:
      - Non-empty ``[[device]]`` array of ``DeviceMatch`` tables
      - Required non-empty ``device: String`` and ``variant: String``
      - Optional ``friendly_name: String`` and ``oui`` (3 hyphen-separated hex octets)
      - When ``dmi`` is present: required non-empty ``sys_vendor: String``, optional
        ``board_name`` / ``product_name`` strings
      - When ``dt`` is present: required non-empty ``compatible: String``, optional
        ``present`` array of safe relative paths, optional ``matches`` table of strings
      - At least one matcher (``dmi`` or ``dt``) on each ``[[device]]`` entry
    """
    parser = tomllib if toml_module is _UNSET else toml_module
    if parser is None:
        return {
            "path": rel_path,
            "valid_schema": False,
            "unverified_reason": "TOML parser unavailable (requires Python 3.11+ stdlib tomllib).",
            "matches": [],
            "dt_matchers": [],
            "dt_compatible": [],
            "declared_dt_compatible": [],
            "tuning_sections": [],
            "identity_only": False,
            "schema_errors": ["TOML parser unavailable; DeviceConfig schema cannot be verified."],
        }

    try:
        doc = parser.loads(text)
    except ValueError as exc:
        return {
            "path": rel_path,
            "valid_schema": False,
            "matches": [],
            "dt_matchers": [],
            "dt_compatible": [],
            "declared_dt_compatible": [],
            "tuning_sections": [],
            "identity_only": False,
            "schema_errors": [f"TOML syntax error: {exc}"],
        }

    if not isinstance(doc, dict):
        return {
            "path": rel_path,
            "valid_schema": False,
            "matches": [],
            "dt_matchers": [],
            "dt_compatible": [],
            "declared_dt_compatible": [],
            "tuning_sections": [],
            "identity_only": False,
            "schema_errors": ["TOML root must be a table."],
        }

    tuning_sections = [sec for sec in TUNING_CONFIG_SECTIONS if sec in doc]
    raw_devices = doc.get("device")
    if not isinstance(raw_devices, list) or not raw_devices:
        return {
            "path": rel_path,
            "valid_schema": False,
            "matches": [],
            "dt_matchers": [],
            "dt_compatible": [],
            "declared_dt_compatible": [],
            "tuning_sections": tuning_sections,
            "identity_only": len(tuning_sections) == 0,
            "schema_errors": ["Missing non-empty [[device]] array of DeviceMatch tables."],
        }

    schema_errors: list[str] = []
    dt_compats: list[str] = []
    dt_matchers: list[dict[str, Any]] = []
    matches: list[dict[str, Any]] = []

    for idx, entry in enumerate(raw_devices):
        if not isinstance(entry, dict):
            schema_errors.append(f"device[{idx}] is not a table")
            continue

        dev_name = entry.get("device")
        variant = entry.get("variant")
        if not isinstance(dev_name, str) or not dev_name.strip():
            schema_errors.append(f"device[{idx}] missing required non-empty string field 'device'")
        if not isinstance(variant, str) or not variant.strip():
            schema_errors.append(f"device[{idx}] missing required non-empty string field 'variant'")
        if "friendly_name" in entry and not isinstance(entry["friendly_name"], str):
            schema_errors.append(f"device[{idx}].friendly_name must be a string")
        if "oui" in entry:
            oui_val = entry["oui"]
            if not isinstance(oui_val, str) or not OUI_PATTERN.fullmatch(oui_val):
                schema_errors.append(
                    f"device[{idx}].oui must be 3 hyphen-separated hex octets (e.g. 'e0-31-9e')"
                )

        dmi_val = entry.get("dmi")
        if dmi_val is not None:
            if not isinstance(dmi_val, dict):
                schema_errors.append(f"device[{idx}].dmi must be a table")
            else:
                vendor = dmi_val.get("sys_vendor")
                if not isinstance(vendor, str) or not vendor.strip():
                    schema_errors.append(
                        f"device[{idx}].dmi missing required non-empty string 'sys_vendor'"
                    )
                for opt_k in ("board_name", "product_name"):
                    if opt_k in dmi_val and not isinstance(dmi_val[opt_k], str):
                        schema_errors.append(f"device[{idx}].dmi.{opt_k} must be a string")

        dt_val = entry.get("dt")
        compat: str | None = None
        present_list: list[str] = []
        matches_map: dict[str, str] = {}
        if dt_val is not None:
            if not isinstance(dt_val, dict):
                schema_errors.append(f"device[{idx}].dt must be a table")
            else:
                raw_compat = dt_val.get("compatible")
                if not isinstance(raw_compat, str) or not raw_compat.strip():
                    schema_errors.append(
                        f"device[{idx}].dt missing required non-empty string 'compatible'"
                    )
                else:
                    compat = raw_compat
                    dt_compats.append(compat)
                if "present" in dt_val:
                    pres = dt_val["present"]
                    if not isinstance(pres, list) or not all(
                        isinstance(x, str)
                        and x.strip()
                        and not x.startswith("/")
                        and ".." not in x.split("/")
                        for x in pres
                    ):
                        schema_errors.append(
                            f"device[{idx}].dt.present must be an array of safe relative paths"
                        )
                    else:
                        present_list = list(pres)
                if "matches" in dt_val:
                    mt = dt_val["matches"]
                    if not isinstance(mt, dict) or not all(
                        isinstance(k, str)
                        and k.strip()
                        and not k.startswith("/")
                        and ".." not in k.split("/")
                        and isinstance(v, str)
                        for k, v in mt.items()
                    ):
                        schema_errors.append(
                            f"device[{idx}].dt.matches must be a table of safe relative paths to strings"
                        )
                    else:
                        matches_map = dict(mt)

        if dmi_val is None and dt_val is None:
            schema_errors.append(f"device[{idx}] must define at least one matcher ('dmi' or 'dt')")

        match_entry = {
            "dt_compatible": compat,
            "dt_present": present_list,
            "dt_matches": matches_map,
            "device": dev_name if isinstance(dev_name, str) else None,
            "variant": variant if isinstance(variant, str) else None,
            "friendly_name": (
                entry.get("friendly_name") if isinstance(entry.get("friendly_name"), str) else None
            ),
        }
        matches.append(match_entry)
        if compat is not None:
            dt_matchers.append(match_entry)

    valid_schema = len(schema_errors) == 0
    return {
        "path": rel_path,
        "valid_schema": valid_schema,
        "matches": matches,
        "dt_matchers": dt_matchers if valid_schema else [],
        "dt_compatible": dt_compats if valid_schema else [],
        "declared_dt_compatible": dt_compats,
        "tuning_sections": tuning_sections,
        "identity_only": len(tuning_sections) == 0,
        "schema_errors": schema_errors,
        "has_gpu_performance": "gpu_performance" in doc,
        "has_performance_profile": "performance_profile" in doc,
    }


def _align4(offset: int) -> int:
    return (offset + 3) & ~3


def _read_cstr(blob: bytes, start: int) -> tuple[str, int]:
    end = blob.find(b"\x00", start)
    if end == -1:
        raise SteamosManagerError("Unterminated string in FDT blob")
    return blob[start:end].decode("utf-8", errors="replace"), end + 1


def parse_fdt_devicetree_identity(dtb_bytes: bytes) -> FdtDeviceTreeIdentity:
    """Parse a compiled Flattened Device Tree (.dtb) and extract /proc/device-tree identity.

    Returns root ``compatible`` string list (exact NUL-delimited entries), root ``model``,
    all present relative node/property paths under ``/``, and UTF-8 property string values.
    """
    if len(dtb_bytes) < 40 or len(dtb_bytes) > MAX_DTB_BYTES:
        raise SteamosManagerError(
            f"DTB size {len(dtb_bytes)} bytes out of valid bounds (40..{MAX_DTB_BYTES})"
        )
    magic, totalsize, off_struct, off_strings, _off_mem, version, _last_comp, _boot_cpu, size_strings, size_struct = struct.unpack_from(
        ">10I", dtb_bytes, 0
    )
    if magic != FDT_MAGIC:
        raise SteamosManagerError(f"Invalid FDT magic: 0x{magic:08x} (expected 0xd00dfeed)")
    if totalsize > len(dtb_bytes) or version < 17:
        raise SteamosManagerError(
            f"Malformed FDT header: totalsize={totalsize}, len={len(dtb_bytes)}, version={version}"
        )
    if off_struct + size_struct > totalsize or off_strings + size_strings > totalsize:
        raise SteamosManagerError("FDT structure or strings block exceeds totalsize")

    struct_end = off_struct + size_struct
    strings_end = off_strings + size_strings
    pos = off_struct
    stack: list[str] = []
    root_compatible: tuple[str, ...] = ()
    root_model: str | None = None
    present_paths: set[str] = set()
    string_properties: dict[str, str] = {}
    saw_end = False

    for _ in range(MAX_DTB_TOKENS):
        if pos + 4 > struct_end:
            raise SteamosManagerError("Unexpected end of FDT structure block")
        token = struct.unpack_from(">I", dtb_bytes, pos)[0]
        pos += 4

        if token == FDT_NOP:
            continue
        if token == FDT_END:
            saw_end = True
            break
        if token == FDT_BEGIN_NODE:
            name, next_pos = _read_cstr(dtb_bytes, pos)
            if next_pos > struct_end:
                raise SteamosManagerError("FDT node name extends past structure block")
            pos = _align4(next_pos)
            stack.append(name)
            rel_node = "/".join(p for p in stack if p)
            if rel_node:
                present_paths.add(rel_node)
        elif token == FDT_END_NODE:
            if not stack:
                raise SteamosManagerError("Unbalanced FDT_END_NODE token")
            stack.pop()
        elif token == FDT_PROP:
            if pos + 8 > struct_end:
                raise SteamosManagerError("Truncated FDT_PROP header")
            prop_len, nameoff = struct.unpack_from(">2I", dtb_bytes, pos)
            pos += 8
            if pos + prop_len > struct_end or off_strings + nameoff >= strings_end:
                raise SteamosManagerError("FDT_PROP payload or name offset out of bounds")
            prop_name, str_end_pos = _read_cstr(dtb_bytes, off_strings + nameoff)
            if str_end_pos > strings_end:
                raise SteamosManagerError("FDT property name extends past strings block")
            prop_data = dtb_bytes[pos : pos + prop_len]
            pos = _align4(pos + prop_len)

            if not stack:
                raise SteamosManagerError("FDT_PROP outside of any node")
            parent_rel = "/".join(p for p in stack if p)
            prop_rel = f"{parent_rel}/{prop_name}" if parent_rel else prop_name
            present_paths.add(prop_rel)

            if len(stack) == 1 and stack[0] == "":
                if prop_name == "compatible":
                    trimmed = prop_data[:-1] if prop_data.endswith(b"\x00") else prop_data
                    root_compatible = tuple(
                        item.decode("utf-8", errors="replace")
                        for item in trimmed.split(b"\x00")
                        if item
                    )
                elif prop_name == "model":
                    root_model = prop_data.rstrip(b"\x00").decode("utf-8", errors="replace")

            try:
                string_properties[prop_rel] = prop_data.decode("utf-8")
            except UnicodeDecodeError:
                pass
        else:
            raise SteamosManagerError(f"Unknown FDT token: 0x{token:08x}")

    if not saw_end or stack:
        raise SteamosManagerError("Malformed FDT: missing FDT_END or unclosed node")

    return FdtDeviceTreeIdentity(
        root_compatible=root_compatible,
        root_model=root_model,
        present_paths=frozenset(present_paths),
        string_properties=string_properties,
    )


def match_device_config_against_dt(
    parsed_profile: dict[str, Any],
    compatible_list: Sequence[str],
    *,
    present_paths: AbstractSet[str] = frozenset(),
    dt_properties: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Replicate Valve steamos-manager ``DeviceConfig::device_match()`` Devicetree logic."""
    if not parsed_profile.get("valid_schema", False):
        return None
    props = dt_properties or {}
    compat_tuple = tuple(compatible_list)

    for entry in parsed_profile.get("dt_matchers", []):
        compat = entry.get("dt_compatible")
        if not compat or compat not in compat_tuple:
            continue
        if any(req not in present_paths for req in entry.get("dt_present", [])):
            continue
        req_matches = entry.get("dt_matches", {})
        if any(props.get(k) != v for k, v in req_matches.items()):
            continue
        return {
            "profile_path": parsed_profile.get("path"),
            "dt_compatible": compat,
            "device": entry["device"],
            "variant": entry["variant"],
            "friendly_name": entry.get("friendly_name"),
            "identity_only": parsed_profile.get("identity_only", False),
        }
    return None


def evaluate_profiles_against_dtb(
    dtb_path: Path,
    profiles: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate one or more steamos-manager DeviceConfig profiles against a compiled .dtb file."""
    try:
        st = os.stat(dtb_path)
    except OSError as exc:
        raise SteamosManagerError(f"Cannot access DTB file {dtb_path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SteamosManagerError(f"DTB path is not a regular file: {dtb_path}")
    if st.st_size > MAX_DTB_BYTES:
        raise SteamosManagerError(f"DTB file exceeds {MAX_DTB_BYTES} byte limit: {dtb_path}")

    dtb_bytes = dtb_path.read_bytes()
    dt_id = parse_fdt_devicetree_identity(dtb_bytes)

    if profiles is None:
        profiles = [
            validate_device_config_toml(
                f"/{PICO4_PROFILE_RELPATH}", render_pico4_identity_profile()
            )
        ]

    matched: list[dict[str, Any]] = []
    for prof in profiles:
        hit = match_device_config_against_dt(
            prof,
            dt_id.root_compatible,
            present_paths=dt_id.present_paths,
            dt_properties=dt_id.string_properties,
        )
        if hit is not None:
            matched.append(hit)

    ambiguous = len(matched) > 1
    if len(matched) == 1:
        device_model = (matched[0]["device"], matched[0]["variant"])
    else:
        device_model = ("unknown", "unknown")

    return {
        "dtb_path": str(dtb_path),
        "root_model": dt_id.root_model,
        "root_compatible": list(dt_id.root_compatible),
        "matched": len(matched) == 1,
        "ambiguous_shadowing": ambiguous,
        "matched_profiles": matched,
        "device_model": list(device_model),
        "target_steamos_manager": dict(STEAMOS_MANAGER_TARGET),
        "boot_ready": False,
    }


def _reject_host_system_path(out_dir: Path) -> None:
    """Refuse staging into host OS system directories (even if non-existent)."""
    expanded = Path(os.path.abspath(os.fspath(out_dir)))
    if expanded == Path("/"):
        raise SteamosManagerError("Refusing to stage steamos-manager profile into '/'")
    for prefix in FORBIDDEN_HOST_PREFIXES:
        if expanded == prefix or prefix in expanded.parents:
            raise SteamosManagerError(
                f"Refusing to stage steamos-manager profile under host system path {prefix}: {out_dir}"
            )


def build_pico4_steamos_manager_cpio_entry() -> Any:
    """Return a single opt-in ``CpioEntry`` for ``/usr/share/steamos-manager/devices/pico-phoenix.toml``.

    Reuses ``vm/frico_vm/initramfs.py`` read-only so integrated ext4/initramfs runs can
    compose the verified identity-only PICO 4 profile directly without modifying host paths.
    """
    try:
        from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
    except ImportError:
        vm_str = str(SIBLING_VM_DIR)
        if SIBLING_VM_DIR.is_dir() and vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        try:
            from frico_vm import initramfs as vm_initramfs  # type: ignore[import-not-found]
        except ImportError as exc:
            raise SteamosManagerError(
                f"Unable to import CpioEntry from sibling vm/ ({SIBLING_VM_DIR}): {exc}"
            ) from exc

    content = render_pico4_identity_profile()
    parsed = validate_device_config_toml(f"/{PICO4_PROFILE_RELPATH}", content)
    if not parsed["valid_schema"] or not parsed["identity_only"]:
        raise SteamosManagerError("Internal error: rendered PICO 4 profile failed self-validation")

    return vm_initramfs.CpioEntry(
        path=PICO4_PROFILE_RELPATH,
        mode=stat.S_IFREG | 0o644,
        data=content.encode("utf-8"),
    )


def stage_pico4_steamos_manager_profile(out_dir: Path) -> dict[str, Any]:
    """Opt-in private image staging for the verified identity-only PICO 4 steamos-manager profile.

    Creates a fresh private directory (0700 dirs, 0600 files), refuses symlinks / ``..`` /
    existing targets / host system directories, and writes ONLY
    ``usr/share/steamos-manager/devices/pico-phoenix.toml`` plus ``manifest.json``.
    """
    _reject_host_system_path(out_dir)
    content = render_pico4_identity_profile()
    parsed = validate_device_config_toml(f"/{PICO4_PROFILE_RELPATH}", content)
    if not parsed["valid_schema"] or not parsed["identity_only"]:
        raise SteamosManagerError("Internal error: rendered PICO 4 profile failed self-validation")

    try:
        root_fd, out_real = _create_confined_fresh_root(out_dir)
    except OverlayStageError as exc:
        raise SteamosManagerError(str(exc)) from exc

    raw = content.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    try:
        try:
            _write_confined_new_file(root_fd, PICO4_PROFILE_RELPATH, raw, 0o600)
        except OverlayStageError as exc:
            raise SteamosManagerError(str(exc)) from exc

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "artifact_kind": "verified_steamos_manager_identity_profile_overlay",
            "target_steamos_manager": dict(STEAMOS_MANAGER_TARGET),
            "target_board_compatible": PICO4_BOARD_COMPATIBLE,
            "excluded_compatibles": sorted(AMBIGUOUS_PICO4_COMPATIBLES | {"qcom,sm8650"}),
            "identity_only": True,
            "auto_tuning": False,
            "contains_sysfs_controls": False,
            "contains_proprietary_blobs": False,
            "license": "MIT",
            "output_dir": str(out_real),
            "staged_files": [
                {
                    "relative_path": PICO4_PROFILE_RELPATH,
                    "size_bytes": len(raw),
                    "sha256": digest,
                    "license": "MIT",
                    "active_inside_target_rootfs": True,
                    "identity_only": True,
                    "purpose": (
                        "Verified minimal identity-only steamos-manager 26.4.1-2 device profile "
                        "matching exact Devicetree compatible 'pico,phoenix' (no tuning controls)"
                    ),
                }
            ],
            "boot_ready": False,
            "remaining_hard_blockers": list(REMAINING_HARD_BLOCKERS),
        }
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        try:
            _write_confined_new_file(root_fd, "manifest.json", manifest_bytes, 0o600)
        except OverlayStageError as exc:
            raise SteamosManagerError(str(exc)) from exc
        return manifest
    finally:
        os.close(root_fd)


def _sha256_regular_file(path: Path, label: str) -> tuple[int, str]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SteamosManagerError(f"Cannot access {label} ({path}): {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SteamosManagerError(f"{label} must be a regular non-symlink file: {path}")
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def _verify_pinned_guest_binary(
    sysroot_dir: Path,
    relpath: str,
    *,
    expected_size: int,
    expected_sha256: str,
    label: str,
) -> Path:
    """Ensure a guest binary inside sysroot_dir matches the exact pinned 26.4.1-2 AArch64 ELF."""
    if not sysroot_dir.is_dir():
        raise SteamosManagerError(f"Verified FOSS sysroot directory does not exist: {sysroot_dir}")
    sysroot_real = sysroot_dir.resolve()
    _reject_host_system_path(sysroot_real)

    bin_path = sysroot_real / relpath
    try:
        bin_resolved = bin_path.resolve(strict=True)
    except OSError as exc:
        raise SteamosManagerError(f"Missing pinned {label} at {bin_path}: {exc}") from exc
    if sysroot_real not in bin_resolved.parents:
        raise SteamosManagerError(f"Pinned {label} escapes sysroot directory: {bin_path}")

    size, digest = _sha256_regular_file(bin_path, label)
    if size != expected_size or digest != expected_sha256:
        raise SteamosManagerError(
            f"Pinned {label} integrity mismatch (refusing unpinned/arbitrary binary): "
            f"got size={size} sha256={digest}, expected size={expected_size} sha256={expected_sha256}"
        )
    try:
        elf = analyze_elf(bin_path, display_path=f"/{relpath}", follow_symlinks=False)
    except ELFParseError as exc:
        raise SteamosManagerError(f"Pinned {label} failed ELF check: {exc}") from exc
    if elf.machine_id != EM_AARCH64:
        raise SteamosManagerError(
            f"Pinned {label} is not AArch64 ELF (machine={elf.machine_name}); native execution forbidden"
        )
    return bin_path


def _resolve_host_elf_closure(binaries: Sequence[Path]) -> tuple[Path, list[tuple[Path, str]]]:
    """Resolve ONLY the exact host interpreter + transitive DT_NEEDED libraries via pure-Python ELF parsing."""
    interp_path: Path | None = None
    soname_to_real: dict[str, Path] = {}
    queue: list[Path] = []
    seen_real: set[Path] = set()

    for b in binaries:
        real_b = b.resolve(strict=True)
        if real_b not in seen_real:
            seen_real.add(real_b)
            queue.append(real_b)

    while queue:
        cur = queue.pop(0)
        try:
            elf = analyze_elf(cur, follow_symlinks=True)
        except ELFParseError as exc:
            raise SteamosManagerError(f"Failed to inspect host helper ELF {cur}: {exc}") from exc

        if elf.interp:
            cand_interp = Path(elf.interp)
            if not cand_interp.is_file():
                raise SteamosManagerError(f"Host ELF interpreter missing: {cand_interp}")
            real_interp = cand_interp.resolve(strict=True)
            if interp_path is None:
                interp_path = real_interp
            elif interp_path != real_interp:
                raise SteamosManagerError(
                    f"Inconsistent host ELF interpreters: {interp_path} vs {real_interp}"
                )
            soname_to_real[cand_interp.name] = real_interp

        for soname in elf.needed_libs:
            if soname in soname_to_real:
                continue
            found: Path | None = None
            for search_dir in HOST_LIB_SEARCH_DIRS:
                cand = search_dir / soname
                if cand.is_file():
                    found = cand.resolve(strict=True)
                    break
            if found is None:
                raise SteamosManagerError(
                    f"Cannot resolve required host library {soname!r} for sandboxed helper {cur}"
                )
            soname_to_real[soname] = found
            if found not in seen_real:
                seen_real.add(found)
                queue.append(found)

    if interp_path is None:
        raise SteamosManagerError("Could not determine host ELF dynamic linker for bwrap sandbox")

    return interp_path, sorted((real_p, soname) for soname, real_p in soname_to_real.items())


def _require_host_sandbox_tool(name: str) -> Path:
    resolved = shutil.which(name)
    if resolved is None:
        raise SteamosManagerError(
            f"Required sandboxing tool {name!r} not found in PATH; refusing unisolated fallback"
        )
    return Path(resolved).resolve(strict=True)


def _build_bwrap_sandbox_command(
    *,
    bwrap_bin: Path,
    host_bins: Mapping[str, Path],
    extra_bwrap_args: Sequence[str],
    inner_argv: Sequence[str],
) -> tuple[list[str], Path]:
    """Build a fail-closed ``bwrap --unshare-all`` command with minimal ``/host-emu`` allowlist.

    Enforces:
      - ``--unshare-all`` (user, ipc, pid, net, uts, cgroup; never ``--share-net``)
      - ``--uid 1000 --gid 1000 --die-with-parent --new-session --clearenv``
      - Blank ``--tmpfs /`` root with ONLY allowlisted host binaries & their exact ELF libs
        bound read-only under ``/host-emu/{bin,lib}``
      - Minimal ``--dev /dev``, fresh ``--proc /proc``, private empty ``--tmpfs /sys``,
        private ``--tmpfs /etc``, private ``--tmpfs /tmp``
      - Zero host ``/home``, real ``/sys``, real ``/etc``, host ``/usr``, host D-Bus, or network
    """
    interp_real, host_libs = _resolve_host_elf_closure(list(host_bins.values()))

    cmd: list[str] = [
        str(bwrap_bin),
        "--unshare-all",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--tmpfs",
        "/",
        "--dir",
        "/host-emu",
        "--dir",
        "/host-emu/bin",
        "--dir",
        "/host-emu/lib",
        "--dir",
        "/tmp",
        "--dir",
        "/tmp/home",
        "--dir",
        "/tmp/run",
        "--dir",
        "/tmp/config",
        "--dir",
        "/tmp/state",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/sys",
        "--tmpfs",
        "/etc",
        "--setenv",
        "HOME",
        "/tmp/home",
        "--setenv",
        "XDG_CONFIG_HOME",
        "/tmp/config",
        "--setenv",
        "XDG_STATE_HOME",
        "/tmp/state",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/tmp/run",
        "--setenv",
        "RUST_LOG",
        "info",
    ]
    for bin_name, real_bin in sorted(host_bins.items()):
        cmd.extend(["--ro-bind", str(real_bin.resolve(strict=True)), f"/host-emu/bin/{bin_name}"])
    for real_lib, soname in host_libs:
        cmd.extend(["--ro-bind", str(real_lib), f"/host-emu/lib/{soname}"])
    cmd.extend(extra_bwrap_args)
    cmd.append("--")
    cmd.extend(inner_argv)
    return cmd, interp_real


def verify_profile_with_manager_binary(
    profile_path: Path,
    *,
    sysroot_dir: Path,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """Validate a TOML profile using the pinned ``steamos-manager 26.4.1-2`` inside ``bwrap --unshare-all``.

    Fail-closed confinement:
      - Requires ``bwrap`` (``--unshare-all``) and ``qemu-aarch64``; no native execution or
        unisolated fallback if prerequisites are missing.
      - Verifies the exact pinned SHA-256 of ``usr/lib/steamos-manager`` (``26.4.1-2``)
        and AArch64 ELF header before executing anything.
      - Exposes ONLY minimal allowlisted host libraries for ``qemu-aarch64`` under
        ``/host-emu/lib`` and read-only guest ``/guest/usr``; zero host ``/usr``, ``/home``,
        real ``/sys``, real ``/etc``, host D-Bus, mounts, devices, or network.
    """
    if not (1.0 <= timeout_sec <= 60.0):
        raise SteamosManagerError(f"timeout_sec must be between 1 and 60, got {timeout_sec}")
    if not profile_path.is_file():
        raise SteamosManagerError(f"Profile path is not a regular file: {profile_path}")

    bwrap_bin = _require_host_sandbox_tool("bwrap")
    qemu_bin = _require_host_sandbox_tool("qemu-aarch64")
    _verify_pinned_guest_binary(
        sysroot_dir,
        PINNED_STEAMOS_MANAGER_BIN_RELPATH,
        expected_size=PINNED_STEAMOS_MANAGER_BIN_SIZE,
        expected_sha256=PINNED_STEAMOS_MANAGER_BIN_SHA256,
        label="steamos-manager 26.4.1-2 binary",
    )
    sysroot_usr = sysroot_dir.resolve() / "usr"
    if not sysroot_usr.is_dir() or sysroot_usr.is_symlink():
        raise SteamosManagerError(f"Verified FOSS sysroot missing real usr/ directory: {sysroot_usr}")

    interp_real, _ = _resolve_host_elf_closure([qemu_bin])
    cmd, _ = _build_bwrap_sandbox_command(
        bwrap_bin=bwrap_bin,
        host_bins={"qemu-aarch64": qemu_bin},
        extra_bwrap_args=[
            "--tmpfs",
            "/guest",
            "--ro-bind",
            str(sysroot_usr),
            "/guest/usr",
            "--symlink",
            "usr/lib",
            "/guest/lib",
            "--ro-bind",
            str(profile_path.resolve(strict=True)),
            "/tmp/profile.toml",
            "--setenv",
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/tmp/run/closed-session-bus",
            "--setenv",
            "DBUS_SYSTEM_BUS_ADDRESS",
            "unix:path=/tmp/run/closed-system-bus",
        ],
        inner_argv=[
            f"/host-emu/lib/{interp_real.name}",
            "--library-path",
            "/host-emu/lib",
            "/host-emu/bin/qemu-aarch64",
            "-cpu",
            DEFAULT_QEMU_CPU,
            "-L",
            "/guest",
            f"/guest/{PINNED_STEAMOS_MANAGER_BIN_RELPATH}",
            "--device-config",
            "/tmp/profile.toml",
        ],
    )

    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SteamosManagerError(f"Sandboxed steamos-manager invocation failed: {exc}") from exc

    if proc.stderr.lstrip().startswith("bwrap:"):
        raise SteamosManagerError(f"bwrap sandbox enforcement failed: {proc.stderr.strip()}")

    combined = f"{proc.stdout}\n{proc.stderr}"
    toml_error = "TOML parse error" in proc.stderr or "Failed to read config file" in combined
    reached_closed_dbus = "Error connecting to DBus" in combined and not toml_error
    return {
        "sandbox": "bwrap_unshare_all_qemu_aarch64",
        "qemu_cpu": DEFAULT_QEMU_CPU,
        "profile_path": str(profile_path),
        "pinned_manager_sha256": PINNED_STEAMOS_MANAGER_BIN_SHA256,
        "return_code": proc.returncode,
        "toml_accepted": reached_closed_dbus,
        "toml_rejected": toml_error,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "host_isolated": True,
        "physical_hardware_verified": False,
        "boot_ready": False,
    }


def _make_ephemeral_dbus_config(bus_type: str, socket_path: str) -> str:
    return (
        '<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"\n'
        ' "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n'
        "<busconfig>\n"
        f"  <type>{bus_type}</type>\n"
        "  <keep_umask/>\n"
        f"  <listen>unix:path={socket_path}</listen>\n"
        "  <auth>EXTERNAL</auth>\n"
        "  <auth>ANONYMOUS</auth>\n"
        "  <allow_anonymous/>\n"
        '  <policy context="default">\n'
        '    <allow send_destination="*" eavesdrop="true"/>\n'
        '    <allow eavesdrop="true"/>\n'
        '    <allow own="*"/>\n'
        "  </policy>\n"
        "</busconfig>\n"
    )


def verify_automatic_selection_in_sandbox(
    *,
    sysroot_dir: Path,
    dtb_path: Path | None = None,
    compatible_list: Sequence[str] | None = None,
    extra_profiles: Mapping[str, str] | None = None,
    timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Exercise actual automatic ``DeviceConfig::load()`` selection inside ``bwrap --unshare-all``.

    Runs the pinned shipped ``steamos-manager 26.4.1-2`` binary WITHOUT ``--device-config``
    against the default ``/usr/share/steamos-manager/devices/*.toml`` search path (all
    shipped profiles from ``sysroot_dir`` plus optional ``extra_profiles``) and a private
    synthetic ``/proc/device-tree/compatible`` populated from ``dtb_path`` or
    ``compatible_list``. Queries ``Manager2.DeviceModel`` over ephemeral zero-activation
    in-sandbox ``dbus-daemon`` instances using the pinned ``steamosctl`` binary.

    Isolation & limits:
      - Strictly inside ``bwrap --unshare-all`` (zero host bus, host ``/home``, real
        ``/sys``, real ``/etc``, host ``/usr``, mounts, devices, activation, or network).
      - Uses an empty read-only ``platform.toml`` and private in-memory tmpfs ``/sys``
        (never touches real sysfs).
      - Exercises synthetic Devicetree fixtures only (``physical_hardware_verified: False``).
      - Note: under ``qemu-aarch64 -L``, ``openat`` translates ``/proc/device-tree/compatible``
        to the guest prefix while ``statx`` (used by ``dt.present``) does not; this harness
        verifies ``dt.compatible`` selection and explicitly documents that boundary.
    """
    if not (2.0 <= timeout_sec <= 60.0):
        raise SteamosManagerError(f"timeout_sec must be between 2 and 60, got {timeout_sec}")
    if (dtb_path is None) == (compatible_list is None):
        raise SteamosManagerError("Specify exactly one of dtb_path or compatible_list")

    dtb_sha256: str | None = None
    dtb_model: str | None = None
    if dtb_path is not None:
        dtb_size, dtb_sha256 = _sha256_regular_file(dtb_path, "DTB file")
        if dtb_size > MAX_DTB_BYTES:
            raise SteamosManagerError(f"DTB file exceeds {MAX_DTB_BYTES} byte limit: {dtb_path}")
        dt_id = parse_fdt_devicetree_identity(dtb_path.read_bytes())
        compat_tuple = dt_id.root_compatible
        dtb_model = dt_id.root_model
    else:
        assert compatible_list is not None
        cleaned: list[str] = []
        for entry in compatible_list:
            if not isinstance(entry, str) or not entry or "\x00" in entry:
                raise SteamosManagerError(f"Invalid Devicetree compatible entry: {entry!r}")
            cleaned.append(entry)
        compat_tuple = tuple(cleaned)
    if not compat_tuple:
        raise SteamosManagerError("Devicetree root compatible list is empty")

    bwrap_bin = _require_host_sandbox_tool("bwrap")
    qemu_bin = _require_host_sandbox_tool("qemu-aarch64")
    dbus_daemon_bin = _require_host_sandbox_tool("dbus-daemon")
    sh_bin = _require_host_sandbox_tool("sh")
    sleep_bin = _require_host_sandbox_tool("sleep")
    mkdir_bin = _require_host_sandbox_tool("mkdir")
    mkfifo_bin = _require_host_sandbox_tool("mkfifo")

    _verify_pinned_guest_binary(
        sysroot_dir,
        PINNED_STEAMOS_MANAGER_BIN_RELPATH,
        expected_size=PINNED_STEAMOS_MANAGER_BIN_SIZE,
        expected_sha256=PINNED_STEAMOS_MANAGER_BIN_SHA256,
        label="steamos-manager 26.4.1-2 binary",
    )
    _verify_pinned_guest_binary(
        sysroot_dir,
        PINNED_STEAMOSCTL_BIN_RELPATH,
        expected_size=PINNED_STEAMOSCTL_BIN_SIZE,
        expected_sha256=PINNED_STEAMOSCTL_BIN_SHA256,
        label="steamosctl 26.4.1-2 binary",
    )

    sysroot_real = sysroot_dir.resolve()
    sysroot_usr = sysroot_real / "usr"
    if not sysroot_usr.is_dir() or sysroot_usr.is_symlink():
        raise SteamosManagerError(f"Verified FOSS sysroot missing real usr/ directory: {sysroot_usr}")
    shipped_devices_dir = sysroot_real / STEAMOS_MANAGER_DEVICES_DIR
    if not shipped_devices_dir.is_dir() or shipped_devices_dir.is_symlink():
        raise SteamosManagerError(
            f"Verified FOSS sysroot missing real shipped devices dir: {shipped_devices_dir}"
        )

    host_bins = {
        "qemu-aarch64": qemu_bin,
        "dbus-daemon": dbus_daemon_bin,
        "sh": sh_bin,
        "sleep": sleep_bin,
        "mkdir": mkdir_bin,
        "mkfifo": mkfifo_bin,
    }
    interp_real, _ = _resolve_host_elf_closure(list(host_bins.values()))

    with tempfile.TemporaryDirectory(prefix="frico-sm-autosel-") as td:
        tmp = Path(td)
        sm_share = tmp / "sm_share"
        sm_devs = sm_share / "devices"
        sm_devs.mkdir(parents=True)

        shipped_count = 0
        for item in sorted(shipped_devices_dir.iterdir()):
            if item.is_file() and not item.is_symlink() and item.suffix == ".toml":
                (sm_devs / item.name).write_bytes(item.read_bytes())
                shipped_count += 1
        if shipped_count == 0:
            raise SteamosManagerError(
                f"No shipped .toml device profiles found in {shipped_devices_dir}"
            )

        added_profiles: list[str] = []
        for fname, content in (extra_profiles or {}).items():
            if (
                not fname.endswith(".toml")
                or "/" in fname
                or "\\" in fname
                or fname in (".", "..")
                or "\x00" in fname
            ):
                raise SteamosManagerError(f"Unsafe extra_profiles filename: {fname!r}")
            (sm_devs / fname).write_text(content, encoding="utf-8")
            added_profiles.append(fname)

        # Empty platform.toml ensures zero external helper scripts or systemd units are configured
        (sm_share / "platform.toml").write_text(
            "# Empty isolated test platform.toml (no scripts/services)\n", encoding="utf-8"
        )

        dt_dir = tmp / "device-tree"
        dt_dir.mkdir()
        (dt_dir / "compatible").write_bytes(("\x00".join(compat_tuple) + "\x00").encode("utf-8"))

        syn_etc = tmp / "syn_etc"
        syn_etc.mkdir()
        (syn_etc / "passwd").write_text(
            "sandbox:x:1000:1000::/tmp/home:/host-emu/bin/sh\n", encoding="utf-8"
        )
        (syn_etc / "group").write_text("sandbox:x:1000:\n", encoding="utf-8")
        (syn_etc / "nsswitch.conf").write_text("passwd: files\ngroup: files\n", encoding="utf-8")

        sys_bus_conf = tmp / "dbus-system.conf"
        ses_bus_conf = tmp / "dbus-session.conf"
        sys_bus_conf.write_text(
            _make_ephemeral_dbus_config("system", "/tmp/run/system-bus"), encoding="utf-8"
        )
        ses_bus_conf.write_text(
            _make_ephemeral_dbus_config("session", "/tmp/run/session-bus"), encoding="utf-8"
        )

        runner_script = tmp / "run-auto-select.sh"
        runner_script.write_text(
            f"""set -eu
LD=/host-emu/lib/{interp_real.name}
QEMU=/host-emu/bin/qemu-aarch64
QEMU_CPU={DEFAULT_QEMU_CPU}
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/run/system-bus
export DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/run/session-bus

# In-memory tmpfs stub under private /sys so root daemon initializes without touching host sysfs
"$LD" --library-path /host-emu/lib /host-emu/bin/mkdir -p /sys/kernel/tracing/instances/steamos-log-submitter/events/oom/mark_victim
"$LD" --library-path /host-emu/lib /host-emu/bin/mkfifo /sys/kernel/tracing/instances/steamos-log-submitter/trace_pipe
exec 3<>/sys/kernel/tracing/instances/steamos-log-submitter/trace_pipe
printf '[services.ds_inhibit]\\nenabled = false\\n' >/etc/steamos-manager/state.toml

"$LD" --library-path /host-emu/lib /host-emu/bin/dbus-daemon --config-file=/tmp/dbus-system.conf --nofork >/tmp/dbus-sys.log 2>&1 &
"$LD" --library-path /host-emu/lib /host-emu/bin/dbus-daemon --config-file=/tmp/dbus-session.conf --nofork >/tmp/dbus-ses.log 2>&1 &

i=0
while {{ [ ! -S /tmp/run/system-bus ] || [ ! -S /tmp/run/session-bus ]; }} && [ $i -lt 40 ]; do
    i=$((i + 1))
    "$LD" --library-path /host-emu/lib /host-emu/bin/sleep 0.05
done

# Start pinned steamos-manager 26.4.1-2 with NO --device-config (default automatic discovery)
"$LD" --library-path /host-emu/lib "$QEMU" -cpu "$QEMU_CPU" -L /guest /guest/{PINNED_STEAMOS_MANAGER_BIN_RELPATH} -r >/tmp/sm-root.log 2>&1 &
"$LD" --library-path /host-emu/lib /host-emu/bin/sleep 0.3
"$LD" --library-path /host-emu/lib "$QEMU" -cpu "$QEMU_CPU" -L /guest /guest/{PINNED_STEAMOS_MANAGER_BIN_RELPATH} >/tmp/sm-user.log 2>&1 &

out=""
i=0
while [ $i -lt 40 ]; do
    out=$("$LD" --library-path /host-emu/lib "$QEMU" -cpu "$QEMU_CPU" -L /guest /guest/{PINNED_STEAMOSCTL_BIN_RELPATH} get-all-properties 2>/tmp/ctl.err || true)
    case "$out" in
        *DeviceModel*) break ;;
    esac
    i=$((i + 1))
    "$LD" --library-path /host-emu/lib /host-emu/bin/sleep 0.1
done

printf '%s\\n' "$out"
exit 0
""",
            encoding="utf-8",
        )

        cmd, _ = _build_bwrap_sandbox_command(
            bwrap_bin=bwrap_bin,
            host_bins=host_bins,
            extra_bwrap_args=[
                "--tmpfs",
                "/var",
                "--dir",
                "/var/lib",
                "--dir",
                "/var/lib/steamos-manager",
                "--dir",
                "/etc/steamos-manager",
                "--ro-bind",
                str(syn_etc / "passwd"),
                "/etc/passwd",
                "--ro-bind",
                str(syn_etc / "group"),
                "/etc/group",
                "--ro-bind",
                str(syn_etc / "nsswitch.conf"),
                "/etc/nsswitch.conf",
                "--tmpfs",
                "/guest",
                "--ro-bind",
                str(sysroot_real / "usr"),
                "/guest/usr",
                "--symlink",
                "usr/lib",
                "/guest/lib",
                "--ro-bind",
                str(sm_share),
                "/guest/usr/share/steamos-manager",
                "--ro-bind",
                str(sm_share),
                "/usr/share/steamos-manager",
                "--dir",
                "/guest/proc",
                "--ro-bind",
                str(dt_dir),
                "/guest/proc/device-tree",
                "--ro-bind",
                str(sys_bus_conf),
                "/tmp/dbus-system.conf",
                "--ro-bind",
                str(ses_bus_conf),
                "/tmp/dbus-session.conf",
                "--ro-bind",
                str(runner_script),
                "/tmp/run-auto-select.sh",
            ],
            inner_argv=[
                f"/host-emu/lib/{interp_real.name}",
                "--library-path",
                "/host-emu/lib",
                "/host-emu/bin/sh",
                "/tmp/run-auto-select.sh",
            ],
        )

        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SteamosManagerError(
                f"Sandboxed automatic selection run failed: {exc}"
            ) from exc

    if proc.stderr.lstrip().startswith("bwrap:"):
        raise SteamosManagerError(f"bwrap sandbox enforcement failed: {proc.stderr.strip()}")

    match = DEVICE_MODEL_RE.search(proc.stdout)
    if match is None:
        raise SteamosManagerError(
            "Sandboxed steamos-manager/steamosctl did not return Manager2.DeviceModel "
            f"(rc={proc.returncode}, stderr={proc.stderr.strip()!r}, stdout={proc.stdout.strip()!r})"
        )
    device_model = [match.group(1), match.group(2)]
    return {
        "sandbox": "bwrap_unshare_all_qemu_aarch64_ephemeral_dbus",
        "qemu_cpu": DEFAULT_QEMU_CPU,
        "pinned_manager_sha256": PINNED_STEAMOS_MANAGER_BIN_SHA256,
        "pinned_steamosctl_sha256": PINNED_STEAMOSCTL_BIN_SHA256,
        "default_search_path_used": True,
        "device_config_override_used": False,
        "shipped_profile_count": shipped_count,
        "extra_profiles_installed": added_profiles,
        "dtb_path": str(dtb_path) if dtb_path is not None else None,
        "dtb_sha256": dtb_sha256,
        "dtb_model": dtb_model,
        "synthetic_root_compatible": list(compat_tuple),
        "device_model_observed": device_model,
        "selected": device_model != ["unknown", "unknown"],
        "return_code": proc.returncode,
        "host_isolated": True,
        "synthetic_devicetree": True,
        "physical_hardware_verified": False,
        "boot_ready": False,
    }
