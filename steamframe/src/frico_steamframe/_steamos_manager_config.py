# SPDX-License-Identifier: MIT
"""SteamOS Manager identity policy and TOML parsing."""

from __future__ import annotations

import re
from typing import Any, Protocol, cast

tomllib: _TomlLoader | None
try:
    import tomllib as _tomllib  # Python 3.11+ stdlib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None
else:
    tomllib = _tomllib

from .catalog import PICO4_BOARD_COMPATIBLE, PICO4_SOC_COMPATIBLE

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
        "qcom,kona-mtp",  # Stock Qualcomm ABL overlay compatible (shared across Kona boards)
        "qcom,kona",  # Downstream Qualcomm SoC compatible
    }
)

OUI_PATTERN = re.compile(r"^[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}$")


class SteamosManagerError(ValueError):
    """Raised on invalid steamos-manager profile, DTB input, staging path, or check failure."""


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


class _TomlLoader(Protocol):
    def loads(self, text: str, /) -> dict[str, Any]: ...


def validate_device_config_toml(
    rel_path: str,
    text: str,
    *,
    toml_module: object = _UNSET,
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
    parser = (
        tomllib if toml_module is _UNSET else cast("_TomlLoader | None", toml_module)
    )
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
            "schema_errors": [
                "TOML parser unavailable; DeviceConfig schema cannot be verified."
            ],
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
            "schema_errors": [
                "Missing non-empty [[device]] array of DeviceMatch tables."
            ],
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
            schema_errors.append(
                f"device[{idx}] missing required non-empty string field 'device'"
            )
        if not isinstance(variant, str) or not variant.strip():
            schema_errors.append(
                f"device[{idx}] missing required non-empty string field 'variant'"
            )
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
                        schema_errors.append(
                            f"device[{idx}].dmi.{opt_k} must be a string"
                        )

        dt_val = entry.get("dt")
        compat: str | None = None
        present_list: list[str] = []
        matches_map: dict[str, str] = {}
        if dt_val is not None:
            if not isinstance(dt_val, dict):
                schema_errors.append(f"device[{idx}].dt must be a table")
            else:
                raw_compat = dt_val.get("compatible")
                if (
                    not isinstance(raw_compat, str)
                    or not raw_compat.strip()
                    or "\x00" in raw_compat
                ):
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
                        and "\x00" not in x
                        and not x.startswith("/")
                        and not x.endswith("/")
                        and all(seg and seg not in (".", "..") for seg in x.split("/"))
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
                        and "\x00" not in k
                        and not k.startswith("/")
                        and not k.endswith("/")
                        and all(seg and seg not in (".", "..") for seg in k.split("/"))
                        and isinstance(v, str)
                        for k, v in mt.items()
                    ):
                        schema_errors.append(
                            f"device[{idx}].dt.matches must be a table of safe relative paths to strings"
                        )
                    else:
                        matches_map = dict(mt)

        if dmi_val is None and dt_val is None:
            schema_errors.append(
                f"device[{idx}] must define at least one matcher ('dmi' or 'dt')"
            )

        match_entry = {
            "dt_compatible": compat,
            "dt_present": present_list,
            "dt_matches": matches_map,
            "device": dev_name if isinstance(dev_name, str) else None,
            "variant": variant if isinstance(variant, str) else None,
            "friendly_name": (
                entry.get("friendly_name")
                if isinstance(entry.get("friendly_name"), str)
                else None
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
