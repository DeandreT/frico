# SPDX-License-Identifier: MIT
"""Offline reproducible PICO 4 Devicetree Blob (.dtb) builder using cpp + dtc.

Compiles a Devicetree source (.dts) from an explicitly supplied local kernel
source tree using Linux 7.2 Kbuild-equivalent C preprocessor (`cpp`) and
Devicetree Compiler (`dtc`) flags, then immediately verifies the compiled binary
through Frico's own FDT v17 parser.

No third-party source files are redistributed or downloaded by this tool.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import TypedDict

from .fdt import DeviceTreeDocument, load_devicetree

DEFAULT_PICO4_DTS_REL = Path("arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts")


class _UpstreamReference(TypedDict):
    repository: str
    branch: str
    commit: str
    dts_path: str
    dts_license: str
    included_pico4_dtsi_licenses: dict[str, str]
    base_kernel_tree_license: str


# Upstream reference provenance tested by Frico (informational only; never fetched here)
TESTED_UPSTREAM_SOURCE: _UpstreamReference = {
    "repository": "https://github.com/overpressure/linux",
    "branch": "phoenix/7.2",
    "commit": "dc26a086d9744a3fbc6f0adedd0927ea4422a67f",
    "dts_path": "arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts",
    "dts_license": "BSD-3-Clause",
    "included_pico4_dtsi_licenses": {
        "sm8250-pico4-phoenix-dtbo-sink.dtsi": "GPL-2.0-only",
        "sm8250-pico4-phoenix-panel.dtsi": "GPL-2.0-only",
    },
    "base_kernel_tree_license": "GPL-2.0-only (with BSD-2-Clause/BSD-3-Clause dual-licensed headers/dtsi per SPDX)",
}

# Matching Linux 7.2 scripts/Makefile.dtbs default warning suppressions
LINUX_72_DTC_WARN_FLAGS: list[str] = [
    "-Wno-unique_unit_address",
    "-Wno-unit_address_vs_reg",
    "-Wno-avoid_unnecessary_addr_size",
    "-Wno-alias_paths",
    "-Wno-interrupt_map",
    "-Wno-simple_bus_reg",
]


class DtbBuildError(RuntimeError):
    """Raised when offline cpp/dtc compilation fails or inputs/tools are invalid."""


class _FdtSummary(TypedDict):
    fdt_version: int | None
    total_size: int | None
    root_model: str | None
    root_compatibles: list[str]
    qcom_msm_id: list[list[int | str]]
    qcom_board_id: list[list[str]]
    node_count: int
    symbol_count: int
    reserved_region_count: int


class _DtbBuildReport(TypedDict):
    dts_path: str
    output_dtb: str
    dtb_size_bytes: int
    dtb_sha256: str
    cpp_command: list[str]
    dtc_command: list[str]
    dtc_warning_count: int
    dtc_warnings: list[str]
    tested_upstream_reference: _UpstreamReference
    parsed_fdt_summary: _FdtSummary | None


@dataclass
class DtbBuildResult:
    dts_path: Path
    output_dtb: Path
    dtb_size_bytes: int
    dtb_sha256: str
    cpp_command: list[str]
    dtc_command: list[str]
    dtc_warnings: list[str] = field(default_factory=list)
    parsed_document: DeviceTreeDocument | None = None

    def to_dict(self) -> _DtbBuildReport:
        doc = self.parsed_document
        return {
            "dts_path": str(self.dts_path),
            "output_dtb": str(self.output_dtb),
            "dtb_size_bytes": self.dtb_size_bytes,
            "dtb_sha256": self.dtb_sha256,
            "cpp_command": self.cpp_command,
            "dtc_command": self.dtc_command,
            "dtc_warning_count": len(self.dtc_warnings),
            "dtc_warnings": self.dtc_warnings,
            "tested_upstream_reference": TESTED_UPSTREAM_SOURCE,
            "parsed_fdt_summary": (
                {
                    "fdt_version": doc.fdt_version,
                    "total_size": doc.total_size,
                    "root_model": doc.root_model,
                    "root_compatibles": doc.root_compatibles,
                    "qcom_msm_id": [[s, f"0x{r:x}"] for s, r in doc.qcom_msm_id],
                    "qcom_board_id": [
                        [f"0x{b:x}", f"0x{r:x}"] for b, r in doc.qcom_board_id
                    ],
                    "node_count": len(doc.nodes),
                    "symbol_count": len(doc.symbols),
                    "reserved_region_count": len(doc.reserved_regions),
                }
                if doc is not None
                else None
            ),
        }


def _resolve_preprocessor(cpp_bin: str | None = None) -> list[str]:
    if cpp_bin:
        found = shutil.which(cpp_bin)
        if not found:
            raise DtbBuildError(f"Requested preprocessor not found on PATH: {cpp_bin}")
        return [found]
    cpp = shutil.which("cpp")
    if cpp:
        return [cpp]
    gcc = shutil.which("gcc")
    if gcc:
        return [gcc, "-E"]
    clang = shutil.which("clang")
    if clang:
        return [clang, "-E"]
    raise DtbBuildError("No C preprocessor found on PATH (tried: cpp, gcc, clang).")


def _resolve_dtc(dtc_bin: str | None = None) -> str:
    candidate = dtc_bin or "dtc"
    found = shutil.which(candidate)
    if not found:
        raise DtbBuildError(f"Devicetree compiler (dtc) not found on PATH: {candidate}")
    return found


def build_dtb_offline(
    output_dtb: Path,
    kernel_tree: Path | None = None,
    dts_path: Path | None = None,
    extra_include_dirs: list[Path] | None = None,
    emit_symbols: bool = False,
    cpp_bin: str | None = None,
    dtc_bin: str | None = None,
) -> DtbBuildResult:
    """Preprocess and compile a local .dts into a binary .dtb using cpp + dtc.

    Parameters
    ----------
    output_dtb:
        Destination path for the compiled .dtb file.
    kernel_tree:
        Root directory of an explicitly supplied local Linux kernel source tree
        containing `arch/arm64/boot/dts/qcom/` and `include/` (and optionally
        `scripts/dtc/include-prefixes/`).
    dts_path:
        Path to the `.dts` file. If omitted, defaults to
        `<kernel_tree>/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts`.
    extra_include_dirs:
        Optional additional `-I` / `-i` include directories.
    emit_symbols:
        Pass `-@` to `dtc`. Must remain False for PICO 4 DTB builds that embed
        `sm8250-pico4-phoenix-dtbo-sink.dtsi`, so live mainline labels are not
        exported into `/__symbols__`.
    """
    if kernel_tree is None and dts_path is None:
        raise DtbBuildError("Either --kernel-tree or --dts must be specified.")

    resolved_tree: Path | None = None
    if kernel_tree is not None:
        resolved_tree = kernel_tree.resolve()
        if not resolved_tree.is_dir():
            raise DtbBuildError(
                f"Local kernel tree directory does not exist: {kernel_tree}"
            )

    if dts_path is None:
        assert resolved_tree is not None
        resolved_dts = resolved_tree / DEFAULT_PICO4_DTS_REL
    elif (
        not dts_path.is_absolute()
        and resolved_tree is not None
        and not dts_path.exists()
    ):
        resolved_dts = (resolved_tree / dts_path).resolve()
    else:
        resolved_dts = dts_path.resolve()

    if not resolved_dts.is_file():
        raise DtbBuildError(f"Devicetree source (.dts) file not found: {resolved_dts}")

    include_dirs: list[Path] = [resolved_dts.parent]
    if resolved_tree is not None:
        for rel in (
            Path("scripts/dtc/include-prefixes"),
            Path("include"),
            Path("arch/arm64/boot/dts"),
            Path("arch/arm64/boot/dts/qcom"),
        ):
            cand = resolved_tree / rel
            if cand.is_dir() and cand not in include_dirs:
                include_dirs.append(cand)

    for extra in extra_include_dirs or []:
        cand = extra.resolve()
        if not cand.is_dir():
            raise DtbBuildError(f"Include directory does not exist: {extra}")
        if cand not in include_dirs:
            include_dirs.append(cand)

    cpp_base = _resolve_preprocessor(cpp_bin)
    dtc_exe = _resolve_dtc(dtc_bin)

    resolved_out = output_dtb.resolve()
    resolved_out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="frico-dtb-build-") as tmpdir:
        tmp_dts = Path(tmpdir) / f"{resolved_dts.stem}.dts.tmp"

        cpp_cmd: list[str] = [
            *cpp_base,
            "-nostdinc",
            "-undef",
            "-D__DTS__",
            "-x",
            "assembler-with-cpp",
        ]
        for inc in include_dirs:
            cpp_cmd.extend(["-I", str(inc)])
        cpp_cmd.extend(["-o", str(tmp_dts), str(resolved_dts)])

        cpp_proc = subprocess.run(cpp_cmd, capture_output=True, text=True, check=False)
        if cpp_proc.returncode != 0:
            raise DtbBuildError(
                f"Preprocessor failed (exit {cpp_proc.returncode}):\n{cpp_proc.stderr.strip()}"
            )

        dtc_cmd: list[str] = [
            dtc_exe,
            "-I",
            "dts",
            "-O",
            "dtb",
            "-b",
            "0",
        ]
        for inc in include_dirs:
            dtc_cmd.extend(["-i", str(inc)])
        dtc_cmd.extend(LINUX_72_DTC_WARN_FLAGS)
        if emit_symbols:
            dtc_cmd.append("-@")
        dtc_cmd.extend(["-o", str(resolved_out), str(tmp_dts)])

        dtc_proc = subprocess.run(dtc_cmd, capture_output=True, text=True, check=False)
        if dtc_proc.returncode != 0:
            raise DtbBuildError(
                f"dtc failed (exit {dtc_proc.returncode}):\n{dtc_proc.stderr.strip()}"
            )

    dtb_bytes = resolved_out.read_bytes()
    if not dtb_bytes:
        raise DtbBuildError(f"dtc produced an empty output file: {resolved_out}")

    parsed = load_devicetree(resolved_out)
    warnings = [line for line in dtc_proc.stderr.splitlines() if line.strip()]

    return DtbBuildResult(
        dts_path=resolved_dts,
        output_dtb=resolved_out,
        dtb_size_bytes=len(dtb_bytes),
        dtb_sha256=hashlib.sha256(dtb_bytes).hexdigest(),
        cpp_command=cpp_cmd,
        dtc_command=dtc_cmd,
        dtc_warnings=warnings,
        parsed_document=parsed,
    )
