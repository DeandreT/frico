# SPDX-License-Identifier: MIT
"""Offline sandboxed ARM64 Kbuild recipe & artifact verification for PICO 4.

Constructs and optionally runs an unprivileged, no-network `bwrap` sandbox
around Linux Kbuild (`ARCH=arm64 LLVM=1`) on an explicitly supplied local
kernel tree, verifies Kconfig fragment survival after `olddefconfig`, and
strictly validates explicitly requested ARM64 `Image`/`Image.gz`, `.dtb`,
`.ko` modules, and `.o` outputs.

No third-party kernel sources, binaries, or signing credentials are bundled or
downloaded by this module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Any, Dict, List, Optional

from .audit import audit_board
from .fdt import load_devicetree
from .kconfig import load_kconfig, parse_kconfig_text

ARM64_IMAGE_MAGIC = 0x644D5241  # "ARM\x64" little-endian
ARM64_IMAGE_HEADER_SIZE = 64
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_AARCH64 = 183

DEFAULT_BASE_DEFCONFIG_REL = Path("arch/arm64/configs/gabe_defconfig")
DEFAULT_COMMUNITY_FRAGMENT_REL = Path("arch/arm64/configs/pico4.config")
DEFAULT_DTB_TARGET = "qcom/sm8250-pico4-phoenix.dtb"
DEFAULT_TARGETS: List[str] = ["Image", "Image.gz", DEFAULT_DTB_TARGET, "modules"]

_FORBIDDEN_BUILD_DIRS = frozenset(
    {
        Path("/"),
        Path("/boot"),
        Path("/dev"),
        Path("/etc"),
        Path("/home"),
        Path("/mnt"),
        Path("/opt"),
        Path("/proc"),
        Path("/root"),
        Path("/run"),
        Path("/sys"),
        Path("/tmp"),
        Path("/usr"),
        Path("/var"),
    }
)

TESTED_KBUILD_PROVENANCE: Dict[str, Any] = {
    "repository": "https://github.com/overpressure/linux",
    "branch": "phoenix/7.2",
    "tag": "phoenix/7.2-15",
    "commit": "dc26a086d9744a3fbc6f0adedd0927ea4422a67f",
    "valve_merge_base_commit": "e5fd177675905f750853ad88149ed44b5a0aca87",
    "kernel_version": "7.2.0",
    "steamos_version_context": (
        "SteamOS 3.9.5 (Oct 2026) rebased onto Linux 7.2; Valve's observed Steam Frame "
        "kernel package is linux-72-deckard 7.2.0 (sm8650-7.2)."
    ),
    "license": "GPL-2.0-only (with per-file SPDX headers)",
}


class KbuildError(RuntimeError):
    """Raised when sandboxed Kbuild planning, execution, or postcondition checks fail."""


def _parse_arm64_image_bytes(data: bytes, label: str) -> Dict[str, Any]:
    if len(data) < ARM64_IMAGE_HEADER_SIZE:
        raise KbuildError(
            f"Truncated ARM64 Image ({len(data)} bytes < {ARM64_IMAGE_HEADER_SIZE}): {label}"
        )

    (
        _code0,
        _code1,
        text_offset,
        image_size,
        flags,
        _res2,
        _res3,
        _res4,
        magic,
        _pe_off,
    ) = struct.unpack("<IIQQQQQQII", data[:ARM64_IMAGE_HEADER_SIZE])

    if magic != ARM64_IMAGE_MAGIC:
        raise KbuildError(
            f"Invalid ARM64 Image magic 0x{magic:08x} (expected 0x{ARM64_IMAGE_MAGIC:08x}): {label}"
        )

    endian = "big-endian" if (flags & 1) else "little-endian"
    page_code = (flags >> 1) & 0x3
    page_size = {0: "unspecified", 1: "4K", 2: "16K", 3: "64K"}[page_code]
    phys_placement = (flags >> 3) & 0x1

    banner: Optional[str] = None
    idx = data.find(b"Linux version ")
    if idx != -1:
        end = data.find(b"\x00", idx)
        raw_banner = data[idx : end if end != -1 else idx + 256]
        banner = raw_banner.decode("ascii", errors="replace").strip()

    return {
        "path": label,
        "file_size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "magic": f"0x{magic:08x}",
        "text_offset": f"0x{text_offset:x}",
        "image_size_bytes": image_size,
        "image_size_hex": f"0x{image_size:x}",
        "flags": f"0x{flags:x}",
        "endianness": endian,
        "page_size": page_size,
        "phys_placement": phys_placement,
        "banner": banner,
    }


def parse_arm64_image_header(path: Path) -> Dict[str, Any]:
    """Parse an ARM64 Linux kernel `Image` 64-byte header and extract banner metadata."""
    if not path.is_file():
        raise KbuildError(f"Expected ARM64 Image artifact missing: {path}")
    return _parse_arm64_image_bytes(path.read_bytes(), str(path))


def _assert_arm64_le_4k_image(info: Dict[str, Any]) -> None:
    if info["endianness"] != "little-endian":
        raise KbuildError(
            f"ARM64 Image format mismatch ({info['path']}): expected little-endian, got {info['endianness']}."
        )
    if info["page_size"] != "4K":
        raise KbuildError(
            f"ARM64 Image page-size mismatch ({info['path']}): expected 4K pages, got {info['page_size']}."
        )
    if info["image_size_bytes"] <= 0:
        raise KbuildError(
            f"ARM64 Image reports non-positive image_size ({info['image_size_bytes']}): {info['path']}."
        )


def verify_elf64_aarch64(path: Path) -> Dict[str, Any]:
    """Verify a compiled object/module/vmlinux is ELF64 Little-Endian AArch64 (EM_AARCH64)."""
    if not path.is_file():
        raise KbuildError(f"Expected ELF artifact missing: {path}")
    raw = path.read_bytes()
    if len(raw) < 20:
        raise KbuildError(f"Truncated ELF header ({len(raw)} bytes < 20): {path}")
    if raw[:4] != ELF_MAGIC:
        raise KbuildError(f"Invalid ELF magic in {path}")
    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB:
        raise KbuildError(
            f"Unexpected ELF class/endianness in {path}: class={ei_class} data={ei_data} "
            "(expected ELF64 little-endian)."
        )
    e_type, e_machine = struct.unpack("<HH", raw[16:20])
    if e_machine != EM_AARCH64:
        raise KbuildError(
            f"Unexpected ELF machine {e_machine} in {path} (expected EM_AARCH64={EM_AARCH64})."
        )
    return {
        "path": str(path),
        "file_size_bytes": len(raw),
        "elf_type": e_type,
        "machine": "AArch64",
        "endianness": "little-endian",
    }


def _validate_build_dir(build_dir: Path, input_paths: List[Path]) -> Path:
    """Enforce a private, fresh, dedicated, non-symlink, non-overlapping output directory."""
    raw_joined = build_dir if build_dir.is_absolute() else (Path(os.getcwd()) / build_dir)
    cur = Path(raw_joined.anchor)
    for part in raw_joined.parts[1:]:
        if part == ".":
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            raise KbuildError(
                f"build_dir must not be or traverse a symlink alias: {cur} (from {build_dir})"
            )

    raw_abs = Path(os.path.abspath(os.fspath(raw_joined)))

    for ancestor in (raw_abs, *raw_abs.parents):
        if ancestor.is_symlink():
            raise KbuildError(
                f"build_dir must not be or traverse a symlink alias: {ancestor} (from {build_dir})"
            )

    resolved_build = raw_abs.resolve(strict=False)
    if resolved_build in _FORBIDDEN_BUILD_DIRS or resolved_build == Path.home().resolve():
        raise KbuildError(
            f"Refusing broad system/home directory as build_dir: {resolved_build}. "
            "Use a dedicated private disposable output subdirectory."
        )

    if raw_abs.exists():
        if not raw_abs.is_dir():
            raise KbuildError(f"build_dir exists and is not a directory: {raw_abs}")
        if any(raw_abs.iterdir()):
            raise KbuildError(
                f"build_dir must be empty or non-existent to avoid reusing/overwriting state: {raw_abs}"
            )

    for inp in input_paths:
        resolved_inp = inp.resolve()
        if (
            resolved_build == resolved_inp
            or resolved_build.is_relative_to(resolved_inp)
            or resolved_inp.is_relative_to(resolved_build)
        ):
            raise KbuildError(
                f"build_dir ({resolved_build}) must not equal, lie inside, or contain input path ({resolved_inp})."
            )

    return resolved_build


def verify_config_fragment_applied(
    resolved_config_path: Path,
    fragment_paths: List[Path],
) -> List[Dict[str, str]]:
    """Verify every effective requested option across ordered fragments survived `olddefconfig`."""
    resolved = load_kconfig(resolved_config_path)
    effective: Dict[str, tuple[Optional[str], str]] = {}

    for frag_path in fragment_paths:
        frag = parse_kconfig_text(
            frag_path.read_text(encoding="utf-8", errors="replace"),
            source=str(frag_path),
        )
        for sym, entry in frag.entries.items():
            effective[sym] = (entry.value, str(frag_path))

    mismatches: List[Dict[str, str]] = []
    for sym, (wanted_val, frag_src) in effective.items():
        actual = resolved.get(sym)
        if wanted_val is None:
            if actual is not None:
                mismatches.append(
                    {
                        "symbol": sym,
                        "fragment": frag_src,
                        "wanted": f"# {sym} is not set",
                        "actual": f"{sym}={actual}",
                        "reason": "still-enabled-after-olddefconfig",
                    }
                )
        else:
            if actual != wanted_val:
                actual_desc = (
                    f"# {sym} is not set"
                    if resolved.is_explicitly_disabled(sym)
                    else (f"{sym}={actual}" if actual is not None else "<absent>")
                )
                mismatches.append(
                    {
                        "symbol": sym,
                        "fragment": frag_src,
                        "wanted": f"{sym}={wanted_val}",
                        "actual": actual_desc,
                        "reason": "dropped-or-changed-by-olddefconfig",
                    }
                )
    return mismatches


def build_sandbox_command(
    kernel_tree: Path,
    build_dir: Path,
    inner_cmd: List[str],
    ro_extra_binds: Optional[Dict[str, Path]] = None,
    bwrap_bin: str = "bwrap",
) -> List[str]:
    """Build an unprivileged, no-network, zero-/home `bwrap` command for Kbuild.

    `ro_extra_binds` maps fixed sandbox destination paths (e.g. `/frico-inputs/frag-00.config`)
    to resolved host file paths so host filenames containing spaces or special characters
    are never parsed by a shell.
    """
    cmd: List[str] = [
        bwrap_bin,
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/bin",
        "/sbin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
    ]
    openssl_cnf = Path("/etc/ssl/openssl.cnf")
    if openssl_cnf.is_file():
        cmd.extend(["--ro-bind", str(openssl_cnf), "/etc/ssl/openssl.cnf"])

    cmd.extend(
        [
            "--ro-bind",
            str(kernel_tree.resolve()),
            "/src",
            "--bind",
            str(build_dir.resolve(strict=False)),
            "/build",
        ]
    )

    for sandbox_path, host_path in sorted((ro_extra_binds or {}).items()):
        cmd.extend(["--ro-bind", str(host_path.resolve()), sandbox_path])

    cmd.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--unshare-all",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "LC_ALL",
            "C",
            *inner_cmd,
        ]
    )
    return cmd


@dataclass
class KbuildPlan:
    kernel_tree: Path
    build_dir: Path
    base_defconfig: Path
    fragments: List[Path]
    targets: List[str]
    jobs: int
    build_user: str
    build_host: str
    build_version: str
    build_timestamp: str
    make_vars: List[str] = field(default_factory=list)
    sandbox_config_cmd: List[str] = field(default_factory=list)
    sandbox_build_cmd: List[str] = field(default_factory=list)
    sandbox_rustavailable_cmd: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kernel_tree": str(self.kernel_tree),
            "build_dir": str(self.build_dir),
            "base_defconfig": str(self.base_defconfig),
            "fragments": [str(f) for f in self.fragments],
            "targets": self.targets,
            "jobs": self.jobs,
            "make_vars": self.make_vars,
            "sandbox_config_cmd": self.sandbox_config_cmd,
            "sandbox_build_cmd": self.sandbox_build_cmd,
            "sandbox_rustavailable_cmd": self.sandbox_rustavailable_cmd,
            "security_posture": (
                "Preserves upstream Kconfig security defaults (AppArmor, Yama, Lockdown, "
                "Landlock, MODULE_SIG/MODULE_SIG_ALL). Runs third-party make inside a "
                "no-network, zero-/home unprivileged bwrap sandbox with read-only /src and /usr "
                "and a private empty build_dir (0700). Output trees may contain temporary Kbuild "
                "signing keys and must stay private, untracked, and disposed of after use."
            ),
            "tested_upstream_reference": TESTED_KBUILD_PROVENANCE,
        }


def plan_kernel_build(
    kernel_tree: Path,
    build_dir: Path,
    base_defconfig: Optional[Path] = None,
    fragments: Optional[List[Path]] = None,
    targets: Optional[List[str]] = None,
    jobs: int = 4,
    build_user: str = "frico",
    build_host: str = "pico4",
    build_version: str = "dc26a086d974",
    build_timestamp: str = "Thu Dec 10 15:23:24 UTC 2026",
    bwrap_bin: str = "bwrap",
) -> KbuildPlan:
    """Validate local inputs and generate the sandboxed ARM64 LLVM=1 Kbuild plan."""
    if jobs < 1 or jobs > 64:
        raise KbuildError(f"jobs must be between 1 and 64 (got {jobs})")

    tree = kernel_tree.resolve()
    if not tree.is_dir():
        raise KbuildError(f"Local kernel source tree does not exist: {kernel_tree}")

    defcfg = (
        base_defconfig.resolve()
        if base_defconfig is not None
        else (tree / DEFAULT_BASE_DEFCONFIG_REL).resolve()
    )
    if not defcfg.is_file():
        raise KbuildError(f"Base defconfig not found: {defcfg}")

    resolved_frags: List[Path] = []
    if fragments:
        for frag in fragments:
            p = frag.resolve()
            if not p.is_file():
                raise KbuildError(f"Kconfig fragment not found: {frag}")
            resolved_frags.append(p)
    else:
        default_frag = tree / DEFAULT_COMMUNITY_FRAGMENT_REL
        if not default_frag.is_file():
            raise KbuildError(
                f"Default PICO 4 community config fragment missing: {default_frag}. "
                "Refusing to silently fall back to a Steam Frame-only defconfig; supply "
                "arch/arm64/configs/pico4.config in the tree or pass explicit --fragment paths."
            )
        resolved_frags.append(default_frag.resolve())

    out_dir = _validate_build_dir(build_dir, [tree, defcfg, *resolved_frags])
    build_targets = list(targets) if targets else list(DEFAULT_TARGETS)
    for tgt in build_targets:
        if (
            not tgt
            or tgt.startswith(("-", "/"))
            or "=" in tgt
            or ".." in Path(tgt).parts
        ):
            raise KbuildError(f"Invalid Kbuild target: {tgt!r}")

    # Bind ALL Kconfig inputs to fixed, sanitized sandbox paths and pass via positional args
    ro_extra: Dict[str, Path] = {"/frico-inputs/base.config": defcfg}
    sb_frag_args: List[str] = []
    for idx, frag in enumerate(resolved_frags):
        sb_path = f"/frico-inputs/frag-{idx:02d}.config"
        ro_extra[sb_path] = frag
        sb_frag_args.append(sb_path)

    make_vars = [
        "ARCH=arm64",
        "LLVM=1",
        f"-j{jobs}",
        f"KBUILD_BUILD_USER={build_user}",
        f"KBUILD_BUILD_HOST={build_host}",
        f"KBUILD_BUILD_VERSION={build_version}",
        f"KBUILD_BUILD_TIMESTAMP={build_timestamp}",
        "JOBS=1",
        "KCFLAGS=-ffile-prefix-map=/src/= -ffile-prefix-map=/build/=",
        "KAFLAGS=-ffile-prefix-map=/src/= -ffile-prefix-map=/build/=",
    ]

    cfg_script = (
        'base="$1"; shift; '
        'cp -- "$base" /build/.config; '
        'if [ "$#" -gt 0 ]; then '
        '  /src/scripts/kconfig/merge_config.sh -m -O /build /build/.config "$@"; '
        "fi; "
        f"exec /usr/bin/make -C /src O=/build ARCH=arm64 LLVM=1 -j{jobs} olddefconfig"
    )
    sandbox_config_cmd = build_sandbox_command(
        kernel_tree=tree,
        build_dir=out_dir,
        inner_cmd=[
            "/usr/bin/sh",
            "-ceu",
            cfg_script,
            "frico-kconfig",
            "/frico-inputs/base.config",
            *sb_frag_args,
        ],
        ro_extra_binds=ro_extra,
        bwrap_bin=bwrap_bin,
    )

    sandbox_build_cmd = build_sandbox_command(
        kernel_tree=tree,
        build_dir=out_dir,
        inner_cmd=["/usr/bin/make", "-C", "/src", "O=/build", *make_vars, *build_targets],
        ro_extra_binds=None,
        bwrap_bin=bwrap_bin,
    )

    sandbox_rust_cmd = build_sandbox_command(
        kernel_tree=tree,
        build_dir=out_dir,
        inner_cmd=["/usr/bin/make", "-C", "/src", "O=/build", "ARCH=arm64", "LLVM=1", "rustavailable"],
        ro_extra_binds=None,
        bwrap_bin=bwrap_bin,
    )

    return KbuildPlan(
        kernel_tree=tree,
        build_dir=out_dir,
        base_defconfig=defcfg,
        fragments=resolved_frags,
        targets=build_targets,
        jobs=jobs,
        build_user=build_user,
        build_host=build_host,
        build_version=build_version,
        build_timestamp=build_timestamp,
        make_vars=make_vars,
        sandbox_config_cmd=sandbox_config_cmd,
        sandbox_build_cmd=sandbox_build_cmd,
        sandbox_rustavailable_cmd=sandbox_rust_cmd,
    )


def _verify_requested_artifacts(plan: KbuildPlan, resolved_cfg_path: Path) -> Dict[str, Any]:
    """Strictly verify every explicitly requested build target exists and meets ARM64/board postconditions."""
    cfg_obj = load_kconfig(resolved_cfg_path)
    if cfg_obj.get("CONFIG_ARM64") != "y" or cfg_obj.get("CONFIG_CPU_BIG_ENDIAN") == "y":
        raise KbuildError(
            "Resolved .config is not ARM64 little-endian "
            f"(CONFIG_ARM64={cfg_obj.get('CONFIG_ARM64')!r}, "
            f"CONFIG_CPU_BIG_ENDIAN={cfg_obj.get('CONFIG_CPU_BIG_ENDIAN')!r})."
        )

    artifacts: Dict[str, Any] = {
        "resolved_config": {
            "path": str(resolved_cfg_path),
            "sha256": hashlib.sha256(resolved_cfg_path.read_bytes()).hexdigest(),
            "builtin_count": sum(1 for e in cfg_obj.entries.values() if e.value == "y"),
            "module_count": sum(1 for e in cfg_obj.entries.values() if e.value == "m"),
        }
    }

    for tgt in plan.targets:
        if tgt == "Image":
            img_path = plan.build_dir / "arch/arm64/boot/Image"
            img_info = parse_arm64_image_header(img_path)
            _assert_arm64_le_4k_image(img_info)
            artifacts["image"] = img_info

        elif tgt == "Image.gz":
            imggz_path = plan.build_dir / "arch/arm64/boot/Image.gz"
            if not imggz_path.is_file():
                raise KbuildError(f"Requested artifact missing after make: {imggz_path}")
            gz_bytes = imggz_path.read_bytes()
            try:
                decompressed = gzip.decompress(gz_bytes)
            except (OSError, EOFError) as exc:
                raise KbuildError(f"Corrupt gzip archive in Image.gz: {imggz_path}") from exc
            inner_info = _parse_arm64_image_bytes(decompressed, f"{imggz_path} (decompressed)")
            _assert_arm64_le_4k_image(inner_info)
            artifacts["image_gz"] = {
                "path": str(imggz_path),
                "file_size_bytes": len(gz_bytes),
                "sha256": hashlib.sha256(gz_bytes).hexdigest(),
                "decompressed_header": inner_info,
            }

        elif tgt.endswith(".dtb"):
            dtb_path = plan.build_dir / "arch/arm64/boot/dts" / tgt
            if not dtb_path.is_file():
                raise KbuildError(f"Requested DTB artifact missing after make: {dtb_path}")
            dtb_bytes = dtb_path.read_bytes()
            dtb_doc = load_devicetree(dtb_path)
            if dtb_doc.source_kind != "dtb":
                raise KbuildError(f"Artifact is not a compiled FDT binary: {dtb_path}")
            board_audit = audit_board(dtb_doc, config=cfg_obj)
            if board_audit["overall_status"] != "board-artifacts-aligned-pending-hardware-gates":
                raise KbuildError(
                    f"Board compatibility postcondition failed for {tgt}: "
                    f"status={board_audit['overall_status']} "
                    f"(identity_verified={board_audit['abl_dtbo_safety']['identity_verified']}, "
                    f"missing_req={board_audit['summary_counts']['missing_required_subsystems']}, "
                    f"disabled_req={board_audit['summary_counts']['disabled_required_subsystems']}, "
                    f"kconfig_missing={board_audit['summary_counts']['kconfig_missing_symbols']}, "
                    f"kconfig_conflicts={board_audit['summary_counts']['kconfig_conflicts']}, "
                    f"dt_findings={board_audit['summary_counts']['non_info_dt_findings']})."
                )
            dtb_entry = {
                "target": tgt,
                "path": str(dtb_path),
                "file_size_bytes": len(dtb_bytes),
                "sha256": hashlib.sha256(dtb_bytes).hexdigest(),
                "board_audit": board_audit,
            }
            artifacts["dtb"] = dtb_entry
            artifacts.setdefault("dtbs", []).append(dtb_entry)

        elif tgt == "modules":
            mod_order = plan.build_dir / "modules.order"
            if not mod_order.is_file():
                raise KbuildError(f"Requested 'modules' build produced no modules.order: {mod_order}")
            entries = [
                ln.strip()
                for ln in mod_order.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
            configured_m = artifacts["resolved_config"]["module_count"]
            if configured_m > 0 and not entries:
                raise KbuildError(
                    f"Resolved .config enables {configured_m} module(s) (=m), "
                    f"but modules.order is empty: {mod_order}"
                )
            verified_ko: List[str] = []
            for entry in entries:
                ko_rel = entry[:-2] + ".ko" if entry.endswith(".o") else entry
                if ko_rel.startswith("/") or ".." in Path(ko_rel).parts:
                    raise KbuildError(f"Unsafe module path in modules.order: {entry!r}")
                ko_path = (plan.build_dir / ko_rel).resolve()
                if not ko_path.is_relative_to(plan.build_dir):
                    raise KbuildError(f"Module path escapes build_dir: {entry!r}")
                verify_elf64_aarch64(ko_path)
                verified_ko.append(ko_rel)
            artifacts["modules"] = {
                "modules_order_count": len(entries),
                "verified_ko_count": len(verified_ko),
                "sample_modules": verified_ko[:20],
            }

        elif tgt.endswith(".o") or tgt.endswith(".ko") or tgt == "vmlinux":
            obj_path = plan.build_dir / tgt
            info = verify_elf64_aarch64(obj_path)
            artifacts.setdefault("elf_targets", []).append(info)

        else:
            out_path = plan.build_dir / tgt
            if not out_path.exists():
                raise KbuildError(f"Requested build target missing after make: {out_path}")
            artifacts.setdefault("other_targets", []).append(str(out_path))

    if "image" in artifacts and "image_gz" in artifacts:
        if artifacts["image_gz"]["decompressed_header"]["sha256"] != artifacts["image"]["sha256"]:
            raise KbuildError(
                "Decompressed Image.gz payload does not match built Image SHA-256."
            )

    return artifacts


def run_kernel_build(
    plan: KbuildPlan,
    check_rustavailable: bool = False,
    verify_outputs: bool = True,
) -> Dict[str, Any]:
    """Execute a planned sandboxed Kbuild and strictly verify requested outputs offline."""
    if not shutil.which(plan.sandbox_build_cmd[0]):
        raise KbuildError(f"Sandbox executable not found on PATH: {plan.sandbox_build_cmd[0]}")

    # Re-validate build_dir at execution time (fresh, empty, non-symlink, non-overlapping)
    _validate_build_dir(plan.build_dir, [plan.kernel_tree, plan.base_defconfig, *plan.fragments])

    plan.build_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(plan.build_dir, 0o700)

    result: Dict[str, Any] = {"plan": plan.to_dict()}

    if check_rustavailable:
        rproc = subprocess.run(plan.sandbox_rustavailable_cmd, capture_output=True, text=True)
        combined = (rproc.stdout + "\n" + rproc.stderr).strip()
        result["rustavailable"] = {
            "returncode": rproc.returncode,
            "available": rproc.returncode == 0,
            "output": combined,
            "missing_bindgen": "bindgen" in combined and "could not be found" in combined,
            "sandbox_note": (
                "Inside the no-/home bwrap sandbox, rustavailable only inspects read-only system "
                "paths (/usr/bin) and cannot see toolchains installed under the user's home directory."
            ),
        }

    cfg_proc = subprocess.run(plan.sandbox_config_cmd, capture_output=True, text=True)
    if cfg_proc.returncode != 0:
        raise KbuildError(
            f"Sandboxed Kbuild olddefconfig failed (exit {cfg_proc.returncode}):\n"
            f"{cfg_proc.stderr.strip() or cfg_proc.stdout.strip()}"
        )

    resolved_cfg = plan.build_dir / ".config"
    if not resolved_cfg.is_file():
        raise KbuildError(f"Kbuild olddefconfig succeeded but wrote no .config: {resolved_cfg}")

    mismatches = verify_config_fragment_applied(resolved_cfg, plan.fragments)
    result["kconfig_fragment_mismatches"] = mismatches
    if mismatches:
        raise KbuildError(
            f"{len(mismatches)} Kconfig fragment option(s) did not survive olddefconfig: {mismatches}"
        )

    build_proc = subprocess.run(plan.sandbox_build_cmd, capture_output=True, text=True)
    if build_proc.returncode != 0:
        tail = "\n".join((build_proc.stdout + "\n" + build_proc.stderr).splitlines()[-40:])
        raise KbuildError(f"Sandboxed Kbuild failed (exit {build_proc.returncode}):\n{tail}")

    if verify_outputs:
        result["artifacts"] = _verify_requested_artifacts(plan, resolved_cfg)

    return result
