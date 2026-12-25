# SPDX-License-Identifier: MIT
"""Offline sandboxed ARM64 Kbuild recipe & artifact verification for PICO 4.

Constructs and optionally runs an unprivileged, no-network `bwrap` sandbox
around Linux Kbuild (ARM64 with the default or a selected LLVM toolchain) on an explicitly supplied local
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
import re
import shutil
import stat
import subprocess
from typing import Any

from ._kbuild_elf import (
    ARM64_IMAGE_HEADER_SIZE,
    ARM64_IMAGE_MAGIC,
    ELF_MAGIC,
    ELFCLASS64,
    ELFDATA2LSB,
    EM_AARCH64,
    ET_REL,
    MODULE_SIG_MARKER,
    Arm64ImageHeader,
    DtbArtifact,
    Elf64Aarch64Info,
    ImageGzArtifact,
    KbuildError,
    KernelModuleElfInfo,
    ModinfoMetadata,
    ModulesArtifact,
    ResolvedConfigArtifact,
    VerifiedArtifacts,
    _assert_arm64_le_4k_image,
    _extract_elf64_modinfo,
    _parse_arm64_image_bytes,
    inspect_kernel_module_elf,
    parse_arm64_image_header,
    verify_elf64_aarch64,
)
from .audit import audit_board, audit_rust_readiness
from .fdt import load_devicetree
from .kconfig import load_kconfig, parse_kconfig_text

__all__ = [
    "ARM64_IMAGE_HEADER_SIZE",
    "ARM64_IMAGE_MAGIC",
    "DEFAULT_BASE_DEFCONFIG_REL",
    "DEFAULT_COMMUNITY_FRAGMENT_REL",
    "DEFAULT_DTB_TARGET",
    "DEFAULT_TARGETS",
    "ELFCLASS64",
    "ELFDATA2LSB",
    "ELF_MAGIC",
    "EM_AARCH64",
    "ET_REL",
    "MODULE_SIG_MARKER",
    "REQUIRED_LLVM_TOOLS",
    "SANDBOX_BINDGEN",
    "SANDBOX_RUSTC",
    "SANDBOX_RUST_BIN",
    "SANDBOX_RUST_LIB",
    "SANDBOX_RUST_LIB_SRC",
    "SANDBOX_RUST_ROOT",
    "TESTED_KBUILD_PROVENANCE",
    "Arm64ImageHeader",
    "DtbArtifact",
    "Elf64Aarch64Info",
    "ImageGzArtifact",
    "KbuildError",
    "KbuildPlan",
    "KernelModuleElfInfo",
    "ModinfoMetadata",
    "ModulesArtifact",
    "ResolvedConfigArtifact",
    "VerifiedArtifacts",
    "_assert_arm64_le_4k_image",
    "_extract_elf64_modinfo",
    "_parse_arm64_image_bytes",
    "build_sandbox_command",
    "inspect_kernel_module_elf",
    "parse_arm64_image_header",
    "plan_kernel_build",
    "run_kernel_build",
    "verify_config_fragment_applied",
    "verify_elf64_aarch64",
]

SANDBOX_RUST_ROOT = "/frico-rust"
SANDBOX_RUST_BIN = "/frico-rust/bin"
SANDBOX_RUST_LIB = "/frico-rust/lib"
SANDBOX_RUSTC = "/frico-rust/bin/rustc"
SANDBOX_RUST_LIB_SRC = "/frico-rust/lib/rustlib/src/rust/library"
SANDBOX_BINDGEN = "/frico-tools/bindgen"

_SYSTEM_USR_ROOT = Path("/usr")
REQUIRED_LLVM_TOOLS: tuple[str, ...] = (
    "clang",
    "clang++",
    "ld.lld",
    "llvm-ar",
    "llvm-link",
    "llvm-nm",
    "llvm-objcopy",
    "llvm-objdump",
    "llvm-readelf",
    "llvm-strip",
)
_ALLOWED_SANDBOX_ENV_KEYS = frozenset({"LIBCLANG_PATH", "CLANG_PATH"})
_FORBIDDEN_TOOLCHAIN_SUBDIRS = frozenset({".ssh", ".gnupg", ".aws", ".config", ".git"})
_RUST_INCOMPATIBLE_KCONFIG_SYMBOLS = (
    "CONFIG_LTO_CLANG_THIN",
    "CONFIG_LTO_CLANG_FULL",
    "CONFIG_RANDSTRUCT",
    "CONFIG_RANDSTRUCT_FULL",
    "CONFIG_RANDSTRUCT_PERFORMANCE",
    "CONFIG_GCC_PLUGIN_RANDSTRUCT",
)
_SAFE_MAKE_VAR_RE = re.compile(r"^[A-Z0-9_]+=[A-Za-z0-9_./+:-]+$")

DEFAULT_BASE_DEFCONFIG_REL = Path("arch/arm64/configs/gabe_defconfig")
DEFAULT_COMMUNITY_FRAGMENT_REL = Path("arch/arm64/configs/pico4.config")
DEFAULT_DTB_TARGET = "qcom/sm8250-pico4-phoenix.dtb"
DEFAULT_TARGETS: list[str] = ["Image", "Image.gz", DEFAULT_DTB_TARGET, "modules"]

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

TESTED_KBUILD_PROVENANCE: dict[str, Any] = {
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


def _reject_symlink_components(path: Path, label: str) -> Path:
    """Validate that `path` and every ancestor component contain zero symlinks."""
    raw_joined = path if path.is_absolute() else (Path(os.getcwd()) / path)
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
                f"{label} must not be or traverse a symlink alias: {cur} (from {path})"
            )

    raw_abs = Path(os.path.abspath(os.fspath(raw_joined)))
    for ancestor in (raw_abs, *raw_abs.parents):
        if ancestor.is_symlink():
            raise KbuildError(
                f"{label} must not be or traverse a symlink alias: {ancestor} (from {path})"
            )
    return raw_abs


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.resolve(strict=False)
    rb = b.resolve(strict=False)
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _validate_rust_toolchain_dir(tc_dir: Path) -> tuple[Path, Path, Path]:
    """Validate a single Rust toolchain sysroot dir (with rustc + rust-src) for narrow ro-bind."""
    tc = _reject_symlink_components(tc_dir, "rust_toolchain_dir")
    if not tc.exists() or not tc.is_dir():
        raise KbuildError(
            f"rust_toolchain_dir does not exist or is not a directory: {tc_dir}"
        )

    home_real = Path.home().resolve()
    forbidden_roots = set(_FORBIDDEN_BUILD_DIRS) | {
        home_real,
        home_real / ".rustup",
        home_real / ".rustup" / "toolchains",
        home_real / ".cargo",
    }
    if tc in forbidden_roots or home_real.is_relative_to(tc):
        raise KbuildError(
            f"Refusing broad system, home, or rustup root directory as rust_toolchain_dir: {tc}. "
            "Supply a single toolchain sysroot directory (containing bin/rustc and lib/rustlib/src/rust/library)."
        )

    for bad_sub in sorted(_FORBIDDEN_TOOLCHAIN_SUBDIRS):
        if (tc / bad_sub).exists():
            raise KbuildError(
                f"Refusing rust_toolchain_dir containing sensitive/repository directory {bad_sub!r}: {tc}"
            )

    bin_dir = tc / "bin"
    lib_dir = tc / "lib"
    for sub_name, sub_path in (("bin", bin_dir), ("lib", lib_dir)):
        if sub_path.is_symlink() or not sub_path.is_dir():
            raise KbuildError(
                f"rust_toolchain_dir is missing real directory '{sub_name}/': {tc}"
            )

    rustc_path = bin_dir / "rustc"
    if not rustc_path.exists():
        raise KbuildError(f"rust_toolchain_dir is missing executable 'bin/rustc': {tc}")
    rustc_real = rustc_path.resolve(strict=True)
    if not rustc_real.is_relative_to(tc):
        raise KbuildError(
            f"rust_toolchain_dir 'bin/rustc' escapes toolchain directory: {rustc_path} -> {rustc_real}"
        )
    if rustc_real.name == "rustup":
        raise KbuildError(
            f"Refusing rustup proxy shim as rust_toolchain_dir 'bin/rustc': {rustc_path}. "
            "Supply a concrete toolchain sysroot directory."
        )
    if not rustc_real.is_file() or not os.access(rustc_real, os.X_OK):
        raise KbuildError(
            f"rust_toolchain_dir 'bin/rustc' is not an executable regular file: {rustc_path}"
        )

    core_lib = (
        lib_dir / "rustlib" / "src" / "rust" / "library" / "core" / "src" / "lib.rs"
    )
    if not core_lib.exists():
        raise KbuildError(
            f"rust_toolchain_dir is missing rust-src ('lib/rustlib/src/rust/library/core/src/lib.rs'): {tc}"
        )
    core_real = core_lib.resolve(strict=True)
    if not core_real.is_relative_to(lib_dir) or not core_real.is_file():
        raise KbuildError(
            f"rust_toolchain_dir rust-src core/src/lib.rs is invalid or escapes lib/: {core_lib}"
        )

    return tc, bin_dir, lib_dir


def _validate_bindgen_bin(bindgen_bin: Path) -> Path:
    """Validate a single trusted bindgen executable file for narrow file-only ro-bind."""
    bg = _reject_symlink_components(bindgen_bin, "bindgen_bin")
    if not bg.exists():
        raise KbuildError(f"bindgen executable does not exist: {bindgen_bin}")
    st = os.lstat(bg)
    if not stat.S_ISREG(st.st_mode):
        raise KbuildError(
            f"bindgen must be a regular executable file, not a directory/special file: {bg}"
        )
    if not os.access(bg, os.X_OK):
        raise KbuildError(f"bindgen file is not executable: {bg}")
    return bg


def _validate_llvm_dir(llvm_dir: Path) -> tuple[Path, Path, Path]:
    """Validate a complete system LLVM prefix strictly inside /usr (e.g. /usr/lib/llvm21)."""
    ldir = _reject_symlink_components(llvm_dir, "llvm_dir")
    usr_root = _SYSTEM_USR_ROOT.resolve()
    if not ldir.exists() or not ldir.is_dir():
        raise KbuildError(f"llvm_dir does not exist or is not a directory: {llvm_dir}")
    if ldir == usr_root or not ldir.is_relative_to(usr_root):
        raise KbuildError(
            f"Refusing llvm_dir outside read-only system {usr_root}: {ldir}. "
            "Supply a complete system LLVM directory under /usr (for example /usr/lib/llvm21)."
        )

    bin_dir = ldir / "bin"
    lib_dir = ldir / "lib"
    if bin_dir.is_symlink() or not bin_dir.is_dir():
        raise KbuildError(f"llvm_dir is missing 'bin/' directory: {ldir}")
    if lib_dir.is_symlink() or not lib_dir.is_dir():
        raise KbuildError(f"llvm_dir is missing 'lib/' directory: {ldir}")

    missing_tools: list[str] = []
    for tool_name in REQUIRED_LLVM_TOOLS:
        tool_p = bin_dir / tool_name
        if not tool_p.exists():
            missing_tools.append(tool_name)
            continue
        tool_real = tool_p.resolve(strict=True)
        if (
            not tool_real.is_relative_to(usr_root)
            or not tool_real.is_file()
            or not os.access(tool_real, os.X_OK)
        ):
            raise KbuildError(
                f"llvm_dir 'bin/{tool_name}' is invalid or escapes {usr_root}: {tool_p}"
            )
    if missing_tools:
        raise KbuildError(
            f"llvm_dir {ldir} has an incomplete LLVM bin/ toolset for deterministic LLVM=<dir>/bin/ "
            f"selection; missing: {', '.join(missing_tools)}."
        )

    libclang_matches = [
        p
        for p in sorted(lib_dir.glob("libclang.so*"))
        if p.resolve(strict=False).is_relative_to(usr_root)
        and p.resolve(strict=False).is_file()
    ]
    if not libclang_matches:
        raise KbuildError(f"llvm_dir is missing libclang.so* under 'lib/': {ldir}")

    return ldir, bin_dir, lib_dir


def _collect_effective_kconfig_options(
    config_paths: list[Path],
) -> dict[str, tuple[str | None, str]]:
    """Collect ordered effective Kconfig entries (later files override earlier assignments/unsets)."""
    effective: dict[str, tuple[str | None, str]] = {}
    for cfg_path in config_paths:
        parsed = parse_kconfig_text(
            cfg_path.read_text(encoding="utf-8", errors="replace"),
            source=str(cfg_path),
        )
        for sym, entry in parsed.entries.items():
            effective[sym] = (entry.value, str(cfg_path))
    return effective


def _validate_build_dir(build_dir: Path, input_paths: list[Path]) -> Path:
    """Enforce a private, fresh, dedicated, non-symlink, non-overlapping output directory."""
    raw_abs = _reject_symlink_components(build_dir, "build_dir")

    resolved_build = raw_abs.resolve(strict=False)
    if (
        resolved_build in _FORBIDDEN_BUILD_DIRS
        or resolved_build == Path.home().resolve()
    ):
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
        if _paths_overlap(resolved_build, inp):
            raise KbuildError(
                f"build_dir ({resolved_build}) must not equal, lie inside, or contain input path ({inp.resolve()})."
            )

    return resolved_build


def verify_config_fragment_applied(
    resolved_config_path: Path,
    fragment_paths: list[Path],
) -> list[dict[str, str]]:
    """Verify every effective requested option across ordered fragments survived `olddefconfig`."""
    resolved = load_kconfig(resolved_config_path)
    effective = _collect_effective_kconfig_options(fragment_paths)

    mismatches: list[dict[str, str]] = []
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
    inner_cmd: list[str],
    ro_extra_binds: dict[str, Path] | None = None,
    extra_env: dict[str, str] | None = None,
    path_prefixes: list[Path] | None = None,
    bwrap_bin: str = "bwrap",
) -> list[str]:
    """Build an unprivileged, no-network, zero-/home `bwrap` command for Kbuild.

    `ro_extra_binds` maps fixed sandbox destination paths (e.g. `/frico-inputs/frag-00.config`,
    `/frico-rust/bin`, `/frico-tools/bindgen`) to resolved host paths so host filenames
    containing spaces or special characters are never parsed by a shell and `/home` is never bound.
    """
    usr_root_prefix = f"{_SYSTEM_USR_ROOT.resolve()}/"
    cmd: list[str] = [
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
        if not sandbox_path.startswith(
            ("/frico-inputs/", "/frico-rust/", "/frico-tools/")
        ):
            raise KbuildError(
                f"Refusing unexpected sandbox bind destination {sandbox_path!r}; "
                "must live under /frico-inputs/, /frico-rust/, or /frico-tools/."
            )
        cmd.extend(["--ro-bind", str(host_path.resolve()), sandbox_path])

    sandbox_path_entries: list[str] = []
    for pfx in path_prefixes or []:
        pfx_s = str(pfx)
        if not pfx_s.startswith(usr_root_prefix) or any(
            ch in pfx_s for ch in ("\x00", "\n", "\r", ":")
        ):
            raise KbuildError(f"Refusing unsafe sandbox PATH prefix: {pfx_s!r}")
        sandbox_path_entries.append(pfx_s)
    sandbox_path_entries.append("/usr/bin")
    sandbox_path = ":".join(sandbox_path_entries)

    env_args: list[str] = []
    for key, val in sorted((extra_env or {}).items()):
        if key not in _ALLOWED_SANDBOX_ENV_KEYS:
            raise KbuildError(
                f"Refusing unsupported sandbox environment variable: {key!r}"
            )
        if (
            not val
            or "\x00" in val
            or "\n" in val
            or "\r" in val
            or not val.startswith(usr_root_prefix)
        ):
            raise KbuildError(
                f"Refusing unsafe sandbox environment value for {key!r}: {val!r}"
            )
        env_args.extend(["--setenv", key, val])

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
            sandbox_path,
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "LC_ALL",
            "C",
            *env_args,
            *inner_cmd,
        ]
    )
    return cmd


@dataclass
class KbuildPlan:
    kernel_tree: Path
    build_dir: Path
    base_defconfig: Path
    fragments: list[Path]
    targets: list[str]
    jobs: int
    build_user: str
    build_host: str
    build_version: str
    build_timestamp: str
    rust_toolchain_dir: Path | None = None
    bindgen_bin: Path | None = None
    llvm_dir: Path | None = None
    rust_requested: bool = False
    make_vars: list[str] = field(default_factory=list)
    sandbox_config_cmd: list[str] = field(default_factory=list)
    sandbox_build_cmd: list[str] = field(default_factory=list)
    sandbox_rustavailable_cmd: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        rust_enabled_toolchain = (
            self.rust_toolchain_dir is not None and self.bindgen_bin is not None
        )
        return {
            "kernel_tree": str(self.kernel_tree),
            "build_dir": str(self.build_dir),
            "base_defconfig": str(self.base_defconfig),
            "fragments": [str(f) for f in self.fragments],
            "targets": self.targets,
            "jobs": self.jobs,
            "rust_requested": self.rust_requested,
            "rust_toolchain_configured": rust_enabled_toolchain,
            "rust_toolchain_dir": str(self.rust_toolchain_dir)
            if self.rust_toolchain_dir
            else None,
            "bindgen_bin": str(self.bindgen_bin) if self.bindgen_bin else None,
            "llvm_dir": str(self.llvm_dir) if self.llvm_dir else None,
            "llvm_make_var": f"LLVM={self.llvm_dir / 'bin'}/"
            if self.llvm_dir
            else "LLVM=1",
            "sandbox_toolchain_binds": (
                {
                    SANDBOX_RUST_BIN: str(self.rust_toolchain_dir / "bin"),
                    SANDBOX_RUST_LIB: str(self.rust_toolchain_dir / "lib"),
                    SANDBOX_BINDGEN: str(self.bindgen_bin),
                }
                if rust_enabled_toolchain
                and self.rust_toolchain_dir
                and self.bindgen_bin
                else {}
            ),
            "make_vars": self.make_vars,
            "sandbox_config_cmd": self.sandbox_config_cmd,
            "sandbox_build_cmd": self.sandbox_build_cmd,
            "sandbox_rustavailable_cmd": self.sandbox_rustavailable_cmd,
            "security_posture": (
                "Preserves upstream Kconfig security defaults (AppArmor, Yama, Lockdown, "
                "Landlock, MODULE_SIG/MODULE_SIG_ALL). Runs third-party make inside a "
                "no-network, zero-/home unprivileged bwrap sandbox with read-only /src and /usr, "
                "optional narrow read-only Rust sysroot (/frico-rust/{bin,lib}) and single-file "
                "bindgen (/frico-tools/bindgen) binds only, and a private empty build_dir (0700). "
                "Output trees may contain temporary Kbuild signing keys and must stay private, "
                "untracked, and disposed of after use."
            ),
            "tested_upstream_reference": TESTED_KBUILD_PROVENANCE,
        }


def plan_kernel_build(
    kernel_tree: Path,
    build_dir: Path,
    base_defconfig: Path | None = None,
    fragments: list[Path] | None = None,
    targets: list[str] | None = None,
    jobs: int = 4,
    build_user: str = "frico",
    build_host: str = "pico4",
    build_version: str = "dc26a086d974",
    build_timestamp: str = "Thu Dec 10 15:23:24 UTC 2026",
    rust_toolchain_dir: Path | None = None,
    bindgen_bin: Path | None = None,
    llvm_dir: Path | None = None,
    bwrap_bin: str = "bwrap",
) -> KbuildPlan:
    """Validate local inputs and generate a sandboxed ARM64 LLVM Kbuild plan."""
    if jobs < 1 or jobs > 64:
        raise KbuildError(f"jobs must be between 1 and 64 (got {jobs})")

    if (rust_toolchain_dir is None) != (bindgen_bin is None):
        raise KbuildError(
            "Rust Kbuild requires both --rust-toolchain-dir and --bindgen together."
        )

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

    resolved_frags: list[Path] = []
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

    effective_config = _collect_effective_kconfig_options([defcfg, *resolved_frags])
    rust_entry = effective_config.get("CONFIG_RUST")
    rust_requested = rust_entry is not None and rust_entry[0] == "y"

    if rust_requested and rust_toolchain_dir is None:
        raise KbuildError(
            "Effective base/fragment Kconfig requests CONFIG_RUST=y, which requires explicit "
            "--rust-toolchain-dir and --bindgen inside the no-/home Kbuild sandbox."
        )
    if rust_requested:
        for incompat in _RUST_INCOMPATIBLE_KCONFIG_SYMBOLS:
            ent = effective_config.get(incompat)
            if ent is not None and ent[0] == "y":
                raise KbuildError(
                    f"Unsupported Kconfig combination: effective config ({ent[1]}) requests "
                    f"{incompat}=y alongside CONFIG_RUST=y."
                )

    validated_tc: Path | None = None
    validated_tc_bin: Path | None = None
    validated_tc_lib: Path | None = None
    validated_bindgen: Path | None = None
    validated_llvm: Path | None = None
    llvm_make_var = "LLVM=1"
    sandbox_path_prefixes: list[Path] = []
    toolchain_make_vars: list[str] = []
    ro_toolchain_binds: dict[str, Path] = {}
    sandbox_env: dict[str, str] = {}

    if llvm_dir is not None:
        validated_llvm, llvm_bin_dir, libclang_dir = _validate_llvm_dir(llvm_dir)
        llvm_make_var = f"LLVM={llvm_bin_dir}/"
        sandbox_path_prefixes.append(llvm_bin_dir)
        sandbox_env["LIBCLANG_PATH"] = str(libclang_dir)
        sandbox_env["CLANG_PATH"] = str(llvm_bin_dir / "clang")

    if rust_toolchain_dir is not None and bindgen_bin is not None:
        validated_tc, validated_tc_bin, validated_tc_lib = _validate_rust_toolchain_dir(
            rust_toolchain_dir
        )
        validated_bindgen = _validate_bindgen_bin(bindgen_bin)
        if _paths_overlap(validated_tc, tree):
            raise KbuildError(
                f"rust_toolchain_dir ({validated_tc}) must not overlap kernel_tree ({tree})."
            )
        if _paths_overlap(validated_bindgen, tree):
            raise KbuildError(
                f"bindgen_bin ({validated_bindgen}) must not overlap kernel_tree ({tree})."
            )
        if _paths_overlap(validated_tc, validated_bindgen):
            raise KbuildError(
                f"bindgen_bin ({validated_bindgen}) must not overlap rust_toolchain_dir ({validated_tc})."
            )
        ro_toolchain_binds[SANDBOX_RUST_BIN] = validated_tc_bin
        ro_toolchain_binds[SANDBOX_RUST_LIB] = validated_tc_lib
        ro_toolchain_binds[SANDBOX_BINDGEN] = validated_bindgen
        toolchain_make_vars.extend(
            [
                f"RUSTC={SANDBOX_RUSTC}",
                f"HOSTRUSTC={SANDBOX_RUSTC}",
                f"RUST_LIB_SRC={SANDBOX_RUST_LIB_SRC}",
                f"BINDGEN={SANDBOX_BINDGEN}",
            ]
        )
        default_usr_lib = _SYSTEM_USR_ROOT.resolve() / "lib"
        if "LIBCLANG_PATH" not in sandbox_env and default_usr_lib.is_dir():
            sandbox_env["LIBCLANG_PATH"] = str(default_usr_lib)

    for mv in (llvm_make_var, *toolchain_make_vars):
        if not _SAFE_MAKE_VAR_RE.match(mv):
            raise KbuildError(f"Unsafe Kbuild toolchain variable rejected: {mv!r}")

    overlap_inputs: list[Path] = [tree, defcfg, *resolved_frags]
    if validated_tc is not None:
        overlap_inputs.append(validated_tc)
    if validated_bindgen is not None:
        overlap_inputs.append(validated_bindgen)
    if validated_llvm is not None:
        overlap_inputs.append(validated_llvm)

    out_dir = _validate_build_dir(build_dir, overlap_inputs)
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
    ro_config_binds: dict[str, Path] = {
        "/frico-inputs/base.config": defcfg,
        **ro_toolchain_binds,
    }
    sb_frag_args: list[str] = []
    for idx, frag in enumerate(resolved_frags):
        sb_path = f"/frico-inputs/frag-{idx:02d}.config"
        ro_config_binds[sb_path] = frag
        sb_frag_args.append(sb_path)

    base_make_vars = [
        "ARCH=arm64",
        llvm_make_var,
        *toolchain_make_vars,
    ]
    make_vars = [
        *base_make_vars,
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
        'while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do '
        '  /src/scripts/kconfig/merge_config.sh -m -O /build /build/.config "$1"; '
        "  shift; "
        "done; "
        'if [ "$#" -gt 0 ] && [ "$1" = "--" ]; then shift; fi; '
        'exec /usr/bin/make -C /src O=/build "$@" olddefconfig'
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
            "--",
            *base_make_vars,
            f"-j{jobs}",
        ],
        ro_extra_binds=ro_config_binds,
        extra_env=sandbox_env or None,
        path_prefixes=sandbox_path_prefixes or None,
        bwrap_bin=bwrap_bin,
    )

    sandbox_build_cmd = build_sandbox_command(
        kernel_tree=tree,
        build_dir=out_dir,
        inner_cmd=[
            "/usr/bin/make",
            "-C",
            "/src",
            "O=/build",
            *make_vars,
            *build_targets,
        ],
        ro_extra_binds=ro_toolchain_binds or None,
        extra_env=sandbox_env or None,
        path_prefixes=sandbox_path_prefixes or None,
        bwrap_bin=bwrap_bin,
    )

    sandbox_rust_cmd = build_sandbox_command(
        kernel_tree=tree,
        build_dir=out_dir,
        inner_cmd=[
            "/usr/bin/make",
            "-C",
            "/src",
            "O=/build",
            *base_make_vars,
            "rustavailable",
        ],
        ro_extra_binds=ro_toolchain_binds or None,
        extra_env=sandbox_env or None,
        path_prefixes=sandbox_path_prefixes or None,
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
        rust_toolchain_dir=validated_tc,
        bindgen_bin=validated_bindgen,
        llvm_dir=validated_llvm,
        rust_requested=rust_requested,
        make_vars=make_vars,
        sandbox_config_cmd=sandbox_config_cmd,
        sandbox_build_cmd=sandbox_build_cmd,
        sandbox_rustavailable_cmd=sandbox_rust_cmd,
    )


def _verify_resolved_rust_readiness(resolved_cfg_path: Path) -> dict[str, Any]:
    """Fail closed on resolved .config Linux 7.2 Rust readiness and compiler version gates."""
    cfg_obj = load_kconfig(resolved_cfg_path)
    rust_audit = audit_rust_readiness(cfg_obj)
    if cfg_obj.get("CONFIG_RUST") != "y":
        raise KbuildError(
            "Resolved .config does not enable CONFIG_RUST=y despite Rust Kconfig request."
        )
    if rust_audit["blockers"]:
        raise KbuildError(
            f"Resolved .config failed Linux 7.2 CONFIG_RUST readiness gates: {rust_audit['blockers']}"
        )
    rustc_ver = rust_audit.get("config_rustc_version")
    if rustc_ver is None or rustc_ver <= 0:
        raise KbuildError(
            "Resolved .config has CONFIG_RUST=y without a valid Kbuild-probed CONFIG_RUSTC_VERSION."
        )
    return rust_audit


def _verify_requested_artifacts(
    plan: KbuildPlan, resolved_cfg_path: Path
) -> VerifiedArtifacts:
    """Strictly verify every explicitly requested build target exists and meets ARM64/board postconditions."""
    cfg_obj = load_kconfig(resolved_cfg_path)
    if (
        cfg_obj.get("CONFIG_ARM64") != "y"
        or cfg_obj.get("CONFIG_CPU_BIG_ENDIAN") == "y"
    ):
        raise KbuildError(
            "Resolved .config is not ARM64 little-endian "
            f"(CONFIG_ARM64={cfg_obj.get('CONFIG_ARM64')!r}, "
            f"CONFIG_CPU_BIG_ENDIAN={cfg_obj.get('CONFIG_CPU_BIG_ENDIAN')!r})."
        )

    resolved_config: ResolvedConfigArtifact = {
        "path": str(resolved_cfg_path),
        "sha256": hashlib.sha256(resolved_cfg_path.read_bytes()).hexdigest(),
        "builtin_count": sum(1 for e in cfg_obj.entries.values() if e.value == "y"),
        "module_count": sum(1 for e in cfg_obj.entries.values() if e.value == "m"),
        "config_rust": cfg_obj.get("CONFIG_RUST"),
        "config_rustc_version": cfg_obj.get("CONFIG_RUSTC_VERSION"),
    }
    artifacts: VerifiedArtifacts = {"resolved_config": resolved_config}

    krel_path = plan.build_dir / "include/config/kernel.release"
    if krel_path.is_file():
        artifacts["kernel_release"] = krel_path.read_text(
            encoding="utf-8", errors="replace"
        ).strip()

    if plan.rust_requested:
        artifacts["rust_readiness"] = _verify_resolved_rust_readiness(resolved_cfg_path)

    image_info: Arm64ImageHeader | None = None
    image_gz_info: ImageGzArtifact | None = None
    dtbs: list[DtbArtifact] = []
    verified_ko_modules: list[KernelModuleElfInfo] = []
    elf_targets: list[Elf64Aarch64Info | KernelModuleElfInfo] = []
    other_targets: list[str] = []

    for tgt in plan.targets:
        if tgt == "Image":
            img_path = plan.build_dir / "arch/arm64/boot/Image"
            image_info = parse_arm64_image_header(img_path)
            _assert_arm64_le_4k_image(image_info)
            artifacts["image"] = image_info

        elif tgt == "Image.gz":
            imggz_path = plan.build_dir / "arch/arm64/boot/Image.gz"
            if not imggz_path.is_file():
                raise KbuildError(
                    f"Requested artifact missing after make: {imggz_path}"
                )
            gz_bytes = imggz_path.read_bytes()
            try:
                decompressed = gzip.decompress(gz_bytes)
            except (OSError, EOFError) as exc:
                raise KbuildError(
                    f"Corrupt gzip archive in Image.gz: {imggz_path}"
                ) from exc
            inner_info = _parse_arm64_image_bytes(
                decompressed, f"{imggz_path} (decompressed)"
            )
            _assert_arm64_le_4k_image(inner_info)
            image_gz_info = {
                "path": str(imggz_path),
                "file_size_bytes": len(gz_bytes),
                "sha256": hashlib.sha256(gz_bytes).hexdigest(),
                "decompressed_header": inner_info,
            }
            artifacts["image_gz"] = image_gz_info

        elif tgt.endswith(".dtb"):
            dtb_path = plan.build_dir / "arch/arm64/boot/dts" / tgt
            if not dtb_path.is_file():
                raise KbuildError(
                    f"Requested DTB artifact missing after make: {dtb_path}"
                )
            dtb_bytes = dtb_path.read_bytes()
            dtb_doc = load_devicetree(dtb_path)
            if dtb_doc.source_kind != "dtb":
                raise KbuildError(f"Artifact is not a compiled FDT binary: {dtb_path}")
            board_audit = audit_board(dtb_doc, config=cfg_obj)
            if (
                board_audit["overall_status"]
                != "board-artifacts-aligned-pending-hardware-gates"
            ):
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
            dtb_entry: DtbArtifact = {
                "target": tgt,
                "path": str(dtb_path),
                "file_size_bytes": len(dtb_bytes),
                "sha256": hashlib.sha256(dtb_bytes).hexdigest(),
                "board_audit": board_audit,
            }
            artifacts["dtb"] = dtb_entry
            dtbs.append(dtb_entry)

        elif tgt == "modules":
            mod_order = plan.build_dir / "modules.order"
            if not mod_order.is_file():
                raise KbuildError(
                    f"Requested 'modules' build produced no modules.order: {mod_order}"
                )
            entries = [
                ln.strip()
                for ln in mod_order.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
                if ln.strip()
            ]
            configured_m = resolved_config["module_count"]
            if configured_m > 0 and not entries:
                raise KbuildError(
                    f"Resolved .config enables {configured_m} module(s) (=m), "
                    f"but modules.order is empty: {mod_order}"
                )
            verified_ko: list[str] = []
            ko_details: list[KernelModuleElfInfo] = []
            for entry in entries:
                ko_rel = entry[:-2] + ".ko" if entry.endswith(".o") else entry
                if ko_rel.startswith("/") or ".." in Path(ko_rel).parts:
                    raise KbuildError(f"Unsafe module path in modules.order: {entry!r}")
                ko_path = (plan.build_dir / ko_rel).resolve()
                if not ko_path.is_relative_to(plan.build_dir):
                    raise KbuildError(f"Module path escapes build_dir: {entry!r}")
                ko_info = inspect_kernel_module_elf(ko_path)
                verified_ko.append(ko_rel)
                if len(ko_details) < 32:
                    ko_details.append(ko_info)
            artifacts["modules"] = {
                "modules_order_count": len(entries),
                "verified_ko_count": len(verified_ko),
                "sample_modules": verified_ko[:20],
            }
            if ko_details:
                verified_ko_modules.extend(ko_details)

        elif tgt.endswith(".ko"):
            obj_path = plan.build_dir / tgt
            ko_info = inspect_kernel_module_elf(obj_path)
            elf_targets.append(ko_info)
            verified_ko_modules.append(ko_info)

        elif tgt.endswith(".o") or tgt == "vmlinux":
            obj_path = plan.build_dir / tgt
            elf_info = verify_elf64_aarch64(obj_path)
            elf_targets.append(elf_info)

        else:
            out_path = plan.build_dir / tgt
            if not out_path.exists():
                raise KbuildError(
                    f"Requested build target missing after make: {out_path}"
                )
            other_targets.append(str(out_path))

    if dtbs:
        artifacts["dtbs"] = dtbs
    if verified_ko_modules:
        artifacts["verified_ko_modules"] = verified_ko_modules
    if elf_targets:
        artifacts["elf_targets"] = elf_targets
    if other_targets:
        artifacts["other_targets"] = other_targets

    if (
        image_info is not None
        and image_gz_info is not None
        and image_gz_info["decompressed_header"]["sha256"] != image_info["sha256"]
    ):
        raise KbuildError(
            "Decompressed Image.gz payload does not match built Image SHA-256."
        )

    return artifacts


def run_kernel_build(
    plan: KbuildPlan,
    check_rustavailable: bool = False,
    verify_outputs: bool = True,
) -> dict[str, Any]:
    """Execute a planned sandboxed Kbuild and strictly verify requested outputs offline."""
    if not shutil.which(plan.sandbox_build_cmd[0]):
        raise KbuildError(
            f"Sandbox executable not found on PATH: {plan.sandbox_build_cmd[0]}"
        )

    # Re-validate build_dir and optional Rust/bindgen/LLVM inputs at execution time
    overlap_inputs: list[Path] = [
        plan.kernel_tree,
        plan.base_defconfig,
        *plan.fragments,
    ]
    if plan.rust_toolchain_dir is not None or plan.bindgen_bin is not None:
        if plan.rust_toolchain_dir is None or plan.bindgen_bin is None:
            raise KbuildError(
                "Rust Kbuild plan must specify both rust_toolchain_dir and bindgen_bin."
            )
        _validate_rust_toolchain_dir(plan.rust_toolchain_dir)
        _validate_bindgen_bin(plan.bindgen_bin)
        overlap_inputs.extend([plan.rust_toolchain_dir, plan.bindgen_bin])
    if plan.llvm_dir is not None:
        _validate_llvm_dir(plan.llvm_dir)
        overlap_inputs.append(plan.llvm_dir)
    if plan.rust_requested and (
        plan.rust_toolchain_dir is None or plan.bindgen_bin is None
    ):
        raise KbuildError(
            "Refusing CONFIG_RUST=y build without explicit rust_toolchain_dir and bindgen_bin."
        )

    _validate_build_dir(plan.build_dir, overlap_inputs)

    plan.build_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(plan.build_dir, 0o700)

    result: dict[str, Any] = {"plan": plan.to_dict()}

    must_check_rust = check_rustavailable or plan.rust_requested
    if must_check_rust:
        rproc = subprocess.run(
            plan.sandbox_rustavailable_cmd, capture_output=True, text=True, check=False
        )
        combined = (rproc.stdout + "\n" + rproc.stderr).strip()
        narrow_rust_bound = (
            plan.rust_toolchain_dir is not None and plan.bindgen_bin is not None
        )
        result["rustavailable"] = {
            "returncode": rproc.returncode,
            "available": rproc.returncode == 0,
            "output": combined,
            "missing_bindgen": "bindgen" in combined
            and "could not be found" in combined,
            "sandbox_note": (
                "Inside the no-/home bwrap sandbox, rustavailable inspected only /usr plus the "
                "narrowly read-only bound Rust sysroot (/frico-rust/{bin,lib}) and single-file "
                "bindgen (/frico-tools/bindgen)."
                if narrow_rust_bound
                else (
                    "Inside the no-/home bwrap sandbox, rustavailable only inspects read-only system "
                    "paths (/usr/bin) and cannot see toolchains installed under the user's home directory."
                )
            ),
        }
        if plan.rust_requested and rproc.returncode != 0:
            raise KbuildError(
                f"Sandboxed Kbuild rustavailable failed (exit {rproc.returncode}) while CONFIG_RUST=y was requested:\n"
                f"{combined}"
            )

    cfg_proc = subprocess.run(
        plan.sandbox_config_cmd, capture_output=True, text=True, check=False
    )
    if cfg_proc.returncode != 0:
        raise KbuildError(
            f"Sandboxed Kbuild olddefconfig failed (exit {cfg_proc.returncode}):\n"
            f"{cfg_proc.stderr.strip() or cfg_proc.stdout.strip()}"
        )

    resolved_cfg = plan.build_dir / ".config"
    if not resolved_cfg.is_file():
        raise KbuildError(
            f"Kbuild olddefconfig succeeded but wrote no .config: {resolved_cfg}"
        )

    mismatches = verify_config_fragment_applied(resolved_cfg, plan.fragments)
    result["kconfig_fragment_mismatches"] = mismatches
    if mismatches:
        raise KbuildError(
            f"{len(mismatches)} Kconfig fragment option(s) did not survive olddefconfig: {mismatches}"
        )

    if plan.rust_requested:
        result["rust_readiness"] = _verify_resolved_rust_readiness(resolved_cfg)

    build_proc = subprocess.run(
        plan.sandbox_build_cmd, capture_output=True, text=True, check=False
    )
    if build_proc.returncode != 0:
        tail = "\n".join(
            (build_proc.stdout + "\n" + build_proc.stderr).splitlines()[-40:]
        )
        raise KbuildError(
            f"Sandboxed Kbuild failed (exit {build_proc.returncode}):\n{tail}"
        )

    if verify_outputs:
        result["artifacts"] = _verify_requested_artifacts(plan, resolved_cfg)

    return result
