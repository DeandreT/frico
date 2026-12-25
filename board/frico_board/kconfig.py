# SPDX-License-Identifier: MIT
"""Linux .config / defconfig / Kconfig fragment parser and deterministic merger."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

_ASSIGN_RE = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$")
_NOT_SET_RE = re.compile(r"^#\s*(CONFIG_[A-Za-z0-9_]+)\s+is not set\s*$")
_KERNEL_HEADER_RE = re.compile(
    r"^#\s*Linux/([A-Za-z0-9_-]+)\s+([0-9]+\.[0-9]+[^\s]*)\s+Kernel Configuration"
)


@dataclass
class ConfigEntry:
    symbol: str
    value: str | None  # "y", "m", quoted string, int string, or None when "is not set"
    source: str


@dataclass
class ConfigOverride:
    symbol: str
    previous: str | None
    current: str | None
    source: str


@dataclass
class KernelConfig:
    entries: dict[str, ConfigEntry] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)
    overrides: list[ConfigOverride] = field(default_factory=list)
    arch: str | None = None
    kernel_version: str | None = None
    evidence_kind: str = "kconfig-fragment-request"

    def get(self, symbol: str) -> str | None:
        entry = self.entries.get(symbol)
        return entry.value if entry is not None else None

    def has_symbol(self, symbol: str) -> bool:
        return symbol in self.entries

    def is_enabled(self, symbol: str) -> bool:
        return self.get(symbol) in ("y", "m")

    def is_builtin(self, symbol: str) -> bool:
        return self.get(symbol) == "y"

    def is_module(self, symbol: str) -> bool:
        return self.get(symbol) == "m"

    def is_explicitly_disabled(self, symbol: str) -> bool:
        return symbol in self.entries and self.entries[symbol].value is None

    def get_int(self, symbol: str) -> int | None:
        raw = self.get(symbol)
        if raw is None:
            return None
        try:
            return int(raw, 0)
        except ValueError:
            return None

    def version_tuple(self) -> tuple[int, int] | None:
        if not self.kernel_version:
            return None
        match = re.match(r"^(\d+)\.(\d+)", self.kernel_version)
        if not match:
            return None
        return (int(match.group(1)), int(match.group(2)))

    def format_kconfig(self) -> str:
        lines: list[str] = []
        if self.arch and self.kernel_version:
            lines.append(
                f"# Linux/{self.arch} {self.kernel_version} Kernel Configuration (unresolved textual merge)"
            )
        for sym in sorted(self.entries):
            val = self.entries[sym].value
            if val is None:
                lines.append(f"# {sym} is not set")
            else:
                lines.append(f"{sym}={val}")
        return "\n".join(lines) + "\n"


def _looks_like_resolved_dotconfig(cfg: KernelConfig) -> bool:
    """Heuristically distinguish a Kbuild-resolved .config from a partial fragment request."""
    has_header = bool(cfg.arch and cfg.kernel_version)
    has_toolchain = any(
        cfg.has_symbol(sym)
        for sym in (
            "CONFIG_CC_VERSION_TEXT",
            "CONFIG_CC_IS_GCC",
            "CONFIG_CC_IS_CLANG",
            "CONFIG_GCC_VERSION",
            "CONFIG_CLANG_VERSION",
        )
    )
    has_core_arch = (
        cfg.has_symbol("CONFIG_ARM64")
        or cfg.arch == "arm64"
        or cfg.has_symbol("CONFIG_64BIT")
    )
    return has_header and has_toolchain and has_core_arch


def parse_kconfig_text(text: str, source: str = "<memory>") -> KernelConfig:
    """Parse a Linux .config or Kconfig fragment string."""
    cfg = KernelConfig(sources=[source])
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        hdr = _KERNEL_HEADER_RE.match(line)
        if hdr:
            cfg.arch = hdr.group(1)
            cfg.kernel_version = hdr.group(2)
            continue
        not_set = _NOT_SET_RE.match(line)
        if not_set:
            sym = not_set.group(1)
            cfg.entries[sym] = ConfigEntry(symbol=sym, value=None, source=source)
            continue
        if line.startswith("#"):
            continue
        assign = _ASSIGN_RE.match(line)
        if assign:
            sym, val = assign.group(1), assign.group(2).strip()
            cfg.entries[sym] = ConfigEntry(symbol=sym, value=val, source=source)
    cfg.evidence_kind = (
        "resolved-dotconfig"
        if _looks_like_resolved_dotconfig(cfg)
        else "kconfig-fragment-request"
    )
    return cfg


def load_kconfig(path: Path) -> KernelConfig:
    return parse_kconfig_text(
        path.read_text(encoding="utf-8", errors="replace"), source=str(path)
    )


def merge_kconfigs(paths: list[Path]) -> KernelConfig:
    """Merge a base Linux .config and ordered Kconfig fragments deterministically.

    Note: Offline textual merging does not run Kbuild `olddefconfig` dependency
    resolution. Whenever multiple files are merged (or any input is a fragment),
    the result is marked `merged-unresolved-request` rather than a resolved `.config`.
    """
    if not paths:
        raise ValueError("At least one Kconfig file path is required")
    if len(paths) == 1:
        return load_kconfig(paths[0])

    merged = KernelConfig()
    for path in paths:
        part = load_kconfig(path)
        merged.sources.append(str(path))
        if part.arch:
            merged.arch = part.arch
        if part.kernel_version:
            merged.kernel_version = part.kernel_version
        for sym, entry in part.entries.items():
            prev = merged.entries.get(sym)
            if prev is not None and prev.value != entry.value:
                merged.overrides.append(
                    ConfigOverride(
                        symbol=sym,
                        previous=prev.value,
                        current=entry.value,
                        source=entry.source,
                    )
                )
            merged.entries[sym] = entry
    merged.evidence_kind = "merged-unresolved-request"
    return merged


def summarize_config_evidence(cfg: KernelConfig | None) -> dict[str, Any]:
    if cfg is None:
        return {
            "evidence_kind": "none",
            "is_resolved_dotconfig": False,
            "note": "No Linux .config supplied; Kconfig compatibility is unverified.",
        }
    if cfg.evidence_kind == "resolved-dotconfig":
        return {
            "evidence_kind": "resolved-dotconfig",
            "is_resolved_dotconfig": True,
            "note": "Single Kbuild-shaped .config header and toolchain metadata detected.",
        }
    if cfg.evidence_kind == "merged-unresolved-request":
        return {
            "evidence_kind": "merged-unresolved-request",
            "is_resolved_dotconfig": False,
            "note": (
                "Offline textual merge of multiple config/fragment files. Kconfig fragments are "
                "requests, not proof of an actual resolved .config until Kbuild `olddefconfig` runs."
            ),
        }
    return {
        "evidence_kind": "kconfig-fragment-request",
        "is_resolved_dotconfig": False,
        "note": (
            "Partial Kconfig fragment request without full resolved .config metadata. "
            "Resolve via Kbuild `olddefconfig` in the target kernel tree to verify effective options."
        ),
    }
