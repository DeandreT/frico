# SPDX-License-Identifier: MIT
"""Bounded offline tests for sandboxed ARM64 Kbuild runner, path safety, and postconditions."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import tempfile
from typing import TypedDict
import unittest
from unittest.mock import patch

from frico_board import kbuild
from frico_board.cli import main as cli_main
from frico_board.kbuild import (
    ARM64_IMAGE_MAGIC,
    SANDBOX_BINDGEN,
    SANDBOX_RUST_BIN,
    SANDBOX_RUST_LIB,
    SANDBOX_RUST_LIB_SRC,
    SANDBOX_RUSTC,
    KbuildError,
    build_sandbox_command,
    parse_arm64_image_header,
    plan_kernel_build,
    run_kernel_build,
    verify_config_fragment_applied,
)


class _RustOrderOptions(TypedDict):
    kernel_tree: Path
    build_dir: Path
    base_defconfig: Path


class _RustToolchainOptions(TypedDict):
    rust_toolchain_dir: Path
    bindgen_bin: Path


class _LlvmPlanOptions(TypedDict):
    kernel_tree: Path
    build_dir: Path


BOARD_CONFIGS = Path(__file__).resolve().parent.parent / "configs"
PICO4_DTS_FIXTURE = (
    Path(__file__).resolve().parent / "fixtures" / "pico4_linux72_model.dts"
)
HAS_SANDBOX_TOOLS = bool(
    shutil.which("bwrap")
    and shutil.which("make")
    and shutil.which("dtc")
    and shutil.which("clang")
    and shutil.which("python3")
)


def _make_full_base_config() -> str:
    """Minimal Kbuild-shaped resolved ARM64 LE 7.2.0 base config for fake-tree tests."""
    lines = [
        "# Linux/arm64 7.2.0 Kernel Configuration",
        "CONFIG_ARM64=y",
        "# CONFIG_CPU_BIG_ENDIAN is not set",
        "CONFIG_CC_IS_CLANG=y",
        "CONFIG_HAVE_RUST=y",
        "CONFIG_RUSTC_SUPPORTS_ARM64=y",
        "CONFIG_MODULES=y",
        "CONFIG_RUSTC_VERSION=0",
        "CONFIG_VIDEO_QCOM_IRIS=m",
        "CONFIG_FRICO_TEST_MOD=m",
        "# CONFIG_PINCTRL_SM8250 is not set",
    ]
    for frag in (
        BOARD_CONFIGS / "pico4-sm8250-base.fragment",
        BOARD_CONFIGS / "pico4-community-drivers.fragment",
    ):
        for raw in frag.read_text(encoding="utf-8").splitlines():
            s = raw.strip()
            if s.startswith("CONFIG_") and s not in lines:
                lines.append(s)
    return "\n".join(lines) + "\n"


def _write_mit_rust_toolchain_fixture(
    root: Path,
    *,
    include_rust_src: bool = True,
    fail_rustc: bool = False,
    fail_bindgen: bool = False,
) -> tuple[Path, Path]:
    """Create tiny MIT synthetic Rust sysroot + bindgen executable for offline sandbox tests."""
    tc = root / "rust tc 1.99"
    (tc / "bin").mkdir(parents=True)
    (tc / "lib").mkdir(parents=True)
    rustc_p = tc / "bin" / "rustc"
    rustc_p.write_text(
        "#!/usr/bin/sh\n"
        + (
            "echo 'simulated rustc failure' >&2; exit 1\n"
            if fail_rustc
            else "echo 'rustc 1.99.0-nightly (mit-fixture 2026-07-20)'\n"
        ),
        encoding="utf-8",
    )
    os.chmod(rustc_p, 0o755)
    if include_rust_src:
        core_src = tc / "lib/rustlib/src/rust/library/core/src"
        core_src.mkdir(parents=True)
        (core_src / "lib.rs").write_text(
            "// SPDX-License-Identifier: MIT\n", encoding="utf-8"
        )

    bg_dir = root / "tools bin"
    bg_dir.mkdir(parents=True, exist_ok=True)
    bindgen_p = bg_dir / "bindgen"
    bindgen_p.write_text(
        "#!/usr/bin/sh\n"
        + (
            "echo 'simulated bindgen failure' >&2; exit 1\n"
            if fail_bindgen
            else "echo 'bindgen 0.71.1'\n"
        ),
        encoding="utf-8",
    )
    os.chmod(bindgen_p, 0o755)
    return tc, bindgen_p


def _write_mit_kbuild_fixture(
    tree: Path,
    *,
    include_pico4_config: bool = True,
    image_flags: int = 0xA,
    skip_target: str = "",
    bad_dtb_id: bool = False,
    bad_ko_arch: bool = False,
    rust_drop_config: bool = False,
    rust_zero_version: bool = False,
) -> None:
    """Create a tiny owner-written MIT Kbuild-shaped tree for fast real bwrap+make tests."""
    (tree / "arch/arm64/configs").mkdir(parents=True)
    (tree / "arch/arm64/boot/dts/qcom").mkdir(parents=True)
    (tree / "scripts/kconfig").mkdir(parents=True)

    (tree / "arch/arm64/configs/gabe_defconfig").write_text(
        _make_full_base_config(), encoding="utf-8"
    )
    if include_pico4_config:
        (tree / "arch/arm64/configs/pico4.config").write_text(
            "CONFIG_PINCTRL_SM8250=y\n# CONFIG_VIDEO_QCOM_IRIS is not set\n",
            encoding="utf-8",
        )

    dts_text = PICO4_DTS_FIXTURE.read_text(encoding="utf-8")
    if bad_dtb_id:
        dts_text = dts_text.replace(
            "qcom,msm-id = <356 0x20001>;", "qcom,msm-id = <557 0x10000>;"
        )
    (tree / "arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts").write_text(
        dts_text, encoding="utf-8"
    )

    merge_sh = tree / "scripts/kconfig/merge_config.sh"
    merge_sh.write_text(
        """#!/usr/bin/sh
# SPDX-License-Identifier: MIT
set -eu
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -m) shift ;;
    -O) out="$2"; shift 2 ;;
    *) break ;;
  esac
done
base="$1"; shift
python3 - "$base" "$out/.config" "$@" <<'PY'
import pathlib, re, sys
base_p, out_p, *frags = sys.argv[1:]
lines = pathlib.Path(base_p).read_text(encoding="utf-8").splitlines()
order = []
vals = {}
header = []
assign_re = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$")
unset_re = re.compile(r"^#\\s*(CONFIG_[A-Za-z0-9_]+)\\s+is not set\\s*$")
for ln in lines:
    if ln.startswith("# Linux/"):
        header.append(ln)
    m = assign_re.match(ln.strip())
    u = unset_re.match(ln.strip())
    if m:
        k, v = m.group(1), m.group(2)
        if k not in vals:
            order.append(k)
        vals[k] = v
    elif u:
        k = u.group(1)
        if k not in vals:
            order.append(k)
        vals[k] = None
for fp in frags:
    for ln in pathlib.Path(fp).read_text(encoding="utf-8").splitlines():
        m = assign_re.match(ln.strip())
        u = unset_re.match(ln.strip())
        if m:
            k, v = m.group(1), m.group(2)
            if k not in vals:
                order.append(k)
            vals[k] = v
        elif u:
            k = u.group(1)
            if k not in vals:
                order.append(k)
            vals[k] = None
out_lines = list(header)
for k in order:
    v = vals[k]
    out_lines.append(f"# {k} is not set" if v is None else f"{k}={v}")
pathlib.Path(out_p).write_text("\\n".join(out_lines) + "\\n", encoding="utf-8")
PY
""",
        encoding="utf-8",
    )
    os.chmod(merge_sh, 0o755)

    clang_target = "x86_64-pc-linux-gnu" if bad_ko_arch else "aarch64-linux-gnu"
    rust_drop_flag = "1" if rust_drop_config else "0"
    rust_zero_flag = "1" if rust_zero_version else "0"
    (tree / "Makefile").write_text(
        f"""# SPDX-License-Identifier: MIT
O ?= .
SKIP_TARGET := {skip_target}
RUST_DROP := {rust_drop_flag}
RUST_ZERO_VER := {rust_zero_flag}
RUSTC ?= rustc
BINDGEN ?= bindgen
RUST_LIB_SRC ?= /usr/lib/rustlib/src/rust/library
CLANG := $(if $(filter %/,$(LLVM)),$(LLVM)clang,clang)

.PHONY: olddefconfig rustavailable Image Image.gz qcom/sm8250-pico4-phoenix.dtb modules vmlinux drivers/block/rnull/rnull_mod.ko

olddefconfig:
\t@test -f $(O)/.config
\t@if grep -q '^CONFIG_RUST=y$$' $(O)/.config; then \\
\t  if [ "$(RUST_DROP)" = "1" ]; then \\
\t    sed -i 's/^CONFIG_RUST=y$$/# CONFIG_RUST is not set/' $(O)/.config; \\
\t  elif [ "$(RUST_ZERO_VER)" != "1" ]; then \\
\t    sed -i 's/^CONFIG_RUSTC_VERSION=0$$/CONFIG_RUSTC_VERSION=109900/' $(O)/.config; \\
\t  fi; \\
\tfi

rustavailable:
\t@if [ -d /home ]; then echo "unexpected /home mount in sandbox" >&2; exit 1; fi
\t@if ! command -v "$(BINDGEN)" >/dev/null 2>&1; then \\
\t  echo "Rust bindings generator '$(BINDGEN)' could not be found." >&2; exit 1; \\
\tfi
\t@if ! "$(RUSTC)" --version >/dev/null 2>&1; then \\
\t  echo "Rust compiler '$(RUSTC)' failed." >&2; exit 1; \\
\tfi
\t@if ! "$(BINDGEN)" --version >/dev/null 2>&1; then \\
\t  echo "Rust bindings generator '$(BINDGEN)' failed." >&2; exit 1; \\
\tfi
\t@if [ ! -f "$(RUST_LIB_SRC)/core/src/lib.rs" ]; then \\
\t  echo "Source code for core could not be found at '$(RUST_LIB_SRC)/core/src/lib.rs'." >&2; exit 1; \\
\tfi
\t@echo "Rust is available!"

vmlinux:
\t@mkdir -p $(O)/include/config
\t@printf '7.2.0-pico4\\n' > $(O)/include/config/kernel.release
\t@printf 'int frico_vmlinux_stub(void) {{ return 0; }}\\n' | $(CLANG) --target={clang_target} -c -x c - -o $(O)/vmlinux

Image:
\t@mkdir -p $(O)/arch/arm64/boot
\t@if [ "$(SKIP_TARGET)" != "Image" ]; then \\
\t  python3 -c 'import pathlib, struct; hdr = struct.pack("<IIQQQQQQII", 0x91005a4d, 0x14000000, 0, 0x100000, {image_flags}, 0, 0, 0, 0x644d5241, 0); pathlib.Path("$(O)/arch/arm64/boot/Image").write_bytes(hdr + b"Linux version 7.2.0-pico4 (mit-fixture)\\x00")'; \\
\tfi

Image.gz: Image
\t@if [ "$(SKIP_TARGET)" != "Image.gz" ] && [ -f $(O)/arch/arm64/boot/Image ]; then \\
\t  python3 -c 'import gzip, pathlib; pathlib.Path("$(O)/arch/arm64/boot/Image.gz").write_bytes(gzip.compress(pathlib.Path("$(O)/arch/arm64/boot/Image").read_bytes()))'; \\
\tfi

qcom/sm8250-pico4-phoenix.dtb:
\t@mkdir -p $(O)/arch/arm64/boot/dts/qcom
\t@if [ "$(SKIP_TARGET)" != "dtb" ]; then \\
\t  dtc -I dts -O dtb -q -o $(O)/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dtb arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts; \\
\tfi

drivers/block/rnull/rnull_mod.ko:
\t@mkdir -p $(O)/drivers/block/rnull $(O)/include/config
\t@printf '7.2.0-pico4\\n' > $(O)/include/config/kernel.release
\t@printf '__attribute__((section(".modinfo"),used)) static const char _m1[] = "license=GPL";\\n__attribute__((section(".modinfo"),used)) static const char _m2[] = "vermagic=7.2.0-pico4 SMP preempt mod_unload aarch64";\\nint rnull_fixture_sym(void) {{ return 0; }}\\n' | $(CLANG) --target={clang_target} -c -x c - -o $(O)/drivers/block/rnull/rnull_mod.ko
\t@python3 -c 'from pathlib import Path; p = Path("$(O)/drivers/block/rnull/rnull_mod.ko"); p.write_bytes(p.read_bytes() + b"~Module signature appended~\\n")'

modules:
\t@mkdir -p $(O)/drivers/misc
\t@printf 'drivers/misc/frico_fixture_mod.o\\n' > $(O)/modules.order
\t@if [ "$(SKIP_TARGET)" != "ko" ]; then \\
\t  printf 'int frico_fixture_sym(void) {{ return 0; }}\\n' | $(CLANG) --target={clang_target} -c -x c - -o $(O)/drivers/misc/frico_fixture_mod.ko; \\
\tfi
""",
        encoding="utf-8",
    )


class TestKbuildRecipeAndVerification(unittest.TestCase):
    def test_parse_arm64_image_header_valid_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-img-") as tmpdir:
            tmp = Path(tmpdir)
            img = tmp / "Image"
            hdr = struct.pack(
                "<IIQQQQQQII",
                0x91005A4D,
                0x14000000,
                0,
                0x8E90000,
                0xA,
                0,
                0,
                0,
                ARM64_IMAGE_MAGIC,
                0,
            )
            banner = b"Linux version 7.2.0-pico4 (frico@pico4) (clang version 23.1.7, LLD 23.1.7)\x00"
            img.write_bytes(hdr + banner)

            info = parse_arm64_image_header(img)
            self.assertEqual(info["magic"], "0x644d5241")
            self.assertEqual(info["endianness"], "little-endian")
            self.assertEqual(info["page_size"], "4K")
            self.assertEqual(info["image_size_bytes"], 0x8E90000)
            parsed_banner = info["banner"]
            self.assertIsNotNone(parsed_banner)
            assert parsed_banner is not None
            self.assertIn("7.2.0-pico4", parsed_banner)

            bad = tmp / "BadImage"
            bad.write_bytes(b"\x00" * 64)
            with self.assertRaises(KbuildError):
                parse_arm64_image_header(bad)

            short = tmp / "ShortImage"
            short.write_bytes(b"short")
            with self.assertRaises(KbuildError):
                parse_arm64_image_header(short)

    def test_verify_config_fragment_applied_detects_dropped_and_re_enabled(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-frag-") as tmpdir:
            tmp = Path(tmpdir)
            resolved = tmp / ".config"
            resolved.write_text(
                "# Linux/arm64 7.2.0 Kernel Configuration\n"
                "CONFIG_PINCTRL_SM8250=y\n"
                "CONFIG_ATH11K=m\n"
                "CONFIG_VIDEO_QCOM_IRIS=y\n"
                "# CONFIG_RDS is not set\n",
                encoding="utf-8",
            )
            frag = tmp / "req.fragment"
            frag.write_text(
                "CONFIG_PINCTRL_SM8250=y\n"
                "CONFIG_ATH11K=y\n"
                "CONFIG_VIDEO_QCOM_VENUS=y\n"
                "# CONFIG_VIDEO_QCOM_IRIS is not set\n"
                "# CONFIG_RDS is not set\n",
                encoding="utf-8",
            )
            mismatches = verify_config_fragment_applied(resolved, [frag])
            by_sym = {m["symbol"]: m for m in mismatches}
            self.assertEqual(
                set(by_sym.keys()),
                {"CONFIG_ATH11K", "CONFIG_VIDEO_QCOM_VENUS", "CONFIG_VIDEO_QCOM_IRIS"},
            )
            self.assertEqual(
                by_sym["CONFIG_VIDEO_QCOM_IRIS"]["reason"],
                "still-enabled-after-olddefconfig",
            )
            self.assertEqual(by_sym["CONFIG_VIDEO_QCOM_VENUS"]["actual"], "<absent>")

            frag_ok = tmp / "ok.fragment"
            frag_ok.write_text(
                "CONFIG_PINCTRL_SM8250=y\n# CONFIG_RDS is not set\n", encoding="utf-8"
            )
            self.assertEqual(verify_config_fragment_applied(resolved, [frag_ok]), [])

            # Ordered fragments: later override wins over earlier fragment (matching merge_config.sh)
            frag_early = tmp / "early.fragment"
            frag_early.write_text("CONFIG_ATH11K=y\n", encoding="utf-8")
            frag_late = tmp / "late.fragment"
            frag_late.write_text("CONFIG_ATH11K=m\n", encoding="utf-8")
            self.assertEqual(
                verify_config_fragment_applied(resolved, [frag_early, frag_late]), []
            )

    def test_sandbox_command_enforces_no_network_ro_src_and_no_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-sb-") as tmpdir:
            tmp = Path(tmpdir)
            src = tmp / "src"
            bld = tmp / "build"
            src.mkdir()
            bld.mkdir()

            cmd = build_sandbox_command(src, bld, ["/usr/bin/make", "olddefconfig"])
            self.assertIn("--unshare-all", cmd)
            self.assertIn("--clearenv", cmd)
            ro_pairs = [
                (cmd[i + 1], cmd[i + 2])
                for i in range(len(cmd) - 2)
                if cmd[i] == "--ro-bind"
            ]
            rw_pairs = [
                (cmd[i + 1], cmd[i + 2])
                for i in range(len(cmd) - 2)
                if cmd[i] == "--bind"
            ]
            self.assertIn(("/usr", "/usr"), ro_pairs)
            self.assertIn((str(src.resolve()), "/src"), ro_pairs)
            self.assertEqual(rw_pairs, [(str(bld.resolve()), "/build")])
            for host_p, sb_p in ro_pairs + rw_pairs:
                self.assertNotEqual(host_p, "/home")
                self.assertFalse(sb_p.startswith("/home"))

    def test_rejects_build_dir_overlap_nonempty_and_symlink_aliases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-safe-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "linux"
            _write_mit_kbuild_fixture(tree)

            # 1. build_dir == kernel_tree
            with self.assertRaisesRegex(KbuildError, "empty|overlap|contain|equal"):
                plan_kernel_build(kernel_tree=tree, build_dir=tree)

            # 2. build_dir inside kernel_tree
            with self.assertRaisesRegex(KbuildError, "lie inside|overlap|contain"):
                plan_kernel_build(kernel_tree=tree, build_dir=tree / "out-inside")

            # 3. build_dir is parent of kernel_tree
            with self.assertRaisesRegex(KbuildError, "empty|contain"):
                plan_kernel_build(kernel_tree=tree, build_dir=tmp)

            # 4. build_dir is an existing non-empty directory outside tree
            nonempty = tmp / "nonempty"
            nonempty.mkdir()
            (nonempty / ".config").write_text("CONFIG_OLD=y\n", encoding="utf-8")
            with self.assertRaisesRegex(KbuildError, "empty"):
                plan_kernel_build(kernel_tree=tree, build_dir=nonempty)

            # 5. build_dir is a symlink alias pointing to an empty directory
            real_empty = tmp / "real-empty"
            real_empty.mkdir()
            sym_build = tmp / "sym-build"
            sym_build.symlink_to(real_empty)
            with self.assertRaisesRegex(KbuildError, "symlink"):
                plan_kernel_build(kernel_tree=tree, build_dir=sym_build)

            # 6. build_dir traverses a symlink ancestor (including via uncollapsed ..)
            with self.assertRaisesRegex(KbuildError, "symlink"):
                plan_kernel_build(kernel_tree=tree, build_dir=sym_build / "nested")
            with self.assertRaisesRegex(KbuildError, "symlink"):
                plan_kernel_build(
                    kernel_tree=tree, build_dir=Path(f"{sym_build}/../fresh-out")
                )

            # 7. build_dir contains an external fragment
            frag_dir = tmp / "frags"
            frag_dir.mkdir()
            ext_frag = frag_dir / "custom.fragment"
            ext_frag.write_text("CONFIG_PINCTRL_SM8250=y\n", encoding="utf-8")
            with self.assertRaisesRegex(KbuildError, "empty|contain"):
                plan_kernel_build(
                    kernel_tree=tree, build_dir=frag_dir, fragments=[ext_frag]
                )

            # 8. reject flag/variable injection in --target
            with self.assertRaisesRegex(KbuildError, "Invalid Kbuild target"):
                plan_kernel_build(
                    kernel_tree=tree, build_dir=tmp / "ok-out", targets=["O=/tmp/x"]
                )
            with self.assertRaisesRegex(KbuildError, "Invalid Kbuild target"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "ok-out2",
                    targets=["-f/etc/passwd"],
                )

    def test_default_build_rejects_missing_community_pico4_config(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-nocfg-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "linux-no-pico4"
            _write_mit_kbuild_fixture(tree, include_pico4_config=False)
            out_dir = tmp / "fresh-build"

            with self.assertRaisesRegex(KbuildError, "pico4.config"):
                plan_kernel_build(kernel_tree=tree, build_dir=out_dir)

    def test_plan_kernel_build_and_cli_dry_run_with_spaced_fragment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-plan-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "linux"
            _write_mit_kbuild_fixture(tree)
            spaced_frag = tmp / "frico addon.config"
            spaced_frag.write_text("CONFIG_FRICO_ADDON=y\n", encoding="utf-8")
            bld = tmp / "fresh-build"

            plan = plan_kernel_build(
                kernel_tree=tree,
                build_dir=bld,
                fragments=[tree / "arch/arm64/configs/pico4.config", spaced_frag],
                jobs=4,
            )
            # Fixed sandbox paths must never leak spaces into the sh script
            self.assertIn("/frico-inputs/base.config", plan.sandbox_config_cmd)
            self.assertIn("/frico-inputs/frag-00.config", plan.sandbox_config_cmd)
            self.assertIn("/frico-inputs/frag-01.config", plan.sandbox_config_cmd)
            self.assertNotIn(
                "frico addon.config",
                plan.sandbox_config_cmd[plan.sandbox_config_cmd.index("-ceu") + 1],
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "build-kernel",
                        "--kernel-tree",
                        str(tree),
                        "--build-dir",
                        str(bld),
                        "--dry-run",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["dry_run"])
            self.assertEqual(
                out["plan"]["tested_upstream_reference"]["commit"],
                "dc26a086d9744a3fbc6f0adedd0927ea4422a67f",
            )

            err = io.StringIO()
            with redirect_stderr(err):
                rc_err = cli_main(
                    [
                        "build-kernel",
                        "--kernel-tree",
                        "/nonexistent/kernel-tree",
                        "--build-dir",
                        str(bld),
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc_err, 2)
            self.assertIn("error:", err.getvalue())

    @unittest.skipUnless(HAS_SANDBOX_TOOLS, "bwrap, make, dtc, clang, python3 required")
    def test_real_bwrap_make_runner_normal_execution_with_spaced_fragment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-exec-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "mit-kbuild-tree"
            _write_mit_kbuild_fixture(tree)
            spaced_frag = tmp / "frico addon.config"
            spaced_frag.write_text("CONFIG_FRICO_ADDON=y\n", encoding="utf-8")
            bld = tmp / "out-build"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "build-kernel",
                        "--kernel-tree",
                        str(tree),
                        "--build-dir",
                        str(bld),
                        "--fragment",
                        str(tree / "arch/arm64/configs/pico4.config"),
                        "--fragment",
                        str(spaced_frag),
                        "--jobs",
                        "2",
                        "--rustavailable",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            self.assertFalse(res["dry_run"])
            self.assertEqual(res["kconfig_fragment_mismatches"], [])
            self.assertFalse(res["rustavailable"]["available"])
            self.assertTrue(res["rustavailable"]["missing_bindgen"])
            self.assertEqual(res["artifacts"]["image"]["endianness"], "little-endian")
            self.assertEqual(res["artifacts"]["image"]["page_size"], "4K")
            self.assertEqual(
                res["artifacts"]["image_gz"]["decompressed_header"]["magic"],
                "0x644d5241",
            )
            self.assertEqual(
                res["artifacts"]["dtb"]["board_audit"]["overall_status"],
                "board-artifacts-aligned-pending-hardware-gates",
            )
            self.assertEqual(res["artifacts"]["modules"]["verified_ko_count"], 1)
            # Confirm private 0700 permissions on created output directory
            self.assertEqual(stat.S_IMODE(bld.stat().st_mode), 0o700)
            # Confirm spaced fragment option actually landed in resolved .config
            self.assertIn(
                "CONFIG_FRICO_ADDON=y", (bld / ".config").read_text(encoding="utf-8")
            )

            # Confirm re-running against the now non-empty build_dir is refused
            with self.assertRaisesRegex(KbuildError, "empty"):
                plan_kernel_build(kernel_tree=tree, build_dir=bld, jobs=2)

            # Confirm pre-existing empty build_dir with loose 0755 permissions is tightened to 0700
            pre_empty = tmp / "pre-empty-755"
            pre_empty.mkdir()
            os.chmod(pre_empty, 0o755)
            plan_pre = plan_kernel_build(
                kernel_tree=tree,
                build_dir=pre_empty,
                targets=["qcom/sm8250-pico4-phoenix.dtb"],
                jobs=2,
            )
            res_pre = run_kernel_build(plan_pre)
            self.assertEqual(stat.S_IMODE(pre_empty.stat().st_mode), 0o700)
            self.assertEqual(
                res_pre["artifacts"]["dtb"]["board_audit"]["overall_status"],
                "board-artifacts-aligned-pending-hardware-gates",
            )

    @unittest.skipUnless(HAS_SANDBOX_TOOLS, "bwrap, make, dtc, clang, python3 required")
    def test_real_bwrap_make_runner_refuses_missing_outputs_bad_image_and_board_mismatch(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-neg-") as tmpdir:
            tmp = Path(tmpdir)

            # Case A: make returns 0 but omits requested Image.gz
            t_miss_gz = tmp / "tree-miss-gz"
            _write_mit_kbuild_fixture(t_miss_gz, skip_target="Image.gz")
            plan_a = plan_kernel_build(
                kernel_tree=t_miss_gz, build_dir=tmp / "bld-a", jobs=2
            )
            with self.assertRaisesRegex(KbuildError, "missing after make"):
                run_kernel_build(plan_a)

            # Case B: make returns 0 but omits .ko listed in modules.order
            t_miss_ko = tmp / "tree-miss-ko"
            _write_mit_kbuild_fixture(t_miss_ko, skip_target="ko")
            plan_b = plan_kernel_build(
                kernel_tree=t_miss_ko, build_dir=tmp / "bld-b", jobs=2
            )
            with self.assertRaisesRegex(KbuildError, "ELF artifact missing"):
                run_kernel_build(plan_b)

            # Case C: Image has wrong endianness / 64K pages (flags=0x7)
            t_bad_img = tmp / "tree-bad-img"
            _write_mit_kbuild_fixture(t_bad_img, image_flags=0x7)
            plan_c = plan_kernel_build(
                kernel_tree=t_bad_img, build_dir=tmp / "bld-c", jobs=2
            )
            with self.assertRaisesRegex(KbuildError, "little-endian"):
                run_kernel_build(plan_c)

            # Case D: DTB fails board compatibility postcondition (wrong msm-id)
            t_bad_dtb = tmp / "tree-bad-dtb"
            _write_mit_kbuild_fixture(t_bad_dtb, bad_dtb_id=True)
            plan_d = plan_kernel_build(
                kernel_tree=t_bad_dtb, build_dir=tmp / "bld-d", jobs=2
            )
            with self.assertRaisesRegex(
                KbuildError, "Board compatibility postcondition failed"
            ):
                run_kernel_build(plan_d)

            # Case E: .ko built for wrong CPU architecture (x86_64 instead of AArch64)
            t_bad_ko = tmp / "tree-bad-ko"
            _write_mit_kbuild_fixture(t_bad_ko, bad_ko_arch=True)
            plan_e = plan_kernel_build(
                kernel_tree=t_bad_ko, build_dir=tmp / "bld-e", jobs=2
            )
            with self.assertRaisesRegex(KbuildError, "EM_AARCH64"):
                run_kernel_build(plan_e)

    def test_opt_in_rust_toolchain_plan_confinement_and_negative_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-rust-plan-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "linux"
            _write_mit_kbuild_fixture(tree)
            tc, bg = _write_mit_rust_toolchain_fixture(tmp)
            rust_frag = BOARD_CONFIGS / "pico4-rust-kernel.fragment"
            pico4_frag = tree / "arch/arm64/configs/pico4.config"

            # 1. Positive dry-run plan with spaced Rust sysroot + bindgen paths
            plan = plan_kernel_build(
                kernel_tree=tree,
                build_dir=tmp / "rust-out",
                fragments=[pico4_frag, rust_frag],
                targets=["vmlinux", "drivers/block/rnull/rnull_mod.ko"],
                rust_toolchain_dir=tc,
                bindgen_bin=bg,
                jobs=2,
            )
            self.assertTrue(plan.rust_requested)
            pdict = plan.to_dict()
            self.assertTrue(pdict["rust_toolchain_configured"])
            self.assertEqual(
                pdict["sandbox_toolchain_binds"],
                {
                    SANDBOX_RUST_BIN: str(tc / "bin"),
                    SANDBOX_RUST_LIB: str(tc / "lib"),
                    SANDBOX_BINDGEN: str(bg),
                },
            )
            for cmd in (
                plan.sandbox_rustavailable_cmd,
                plan.sandbox_config_cmd,
                plan.sandbox_build_cmd,
            ):
                self.assertIn(SANDBOX_RUST_BIN, cmd)
                self.assertIn(SANDBOX_RUST_LIB, cmd)
                self.assertIn(SANDBOX_BINDGEN, cmd)
                self.assertIn(f"RUSTC={SANDBOX_RUSTC}", cmd)
                self.assertIn(f"RUST_LIB_SRC={SANDBOX_RUST_LIB_SRC}", cmd)
                self.assertIn(f"BINDGEN={SANDBOX_BINDGEN}", cmd)
                self.assertIn("--unshare-all", cmd)
                self.assertIn("--clearenv", cmd)
                self.assertIn("LIBCLANG_PATH", cmd)
                self.assertNotIn("/home", cmd)
            # Zero shell interpolation of spaced host paths
            cfg_script_arg = plan.sandbox_config_cmd[
                plan.sandbox_config_cmd.index("-ceu") + 1
            ]
            self.assertNotIn("rust tc 1.99", cfg_script_arg)
            self.assertNotIn("tools bin", cfg_script_arg)

            # 2. Reject half-specified Rust options
            with self.assertRaisesRegex(
                KbuildError, "both --rust-toolchain-dir and --bindgen"
            ):
                plan_kernel_build(
                    kernel_tree=tree, build_dir=tmp / "o1", rust_toolchain_dir=tc
                )
            with self.assertRaisesRegex(
                KbuildError, "both --rust-toolchain-dir and --bindgen"
            ):
                plan_kernel_build(
                    kernel_tree=tree, build_dir=tmp / "o2", bindgen_bin=bg
                )

            # 3. Reject CONFIG_RUST=y fragment without opt-in toolchain + bindgen
            with self.assertRaisesRegex(KbuildError, "CONFIG_RUST=y"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o3",
                    fragments=[pico4_frag, rust_frag],
                )

            # 4. Reject incompatible CONFIG_LTO_CLANG_THIN=y + CONFIG_RUST=y combo
            bad_lto = tmp / "bad-lto.fragment"
            bad_lto.write_text(
                "CONFIG_RUST=y\nCONFIG_LTO_CLANG_THIN=y\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(KbuildError, "Unsupported Kconfig combination"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o4",
                    fragments=[pico4_frag, bad_lto],
                    rust_toolchain_dir=tc,
                    bindgen_bin=bg,
                )

            # 5. Reject missing rust-src
            tc_nosrc, bg2 = _write_mit_rust_toolchain_fixture(
                tmp / "nosrc", include_rust_src=False
            )
            with self.assertRaisesRegex(KbuildError, "rust-src"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o5",
                    rust_toolchain_dir=tc_nosrc,
                    bindgen_bin=bg2,
                )

            # 6. Reject broad home/system dir or sensitive .ssh dir as rust_toolchain_dir
            with self.assertRaisesRegex(KbuildError, "Refusing broad"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o6",
                    rust_toolchain_dir=Path.home(),
                    bindgen_bin=bg,
                )
            tc_ssh, bg3 = _write_mit_rust_toolchain_fixture(tmp / "withssh")
            (tc_ssh / ".ssh").mkdir()
            with self.assertRaisesRegex(KbuildError, "sensitive"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o7",
                    rust_toolchain_dir=tc_ssh,
                    bindgen_bin=bg3,
                )

            # 7. Reject symlinked bindgen, directory bindgen, or non-executable bindgen
            bg_sym = tmp / "bindgen-link"
            os.symlink(bg, bg_sym)
            with self.assertRaisesRegex(KbuildError, "symlink"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o8",
                    rust_toolchain_dir=tc,
                    bindgen_bin=bg_sym,
                )
            with self.assertRaisesRegex(KbuildError, "regular executable file"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o9",
                    rust_toolchain_dir=tc,
                    bindgen_bin=bg.parent,
                )
            bg_noexec = tmp / "bindgen-noexec"
            bg_noexec.write_text("#!/usr/bin/sh\n", encoding="utf-8")
            os.chmod(bg_noexec, 0o644)
            with self.assertRaisesRegex(KbuildError, "not executable"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o10",
                    rust_toolchain_dir=tc,
                    bindgen_bin=bg_noexec,
                )

            # 8. Reject unsafe overlaps (bindgen inside rust_toolchain_dir, build_dir overlapping tc)
            bg_in_tc = tc / "bin" / "bindgen-inside"
            bg_in_tc.write_text("#!/usr/bin/sh\n", encoding="utf-8")
            os.chmod(bg_in_tc, 0o755)
            with self.assertRaisesRegex(KbuildError, "overlap"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o11",
                    rust_toolchain_dir=tc,
                    bindgen_bin=bg_in_tc,
                )
            with self.assertRaisesRegex(KbuildError, "overlap|contain"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tc / "sub-build",
                    rust_toolchain_dir=tc,
                    bindgen_bin=bg,
                )

            # 9. Reject --llvm-dir outside /usr
            fake_llvm = tmp / "fake-llvm"
            (fake_llvm / "bin").mkdir(parents=True)
            (fake_llvm / "lib").mkdir(parents=True)
            with self.assertRaisesRegex(KbuildError, "outside read-only system /usr"):
                plan_kernel_build(
                    kernel_tree=tree,
                    build_dir=tmp / "o12",
                    rust_toolchain_dir=tc,
                    bindgen_bin=bg,
                    llvm_dir=fake_llvm,
                )

            # 10. Reject unsafe sandbox destination or env var in build_sandbox_command
            with self.assertRaisesRegex(
                KbuildError, "unexpected sandbox bind destination"
            ):
                build_sandbox_command(
                    tree,
                    tmp / "o13",
                    ["/usr/bin/true"],
                    ro_extra_binds={"/etc/passwd": bg},
                )
            with self.assertRaisesRegex(
                KbuildError, "unsupported sandbox environment variable"
            ):
                build_sandbox_command(
                    tree,
                    tmp / "o14",
                    ["/usr/bin/true"],
                    extra_env={"LD_PRELOAD": "/usr/lib/x.so"},
                )

    def test_rust_plan_uses_base_config_and_ordered_fragment_overrides(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-rust-order-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "linux"
            _write_mit_kbuild_fixture(tree)
            base = tmp / "base.config"
            base.write_text(
                "CONFIG_RUST=y\nCONFIG_LTO_CLANG_THIN=y\n", encoding="utf-8"
            )
            pico4 = tree / "arch/arm64/configs/pico4.config"
            disable_lto = tmp / "disable-lto.config"
            disable_lto.write_text(
                "# CONFIG_LTO_CLANG_THIN is not set\n", encoding="utf-8"
            )
            disable_rust = tmp / "disable-rust.config"
            disable_rust.write_text("# CONFIG_RUST is not set\n", encoding="utf-8")
            enable_rust = tmp / "enable-rust.config"
            enable_rust.write_text("CONFIG_RUST=y\n", encoding="utf-8")
            tc, bg = _write_mit_rust_toolchain_fixture(tmp)
            options: _RustOrderOptions = {
                "kernel_tree": tree,
                "build_dir": tmp / "build",
                "base_defconfig": base,
            }
            toolchain: _RustToolchainOptions = {
                "rust_toolchain_dir": tc,
                "bindgen_bin": bg,
            }

            with self.assertRaisesRegex(
                KbuildError, "CONFIG_RUST=y.*requires explicit"
            ):
                plan_kernel_build(**options, fragments=[pico4])
            with self.assertRaisesRegex(
                KbuildError, "CONFIG_LTO_CLANG_THIN=y alongside CONFIG_RUST=y"
            ):
                plan_kernel_build(**options, **toolchain, fragments=[pico4])

            plan = plan_kernel_build(
                **options, **toolchain, fragments=[pico4, disable_lto]
            )
            self.assertTrue(plan.rust_requested)
            plan = plan_kernel_build(
                **options, fragments=[pico4, enable_rust, disable_rust]
            )
            self.assertFalse(plan.rust_requested)
            with self.assertRaisesRegex(
                KbuildError, "CONFIG_RUST=y.*requires explicit"
            ):
                plan_kernel_build(
                    **options, fragments=[pico4, disable_rust, enable_rust]
                )

    def test_llvm_prefix_used_for_all_kbuild_steps_and_requires_full_toolset(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-llvm-plan-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "linux"
            _write_mit_kbuild_fixture(tree)
            fake_usr = tmp / "usr"
            llvm = fake_usr / "lib/llvm21"
            bin_dir = llvm / "bin"
            lib_dir = llvm / "lib"
            bin_dir.mkdir(parents=True)
            lib_dir.mkdir()
            for name in (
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
            ):
                tool = bin_dir / name
                tool.touch(mode=0o700)
            (lib_dir / "libclang.so.21").touch()
            options: _LlvmPlanOptions = {
                "kernel_tree": tree,
                "build_dir": tmp / "build",
            }

            # Exercise validation against a test-owned system tree without executing its files.
            with patch.object(kbuild, "_SYSTEM_USR_ROOT", fake_usr):
                selected = plan_kernel_build(**options, llvm_dir=llvm)
                default = plan_kernel_build(**options)
                (bin_dir / "llvm-strip").unlink()
                with self.assertRaisesRegex(
                    KbuildError, "incomplete LLVM bin/ toolset.*llvm-strip"
                ):
                    plan_kernel_build(**options, llvm_dir=llvm)

            for plan, llvm_var, expected_env in (
                (
                    selected,
                    f"LLVM={bin_dir}/",
                    {
                        "PATH": f"{bin_dir}:/usr/bin",
                        "CLANG_PATH": str(bin_dir / "clang"),
                        "LIBCLANG_PATH": str(lib_dir),
                    },
                ),
                (default, "LLVM=1", {"PATH": "/usr/bin"}),
            ):
                self.assertEqual(plan.to_dict()["llvm_make_var"], llvm_var)
                for cmd in (
                    plan.sandbox_rustavailable_cmd,
                    plan.sandbox_config_cmd,
                    plan.sandbox_build_cmd,
                ):
                    self.assertEqual(
                        [arg for arg in cmd if arg.startswith("LLVM=")], [llvm_var]
                    )
                    env = {
                        cmd[i + 1]: cmd[i + 2]
                        for i, arg in enumerate(cmd)
                        if arg == "--setenv"
                    }
                    self.assertEqual(
                        env, {"HOME": "/tmp", "LC_ALL": "C", **expected_env}
                    )

    @unittest.skipUnless(HAS_SANDBOX_TOOLS, "bwrap, make, dtc, clang, python3 required")
    def test_real_bwrap_opt_in_rust_kbuild_positive_and_fail_closed_negatives(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-rust-exec-") as tmpdir:
            tmp = Path(tmpdir)
            tree = tmp / "mit-rust-kbuild"
            _write_mit_kbuild_fixture(tree)
            tc, bg = _write_mit_rust_toolchain_fixture(tmp)
            pico4_frag = tree / "arch/arm64/configs/pico4.config"
            rust_frag = BOARD_CONFIGS / "pico4-rust-kernel.fragment"
            rnull_frag = tmp / "rnull.fragment"
            rnull_frag.write_text("CONFIG_BLK_DEV_RUST_NULL=m\n", encoding="utf-8")
            bld = tmp / "rust-out"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "build-kernel",
                        "--kernel-tree",
                        str(tree),
                        "--build-dir",
                        str(bld),
                        "--fragment",
                        str(pico4_frag),
                        "--fragment",
                        str(rust_frag),
                        "--fragment",
                        str(rnull_frag),
                        "--rust-toolchain-dir",
                        str(tc),
                        "--bindgen",
                        str(bg),
                        "--target",
                        "vmlinux",
                        "--target",
                        "drivers/block/rnull/rnull_mod.ko",
                        "--jobs",
                        "2",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            self.assertTrue(res["rustavailable"]["available"])
            self.assertEqual(res["kconfig_fragment_mismatches"], [])
            self.assertEqual(res["artifacts"]["kernel_release"], "7.2.0-pico4")
            self.assertEqual(res["artifacts"]["resolved_config"]["config_rust"], "y")
            self.assertEqual(res["artifacts"]["rust_readiness"]["blockers"], [])
            self.assertEqual(
                res["artifacts"]["rust_readiness"]["config_rustc_version"], 109900
            )
            self.assertEqual(len(res["artifacts"]["verified_ko_modules"]), 1)
            ko_info = res["artifacts"]["verified_ko_modules"][0]
            self.assertEqual(ko_info["machine"], "AArch64")
            self.assertTrue(ko_info["signature_marker_present"])
            self.assertFalse(ko_info["hardware_load_verified"])
            self.assertEqual(ko_info["modinfo"]["license"], "GPL")
            self.assertIn("7.2.0-pico4", ko_info["modinfo"]["vermagic"])
            self.assertEqual(stat.S_IMODE(bld.stat().st_mode), 0o700)

            # Negative 1: rustavailable fails inside sandbox while CONFIG_RUST=y is requested -> fail closed
            tc_bad_bg, bad_bg = _write_mit_rust_toolchain_fixture(
                tmp / "badbg", fail_bindgen=True
            )
            plan_fail_ra = plan_kernel_build(
                kernel_tree=tree,
                build_dir=tmp / "bld-fail-ra",
                fragments=[pico4_frag, rust_frag],
                targets=["drivers/block/rnull/rnull_mod.ko"],
                rust_toolchain_dir=tc_bad_bg,
                bindgen_bin=bad_bg,
                jobs=2,
            )
            with self.assertRaisesRegex(KbuildError, "rustavailable failed"):
                run_kernel_build(plan_fail_ra)

            # Negative 2: olddefconfig drops CONFIG_RUST=y -> fail closed
            t_drop = tmp / "tree-rust-drop"
            _write_mit_kbuild_fixture(t_drop, rust_drop_config=True)
            plan_drop = plan_kernel_build(
                kernel_tree=t_drop,
                build_dir=tmp / "bld-drop",
                fragments=[t_drop / "arch/arm64/configs/pico4.config", rust_frag],
                targets=["drivers/block/rnull/rnull_mod.ko"],
                rust_toolchain_dir=tc,
                bindgen_bin=bg,
                jobs=2,
            )
            with self.assertRaisesRegex(KbuildError, "did not survive olddefconfig"):
                run_kernel_build(plan_drop)

            # Negative 3: CONFIG_RUST=y survives but CONFIG_RUSTC_VERSION stays 0 -> fail closed
            t_zero = tmp / "tree-rust-zero"
            _write_mit_kbuild_fixture(t_zero, rust_zero_version=True)
            plan_zero = plan_kernel_build(
                kernel_tree=t_zero,
                build_dir=tmp / "bld-zero",
                fragments=[t_zero / "arch/arm64/configs/pico4.config", rust_frag],
                targets=["drivers/block/rnull/rnull_mod.ko"],
                rust_toolchain_dir=tc,
                bindgen_bin=bg,
                jobs=2,
            )
            with self.assertRaisesRegex(KbuildError, "CONFIG_RUSTC_VERSION"):
                run_kernel_build(plan_zero, verify_outputs=False)
            self.assertFalse(
                (plan_zero.build_dir / "drivers/block/rnull/rnull_mod.ko").exists()
            )


if __name__ == "__main__":
    unittest.main()
