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
import unittest

from frico_board.cli import main as cli_main
from frico_board.kbuild import (
    ARM64_IMAGE_MAGIC,
    KbuildError,
    build_sandbox_command,
    parse_arm64_image_header,
    plan_kernel_build,
    run_kernel_build,
    verify_config_fragment_applied,
)

BOARD_CONFIGS = Path(__file__).resolve().parent.parent / "configs"
PICO4_DTS_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "pico4_linux72_model.dts"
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


def _write_mit_kbuild_fixture(
    tree: Path,
    *,
    include_pico4_config: bool = True,
    image_flags: int = 0xA,
    skip_target: str = "",
    bad_dtb_id: bool = False,
    bad_ko_arch: bool = False,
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
        dts_text = dts_text.replace("qcom,msm-id = <356 0x20001>;", "qcom,msm-id = <557 0x10000>;")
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
    (tree / "Makefile").write_text(
        f"""# SPDX-License-Identifier: MIT
O ?= .
SKIP_TARGET := {skip_target}

.PHONY: olddefconfig rustavailable Image Image.gz qcom/sm8250-pico4-phoenix.dtb modules

olddefconfig:
\t@test -f $(O)/.config

rustavailable:
\t@echo "Rust bindings generator 'bindgen' could not be found." >&2
\t@exit 1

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

modules:
\t@mkdir -p $(O)/drivers/misc
\t@printf 'drivers/misc/frico_fixture_mod.o\\n' > $(O)/modules.order
\t@if [ "$(SKIP_TARGET)" != "ko" ]; then \\
\t  printf 'int frico_fixture_sym(void) {{ return 0; }}\\n' | clang --target={clang_target} -c -x c - -o $(O)/drivers/misc/frico_fixture_mod.ko; \\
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
            self.assertIn("7.2.0-pico4", info["banner"])

            bad = tmp / "BadImage"
            bad.write_bytes(b"\x00" * 64)
            with self.assertRaises(KbuildError):
                parse_arm64_image_header(bad)

            short = tmp / "ShortImage"
            short.write_bytes(b"short")
            with self.assertRaises(KbuildError):
                parse_arm64_image_header(short)

    def test_verify_config_fragment_applied_detects_dropped_and_re_enabled(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-kbuild-frag-") as tmpdir:
            tmp = Path(tmpdir)
            resolved = tmp / ".config"
            resolved.write_text(
                "\n".join(
                    [
                        "# Linux/arm64 7.2.0 Kernel Configuration",
                        "CONFIG_PINCTRL_SM8250=y",
                        "CONFIG_ATH11K=m",
                        "CONFIG_VIDEO_QCOM_IRIS=y",
                        "# CONFIG_RDS is not set",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            frag = tmp / "req.fragment"
            frag.write_text(
                "\n".join(
                    [
                        "CONFIG_PINCTRL_SM8250=y",
                        "CONFIG_ATH11K=y",
                        "CONFIG_VIDEO_QCOM_VENUS=y",
                        "# CONFIG_VIDEO_QCOM_IRIS is not set",
                        "# CONFIG_RDS is not set",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            mismatches = verify_config_fragment_applied(resolved, [frag])
            by_sym = {m["symbol"]: m for m in mismatches}
            self.assertEqual(
                set(by_sym.keys()),
                {"CONFIG_ATH11K", "CONFIG_VIDEO_QCOM_VENUS", "CONFIG_VIDEO_QCOM_IRIS"},
            )
            self.assertEqual(by_sym["CONFIG_VIDEO_QCOM_IRIS"]["reason"], "still-enabled-after-olddefconfig")
            self.assertEqual(by_sym["CONFIG_VIDEO_QCOM_VENUS"]["actual"], "<absent>")

            frag_ok = tmp / "ok.fragment"
            frag_ok.write_text("CONFIG_PINCTRL_SM8250=y\n# CONFIG_RDS is not set\n", encoding="utf-8")
            self.assertEqual(verify_config_fragment_applied(resolved, [frag_ok]), [])

            # Ordered fragments: later override wins over earlier fragment (matching merge_config.sh)
            frag_early = tmp / "early.fragment"
            frag_early.write_text("CONFIG_ATH11K=y\n", encoding="utf-8")
            frag_late = tmp / "late.fragment"
            frag_late.write_text("CONFIG_ATH11K=m\n", encoding="utf-8")
            self.assertEqual(verify_config_fragment_applied(resolved, [frag_early, frag_late]), [])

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
                (cmd[i + 1], cmd[i + 2]) for i in range(len(cmd) - 2) if cmd[i] == "--ro-bind"
            ]
            rw_pairs = [
                (cmd[i + 1], cmd[i + 2]) for i in range(len(cmd) - 2) if cmd[i] == "--bind"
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
                plan_kernel_build(kernel_tree=tree, build_dir=Path(f"{sym_build}/../fresh-out"))

            # 7. build_dir contains an external fragment
            frag_dir = tmp / "frags"
            frag_dir.mkdir()
            ext_frag = frag_dir / "custom.fragment"
            ext_frag.write_text("CONFIG_PINCTRL_SM8250=y\n", encoding="utf-8")
            with self.assertRaisesRegex(KbuildError, "empty|contain"):
                plan_kernel_build(kernel_tree=tree, build_dir=frag_dir, fragments=[ext_frag])

            # 8. reject flag/variable injection in --target
            with self.assertRaisesRegex(KbuildError, "Invalid Kbuild target"):
                plan_kernel_build(kernel_tree=tree, build_dir=tmp / "ok-out", targets=["O=/tmp/x"])
            with self.assertRaisesRegex(KbuildError, "Invalid Kbuild target"):
                plan_kernel_build(kernel_tree=tree, build_dir=tmp / "ok-out2", targets=["-f/etc/passwd"])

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
            self.assertNotIn("frico addon.config", plan.sandbox_config_cmd[plan.sandbox_config_cmd.index("-ceu") + 1])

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
                res["artifacts"]["image_gz"]["decompressed_header"]["magic"], "0x644d5241"
            )
            self.assertEqual(
                res["artifacts"]["dtb"]["board_audit"]["overall_status"],
                "board-artifacts-aligned-pending-hardware-gates",
            )
            self.assertEqual(res["artifacts"]["modules"]["verified_ko_count"], 1)
            # Confirm private 0700 permissions on created output directory
            self.assertEqual(stat.S_IMODE(bld.stat().st_mode), 0o700)
            # Confirm spaced fragment option actually landed in resolved .config
            self.assertIn("CONFIG_FRICO_ADDON=y", (bld / ".config").read_text(encoding="utf-8"))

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
            plan_a = plan_kernel_build(kernel_tree=t_miss_gz, build_dir=tmp / "bld-a", jobs=2)
            with self.assertRaisesRegex(KbuildError, "missing after make"):
                run_kernel_build(plan_a)

            # Case B: make returns 0 but omits .ko listed in modules.order
            t_miss_ko = tmp / "tree-miss-ko"
            _write_mit_kbuild_fixture(t_miss_ko, skip_target="ko")
            plan_b = plan_kernel_build(kernel_tree=t_miss_ko, build_dir=tmp / "bld-b", jobs=2)
            with self.assertRaisesRegex(KbuildError, "ELF artifact missing"):
                run_kernel_build(plan_b)

            # Case C: Image has wrong endianness / 64K pages (flags=0x7)
            t_bad_img = tmp / "tree-bad-img"
            _write_mit_kbuild_fixture(t_bad_img, image_flags=0x7)
            plan_c = plan_kernel_build(kernel_tree=t_bad_img, build_dir=tmp / "bld-c", jobs=2)
            with self.assertRaisesRegex(KbuildError, "little-endian"):
                run_kernel_build(plan_c)

            # Case D: DTB fails board compatibility postcondition (wrong msm-id)
            t_bad_dtb = tmp / "tree-bad-dtb"
            _write_mit_kbuild_fixture(t_bad_dtb, bad_dtb_id=True)
            plan_d = plan_kernel_build(kernel_tree=t_bad_dtb, build_dir=tmp / "bld-d", jobs=2)
            with self.assertRaisesRegex(KbuildError, "Board compatibility postcondition failed"):
                run_kernel_build(plan_d)

            # Case E: .ko built for wrong CPU architecture (x86_64 instead of AArch64)
            t_bad_ko = tmp / "tree-bad-ko"
            _write_mit_kbuild_fixture(t_bad_ko, bad_ko_arch=True)
            plan_e = plan_kernel_build(kernel_tree=t_bad_ko, build_dir=tmp / "bld-e", jobs=2)
            with self.assertRaisesRegex(KbuildError, "EM_AARCH64"):
                run_kernel_build(plan_e)


if __name__ == "__main__":
    unittest.main()
