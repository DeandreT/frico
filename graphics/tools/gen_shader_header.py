#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# Compile MIT GLSL stereo test shaders to SPIR-V 1.0, validate them with
# spirv-val (when available), and emit a deterministic C11 header so target
# and ARM64 cross-builds need no runtime shader files or compiler.

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def compile_shader(
    src: Path, out_spv: Path, glslang: str, spirv_val: str | None
) -> list[int]:
    subprocess.run(
        [glslang, "-V", "--target-env", "vulkan1.2", "-o", str(out_spv), str(src)],
        check=True,
    )
    if spirv_val:
        subprocess.run(
            [spirv_val, "--target-env", "vulkan1.2", str(out_spv)], check=True
        )
    raw = out_spv.read_bytes()
    if len(raw) == 0 or (len(raw) % 4) != 0:
        raise RuntimeError(f"Invalid SPIR-V byte length for {src}: {len(raw)}")
    words = [int.from_bytes(raw[i : i + 4], "little") for i in range(0, len(raw), 4)]
    if words[0] != 0x07230203:
        raise RuntimeError(f"Unexpected SPIR-V magic in {src}: {words[0]:#x}")
    return words


def format_array(name: str, words: list[int]) -> str:
    lines = [f"static const uint32_t {name}[{len(words)}] = {{"]
    for i in range(0, len(words), 6):
        chunk = ", ".join(f"0x{w:08x}u" for w in words[i : i + 6])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate C header from Frico GLSL stereo shaders."
    )
    parser.add_argument("--vert", required=True, type=Path)
    parser.add_argument("--frag", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--scratch-dir", type=Path, default=None)
    args = parser.parse_args()

    glslang = shutil.which("glslangValidator")
    if not glslang:
        print("error: glslangValidator not found in PATH", file=sys.stderr)
        return 1
    spirv_val = shutil.which("spirv-val")

    tmp_parent = str(args.scratch_dir) if args.scratch_dir else None
    with tempfile.TemporaryDirectory(prefix="frico-spv-", dir=tmp_parent) as td:
        td_path = Path(td)
        vert_words = compile_shader(
            args.vert, td_path / "stereo_eye.vert.spv", glslang, spirv_val
        )
        frag_words = compile_shader(
            args.frag, td_path / "stereo_eye.frag.spv", glslang, spirv_val
        )

    header = "\n".join(
        [
            "/* SPDX-License-Identifier: MIT */",
            "/* Copyright (c) 2026 Deandre Thomas and Frico contributors */",
            "/*",
            " * Generated from graphics/shaders/stereo_eye.vert and stereo_eye.frag",
            " * via graphics/tools/gen_shader_header.py (SPIR-V for Vulkan 1.2).",
            " */",
            "#ifndef FRICO_STEREO_SHADERS_H",
            "#define FRICO_STEREO_SHADERS_H",
            "",
            "#include <stdint.h>",
            "",
            format_array("frico_stereo_eye_vert_spv", vert_words),
            "",
            format_array("frico_stereo_eye_frag_spv", frag_words),
            "",
            "#endif /* FRICO_STEREO_SHADERS_H */",
            "",
        ]
    )
    args.out.write_text(header, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
