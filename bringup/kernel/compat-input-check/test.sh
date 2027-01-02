#!/bin/sh
# SPDX-License-Identifier: MIT
# Offline cross-target layout and patched-source control check for compat-input-gpl.
set -eu

here=$(dirname "$(realpath "$0")")
patches_dir=$(realpath "$here/../compat-input-gpl")
pin=dc26a086d9744a3fbc6f0adedd0927ea4422a67f
source_input=${1:-}
clang_bin=${CLANG_BIN:-/usr/lib/llvm21/bin/clang}

if [ -z "$source_input" ]; then
    echo "usage: sh bringup/kernel/compat-input-check/test.sh <phoenix-source.tar.gz | extracted-linux-tree>" >&2
    exit 2
fi

if [ ! -x "$clang_bin" ]; then
    echo "missing pinned clang at $clang_bin" >&2
    exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

src=$tmp/src
mkdir -p "$src"

extract_one() {
    rel=$1
    expected_sha=$2
    dest=$src/$rel
    mkdir -p "$(dirname "$dest")"
    if [ -d "$source_input" ]; then
        cp -- "$source_input/$rel" "$dest"
    elif [ -f "$source_input" ]; then
        tar -xOzf "$source_input" "linux-$pin/$rel" > "$dest"
    else
        echo "source input not found: $source_input" >&2
        exit 1
    fi
    printf '%s  %s\n' "$expected_sha" "$dest" | sha256sum --check --status || {
        echo "unexpected upstream file hash: $rel" >&2
        exit 1
    }
}

extract_one drivers/input/input-compat.h 118baaa426c6117f2536b961a2b41f33b7331f1eb97d06d27c36d22c27058760
extract_one drivers/input/input-compat.c ffecbc19bbc00127def6a0054c1d9b7f5282d6934d387a6aea2d6df512eeb255
extract_one drivers/input/evdev.c d452e5753d738255453e8e5ed7ace7c9d53b06d0017000aacfe250a56cff5b65
extract_one fs/exec.c 44e4185bf9332d86a2fd6bbe33c22cdd0b5129521499b703058813d2106572c7
extract_one kernel/fork.c 359882ea981b58f5289293e5644f7c0085a8350e4f1937f39dcb94ae1cd0dd1d
extract_one include/uapi/linux/input.h 7223b820de8034c827c3fc817b6740a5c51ca8332480b86d6a0c142730fb239e
extract_one include/uapi/linux/input-event-codes.h 0aa175af6b02a096e7dc172bd31e81d499eba9083777515e8c20aa915ab79dec

# Verify pinned kernel/fork.c does not clear compat_input (preserves fork/clone inheritance).
if grep -q 'compat_input' "$src/kernel/fork.c"; then
    echo "unexpected compat_input mutation in kernel/fork.c" >&2
    exit 1
fi

# Apply segregated GPL-2.0-only patch series strictly at fuzz=0.
for patch_name in \
    0001-input-zero-ff-effect-before-compat-copy.patch \
    0002-input-evdev-propagate-eviocsff-copy-errors.patch \
    0003-input-enable-compat-input-under-64bit-and-reset-on-exec.patch
do
    out=$(patch --batch --forward --fuzz=0 --no-backup-if-mismatch \
        -p1 -d "$src" -i "$patches_dir/$patch_name" 2>&1) || {
        echo "$out" >&2
        exit 1
    }
    case "$out" in
        *offset*|*fuzz*|*OFFSET*|*FUZZ*)
            echo "patch did not apply cleanly at zero fuzz/offset: $patch_name" >&2
            echo "$out" >&2
            exit 1
            ;;
    esac
done

# Stub kernel/uapi includes for freestanding cross-target layout checks.
mkdir -p "$tmp/stub/sys" "$tmp/stub/linux" "$tmp/uapi/linux"
cp -- "$src/include/uapi/linux/input.h" "$tmp/uapi/linux/input.h"
cp -- "$src/include/uapi/linux/input-event-codes.h" "$tmp/uapi/linux/input-event-codes.h"
: > "$tmp/stub/sys/time.h"
: > "$tmp/stub/sys/ioctl.h"
: > "$tmp/stub/sys/types.h"
: > "$tmp/stub/linux/types.h"
: > "$tmp/stub/linux/compiler.h"
: > "$tmp/stub/linux/compat.h"
: > "$tmp/stub/linux/input.h"
: > "$tmp/stub/linux/sched.h"
: > "$tmp/stub/linux/export.h"
: > "$tmp/stub/linux/sprintf.h"
: > "$tmp/stub/linux/uaccess.h"

# 1. Cross-target UAPI & patched kernel struct layout checks.
"$clang_bin" --target=i386-linux-gnu -ffreestanding -std=gnu11 -Wall -Wextra -Werror \
    -fsyntax-only -DCHECK_UAPI_I386_TIME32 \
    -I"$tmp/stub" -I"$tmp" "$here/layout_check.c"

"$clang_bin" --target=i386-linux-gnu -ffreestanding -std=gnu11 -Wall -Wextra -Werror \
    -fsyntax-only -D__USE_TIME_BITS64 -DCHECK_UAPI_I386_TIME64 \
    -I"$tmp/stub" -I"$tmp" "$here/layout_check.c"

"$clang_bin" --target=aarch64-linux-gnu -ffreestanding -std=gnu11 -Wall -Wextra -Werror \
    -fsyntax-only -DCHECK_UAPI_AARCH64 \
    -I"$tmp/stub" -I"$tmp" "$here/layout_check.c"

"$clang_bin" --target=aarch64-linux-gnu -ffreestanding -std=gnu11 -Wall -Wextra -Werror \
    -fsyntax-only -DCHECK_KERNEL_COMPAT_NO_CONFIG_COMPAT \
    -I"$tmp/stub" -I"$tmp" -I"$src" "$here/layout_check.c"

# 2. Compile and execute patched input-compat.c + evdev bitmask/ioctl/EVIOCSFF + exec reset excerpts.
cp -- "$src/drivers/input/input-compat.h" "$tmp/input-compat.h"
cp -- "$src/drivers/input/input-compat.c" "$tmp/patched_input_compat.c"

python3 -IB - "$src" "$tmp" <<'PY'
from pathlib import Path
import sys

src = Path(sys.argv[1])
tmp = Path(sys.argv[2])

evdev = (src / "drivers/input/evdev.c").read_text(encoding="utf-8")
lines = evdev.splitlines()

# Extract patched bits_to_user / bits_from_user block verbatim.
start = lines.index("#if defined(CONFIG_COMPAT) || defined(CONFIG_64BIT)")
end = lines.index("#endif /* CONFIG_COMPAT || CONFIG_64BIT */", start)
bits_block = "\n".join(lines[start : end + 1])

# Extract patched EVIOCSFF copy error propagation verbatim.
ff_start = next(i for i, l in enumerate(lines) if "case EVIOC_MASK_SIZE(EVIOCSFF):" in l)
ff_lines = lines[ff_start + 1 : ff_start + 4]
assert ff_lines == [
    "\t\terror = input_ff_effect_from_user(p, size, &effect);",
    "\t\tif (error)",
    "\t\t\treturn error;",
], f"unexpected patched EVIOCSFF lines: {ff_lines!r}"

# Extract patched evdev_ioctl body verbatim.
io_start = next(i for i, l in enumerate(lines) if l.startswith("static long evdev_ioctl("))
io_body = lines[io_start : io_start + 5]
assert any("current->compat_input" in l for l in io_body), f"missing compat_input in evdev_ioctl: {io_body!r}"

helpers = f"""
{bits_block}

static int evdev_eviocsff_copy_only(const void __user *p, size_t size, struct ff_effect *out)
{{
\tstruct ff_effect effect;
\tint error;
\tmemcpy(&effect, out, sizeof(effect));
{chr(10).join(ff_lines)}
\tmemcpy(out, &effect, sizeof(effect));
\treturn 0;
}}

struct file;

static long evdev_ioctl_handler(struct file *file, unsigned int cmd, void __user *p, int compat_mode)
{{
\t(void)file; (void)cmd; (void)p;
\treturn compat_mode;
}}

{chr(10).join(io_body)}

static int evdev_ioctl_compat_arg(void)
{{
\treturn (int)evdev_ioctl(NULL, 0, 0);
}}
"""
(tmp / "patched_evdev_helpers.c").write_text(helpers, encoding="utf-8")

# Extract patched exec reset line and verify ordering strictly after point_of_no_return.
exec_c = (src / "fs/exec.c").read_text(encoding="utf-8")
exec_lines = exec_c.splitlines()
pnr_i = next(i for i, l in enumerate(exec_lines) if "bprm->point_of_no_return = true;" in l)
rst_i = next(i for i, l in enumerate(exec_lines) if l.strip() == "me->compat_input = false;")
assert pnr_i < rst_i, "exec reset must occur after point_of_no_return"
(tmp / "patched_exec_reset.inc").write_text(exec_lines[rst_i] + "\n", encoding="utf-8")
PY

"$clang_bin" -std=gnu11 -Wall -Wextra -Wno-sign-compare -Werror \
    -I"$here" -I"$tmp/stub" -I"$tmp" \
    "$here/behavior_test.c" -o "$tmp/behavior_test"
"$tmp/behavior_test"
