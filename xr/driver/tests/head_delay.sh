#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Only public sources; the optional patch never touches the supplied checkout.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
packages=$(realpath "${1:?overpressure/packages clone}")
headers=$(realpath "${2:?Monado include root}")
export TMPDIR="${TMPDIR:?private scratch}"
TMPDIR=$(realpath -e -- "$TMPDIR")
work=$(mktemp -d "$TMPDIR/head-delay.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir xrt
cp "$headers"/xrt/xrt_{compiler,defines,results}.h xrt/
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado \
    pico4_fusion.c pico4_fusion.h test_pico4_fusion.c | tar -x
sha256sum --quiet -c - <<'EOF'
7b3f0ec3119bdcc2cda7d1d106d8a52ec61d68337b65fcd21ae6031a25a54099  xrt/xrt_compiler.h
b5952bca6b3578694ff7717d3cc1190c23d457316d9d3c1a680f6a79a383a119  xrt/xrt_defines.h
c926c9975f172e39881bc55ef24f9ca5af5de79a758d28c38ef4b745700b9a98  xrt/xrt_results.h
85c59e96fa7aff425f05c3129679c707a324de9ff7870d11b977e2439c2c6463  pico4_fusion.c
3b5723d2dfee9343828f49228ccaaf490205e2588bb02b39d5171b5d7299b619  pico4_fusion.h
4d65eeb635e98fb994fecf8cd5448e754c97c598eacea86852fb8930eaaadd08  test_pico4_fusion.c
EOF
read -r -a cc_cmd <<< "${CC:-cc}"
extra_cflags=()
if [[ -n "${CFLAGS:-}" ]]; then
    read -r -a extra_cflags <<< "$CFLAGS"
fi
runner_cmd=()
if [[ -n "${RUNNER:-}" ]]; then
    read -r -a runner_cmd <<< "$RUNNER"
fi
for candidate in 0 1; do
    if ((candidate)); then
        patch -p1 --batch --fuzz=0 < "$here/head_delay.patch"
    fi
    "${cc_cmd[@]}" -std=gnu11 -O2 -ffp-contract=off -Wall -Wextra -Werror \
        ${extra_cflags[@]+"${extra_cflags[@]}"} -I. -DCANDIDATE="$candidate" \
        "$here/head_delay.c" pico4_fusion.c -lm -o "control$candidate"
    if ((${#runner_cmd[@]})); then
        "${runner_cmd[@]}" "./control$candidate"
    else
        "./control$candidate"
    fi
done
