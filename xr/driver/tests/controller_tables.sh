#!/usr/bin/bash
# SPDX-License-Identifier: MIT
# Run unprivileged with TMPDIR on private scratch. Arguments: ARM64 board helper,
# public overpressure/packages clone, Monado 3b450e37 headers (util/ and xrt/).
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
helper=$(realpath "${1:?pico4-dsp-runtime}")
packages=$(realpath "${2:?packages clone}")
headers=$(realpath "${3:?Monado headers}")
[[ $EUID != 0 ]]
(
    cd "$headers"
    sha256sum --status -c - <<'EOF'
fbd18320abae3a913cb0979fcc94b257b8cb0a31b28c23a34813821e062a2ab6  util/u_debug.h
091558ad1c303bab69eb4d79ccb8a3d828ded23a26168267b695df5eb863b291  util/u_logging.h
92db6526f3d799a369eaa36c29613382e30a4fd1bb3ad32884617919008a7cbf  util/u_pretty_print.h
7b3f0ec3119bdcc2cda7d1d106d8a52ec61d68337b65fcd21ae6031a25a54099  xrt/xrt_compiler.h
b5952bca6b3578694ff7717d3cc1190c23d457316d9d3c1a680f6a79a383a119  xrt/xrt_defines.h
c926c9975f172e39881bc55ef24f9ca5af5de79a758d28c38ef4b745700b9a98  xrt/xrt_results.h
EOF
)
work=$(mktemp -d "${TMPDIR:?private scratch}/controller.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
install -m 0500 "$helper" "$work/publisher"
echo "42919174eae5b08d0ad23792afa390ef5ba79395317f47d88d530f4485d77921  $work/publisher" | sha256sum --status -c -
git -C "$packages" archive a78867170d00cbc4cfc6854eb6968813da10eaf3:phoenix/pico4-monado |
    tar -x -C "$work" --wildcards 'pico4_ctrack*' pico4_blemcu.h pico4_tcam.h
c++ -std=c++17 -pthread -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -I"$work" -I"$headers" -I/usr/include/eigen3 "$here/controller_tables.cpp" \
    "$work"/pico4_ctrack_*.cpp -o "$work/lookup"
python3 -I "$here/controller_tables.py" "$work" "$work/publisher"
