#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Native only. Supply public Monado v25.1.0 src/ and a disposable build parent.
set -euo pipefail
ulimit -c 0
here=$(dirname "$(realpath "$0")")
src=$(realpath "${1:?Monado src}")
parent=$(realpath "${2:?build parent}")
build=$(mktemp -d "$parent/contexts.XXXXXXXX")
trap 'rm -rf -- "$build"' EXIT
export TMPDIR="$build"
cd "$src"
sha256sum -c <<'PINS'
3356bc35d1ee535b0df51a77d43323c8a9ecf978541f39e2cbee98e025cffae4  external/openvr_includes/openvr_driver.h
7b3f0ec3119bdcc2cda7d1d106d8a52ec61d68337b65fcd21ae6031a25a54099  xrt/include/xrt/xrt_compiler.h
46793ebeae8779958c2bb630481f4f80fd2fbfe4cd83fa7ff421d0b2b1b5f98d  xrt/state_trackers/steamvr_drv/ovrd_log.hpp
14695fc3bd330972df0cebce78929b17d14f768bbfe8fd3a38629c9c124fab76  xrt/state_trackers/steamvr_drv/ovrd_driver.cpp
PINS
drv=xrt/state_trackers/steamvr_drv
sed -n '1,2p;1773,1792p' "$drv/ovrd_driver.cpp" >"$build/factory.inc"
mkdir "$build/openvr"
cp external/openvr_includes/openvr_driver.h "$build/openvr/"
cxx=("${CXX:-c++}" -std=c++17 -O2 -UNDEBUG -pthread -I"$build" -I"$build/openvr" -Ixrt/include -I"$drv")
"${cxx[@]}" "$here/host.cpp" -ldl -o "$build/host"
result=0
for variant in retained clear; do
    flags=()
    if [[ $variant == clear ]]; then flags+=(-DCLEAR_LOG); fi
    "${cxx[@]}" -shared -fPIC "${flags[@]}" "$here/provider.cpp" -o "$build/provider.so"
    echo "case=$variant"
    rc=0
    "$build/host" "$build/provider.so" || rc=$?
    echo "case=$variant status=$rc"
    result=$((result | rc))
done
exit "$result"
