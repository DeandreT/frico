#!/bin/sh
# SPDX-License-Identifier: MIT
# Emit a diagnostic translation unit only. Never edit the package source.
set -eu
src=$1
pin=05ff0c3cb3ab24cdd2a78aea76daf079e096c22d6484fc9b742f0467bd103d62
test "$(sha256sum < "$src" | cut -d' ' -f1)" = "$pin" || {
    echo 'Expected pico4-swapchain-usage 2026.12.6-1 source' >&2
    exit 1
}
sed '
  /^static VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL get_device_proc_addr.*;$/i #include "present.h"
  s/return (PFN_vkVoidFunction)wait_for_present;/return (PFN_vkVoidFunction)(observe_start() ? observed_wait : wait_for_present);/
  s/return (PFN_vkVoidFunction)wait_for_present2;/return (PFN_vkVoidFunction)(observe_start() ? observed_wait2 : wait_for_present2);/
  s/return (PFN_vkVoidFunction)get_counter;/return (PFN_vkVoidFunction)(observe_start() ? observed_counter : get_counter);/
' "$src"
