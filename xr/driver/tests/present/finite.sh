#!/bin/sh
# SPDX-License-Identifier: MIT
# Explicit alternative to the stock layer. Emit source only, no installation.
set -eu
src=${1:?supply pico4-swapchain-usage.c}
pin=05ff0c3cb3ab24cdd2a78aea76daf079e096c22d6484fc9b742f0467bd103d62
test "$(sha256sum < "$src" | cut -d' ' -f1)" = "$pin" || {
    echo 'Expected pico4-swapchain-usage 2026.12.6-1 source' >&2
    exit 1
}

# Keep the upstream poll, blocked-flip drain rule and early counter. Charge
# elapsed time by subtraction (never form a potentially overflowing deadline).
sed '
    /^now_ns(void)/,/^}/ {
    /^}/a\
\
static uint64_t wait_start(uint64_t timeout)\
{\
    return timeout && timeout != UINT64_MAX ? now_ns() : 0;\
}\
\
static uint64_t remaining_ns(uint64_t start, uint64_t timeout)\
{\
    if (!timeout || timeout == UINT64_MAX)\
        return timeout;\
    uint64_t elapsed = now_ns() - start;\
    return elapsed < timeout ? timeout - elapsed : 0;\
}
    }
    s/uint64_t timeout, bool blocked)/uint64_t timeout, bool blocked, uint64_t start)/
    /uint64_t start = now_ns();/d
    s/if (now_ns() - start >= timeout) {/uint64_t left = remaining_ns(start, timeout);\
		if (!left) {/
    s/{0, POLL_NS}/{0, left < POLL_NS ? (long)left : POLL_NS}/
    /^wait_for_present(/,/^}/ {
        /^{/a\
	uint64_t start = wait_start(timeout);
        s/result = next(device, swapchain, present_id - ahead, timeout);/uint64_t left = remaining_ns(start, timeout);\
		if (left)\
			result = next(device, swapchain, present_id - ahead, left);/
    }
    /^wait_for_present2(/,/^}/ {
        /^{/a\
	uint64_t start = wait_start(info->timeout);
        s/earlier.timeout = info->timeout;/earlier.timeout = remaining_ns(start, info->timeout);\
		if (!earlier.timeout)\
			return result;/
    }
    /wait_for_new_count(device,/s/, false);/, false, start);/
    /wait_for_new_count(device,/s/, blocked)/, blocked, start)/
' "$src"
