# Optional SteamVR presentation summary

Use this only in a separate disposable build of `pico4-swapchain-usage`
2026.12.6-1. The ordinary Frico board and package selection do not use it.
The [upstream layer](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-swapchain-usage/pico4-swapchain-usage.c#L190-L298)
expects the compositor to see a new count after waiting. The diagnostic asks
whether the first and replacement callers see different results there.
For the separate caller CPU and voluntary-switch experiment, see
[PRESENT v2](poll.md). The build below still selects v1.

## Offline controls

From the repository root, with the pinned package source, current Vulkan
headers, a C11 compiler and an absolute private scratch directory:

```sh
dir=xr/driver/tests/present
TMPDIR="$scratch" sh "$dir/check.sh" "$source/pico4-swapchain-usage.c"
```

`prepare.sh` checks the upstream PKGBUILD source digest and writes the
diagnostic translation unit to stdout. Compile it with this directory on
the include path and the upstream package flags. `check.sh` builds a host
shared library and exercises the layer with generated dispatch functions,
without a Vulkan device. Neither script installs anything.

## Scope and lifetime

An explicitly prepared throwaway boot would need an empty, private
`/run/frico-present-v1` on tmpfs, mode 0700, owned by UID 1000 before
SteamVR starts. Leave it intact through session restarts. Only the packaged
UID 1000 compositor with pacing enabled can arm the hooks. Missing or
inaccessible storage leaves the original dispatch in place. No reader,
service, package replacement or boot activation is included.

The first two participating layer initializations exclusively create
`first` and `replacement`, mode 0600. They survive process exit until the
runtime directory is retired. These are **claim order**, not verified
service invocations. A reload, concurrent launch, missing dispatch or
pre-existing file makes attribution uncertain. The files are user-owned
diagnostic hints, never trusted input for policy or boot decisions. Do not
truncate or modify a mapped file. Read after the attempts stop; reject
links, unexpected ownership or size, unknown versions and reserved bits.

Observation stops at the first return outside five seconds from dispatch
setup, 256 waits or 4,194,304 counter calls. It performs no extra Vulkan
queries, sleeps or scheduling changes. Clock reads, atomics and occasional
scheduler queries add overhead. No matching hook activity means unknown.
Layer-internal polling, bypassed dispatch and calls that never return are
invisible.

## Reading a slot

Each file holds one aligned little-endian 64-bit atomic word. Bits 56–63
are `0xa1`. Bit 55 means the observation budget closed; a clear bit is
also possible on normal exit. Bit 54 latches the first non-successful
client wait, including a zero-timeout poll. Bits 48–50 are its scheduling
class (one of 1 FIFO/RR, 2 other, 4 unknown; zero without failure).
Bit 53 marks a phase race; discard the comparison in that case.

Bits 0–22 summarize returns through the first failed wait inclusive.
Bits 24–46 repeat the same layout for later returns. Each bit means
observed at least once. All unspecified bits are reserved zero.

| Relative bits | Meaning in order |
| --- | --- |
| 0–2 | Wait succeeded, timed out, other error |
| 3–7 | Counter baseline, advanced, unchanged, unavailable, decreased |
| 8–9 | At least 8, 64 consecutive equal comparisons |
| 10–13 | Equal run consumed at least 1, 10, 50, 90 ms of caller CPU |
| 14–17 | FIFO/RR, other policy, unknown policy, unknown CPU time |
| 18–19 | At least 50, 90 ms in an equal run with FIFO/RR sampled at that threshold or later |
| 20–22 | Next same-chain read after a wait advanced, stayed equal, or lacked a usable comparison |

Comparisons use the count returned to the same thread on the same
swapchain. The next-read flags require an immediately preceding wait on
that caller and a matching chain. A wait resets the repeat run but retains
the prior count. A failed read breaks the comparison. CPU time starts at
the first equal read and is sampled at repeat 8, 64 and every 256 thereafter.
It includes intervening caller work and can miss a final partial interval.
The flags aggregate across callers; only the combined CPU/RT flags join
those properties at one sample. Neither a timeout nor a long run proves
an RT watchdog crossing. Compare with independent service and XCPU evidence.
