# Completed presents and PICO pacing

The [selected layer](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-swapchain-usage/pico4-swapchain-usage.c#L163-L298)
paces the compositor one frame ahead. At the Vulkan boundary,
[WaitForPresent](https://docs.vulkan.org/refpages/latest/refpages/source/vkWaitForPresentKHR.html)
and [WaitForPresent2](https://docs.vulkan.org/refpages/latest/refpages/source/vkWaitForPresent2KHR.html)
refer to the requested presentation. The layer deliberately uses the preceding
ID and, after a successful client counter read, also checks for a new tick.
These tests separate completion from that extra pacing condition.

For repeated startup polls and the opt-in single timeout budget, see the
[finite wait controls](present/finite.md).

From the repository root on Linux, use a C11 compiler, a linker with `--wrap`,
Vulkan headers with `VK_KHR_present_wait2`, and the source from
`phoenix/pico4-swapchain-usage` in the linked revision:

```sh
TMPDIR="$scratch" sh xr/driver/tests/completed_present.sh "$source/pico4-swapchain-usage.c"
```

Use an absolute private scratch directory. The script checks the unmodified
source against the package digest and compiles it directly into the host
fixture. It uses neither the optional summary producer nor a Vulkan runtime.
Only the fixture's process-name input and environment select compositor
pacing. The first control uses one frame ahead and 5 ms lead. The second
compares that configuration with downstream dispatch. Both use generated
time. Sleeping during a zero-timeout poll fails the test.

## Reading the controls

Each case models a fresh, non-retired swapchain with the relevant features,
flags, accepted consecutive presentation IDs and a supported vblank counter.
The fixture supplies a downstream completion watermark independently of the
counter. No Vulkan work is submitted. Both wait variants follow the same steps:

1. Before any counter read, ID 1 succeeds through the layer even while the
   downstream poll times out. ID 2 times out while both are pending, then
   succeeds once ID 1 completes, even with ID 2 still pending.
2. Advance the watermark through the requested ID and verify a direct
   downstream success. Only then [query the counter](https://docs.vulkan.org/refpages/latest/refpages/source/vkGetSwapchainCounterEXT.html)
   through the layer. This establishes a baseline of 42 after delivery.
3. Poll the same completed ID with zero timeout. At 42 the layer returns
   `VK_TIMEOUT`; at 43 it returns `VK_SUCCESS`. Each poll queries the
   counter once. ID 1 skips the downstream wait (`target=0` denotes no
   call). ID 2 polls ID 1 once. The direct completion witness is excluded
   from these counts.
4. A downstream device-loss error reaches the caller without a counter
   query. A failed internal counter query lets the pacing check return
   success, while a direct counter read returns the supplied out-of-date
   error. The fixture never reads failed output.

## Requested-ID dispatch and the 15 ms pattern

The same script builds [requested.c](present/requested.c) from the unmodified
source. The pinned [device lookup](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-swapchain-usage/pico4-swapchain-usage.c#L1019-L1040)
already returns the downstream wait and counter functions when
`PICO4_FRAMES_AHEAD=0`. This is a fixture choice. It also removes the
four-image minimum: a request for two stays at two. The layer still strips
storage usage. The separate [lead publication](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-swapchain-usage/pico4-swapchain-usage.c#L132-L155)
can still advertise 5000 µs despite bypassing prediction. The comparison
sets `PICO4_VSYNC_LEAD_US=0` in a fresh private directory to avoid that
mismatch. Zero lead skips publication; it does not remove a stale file.

Each requested-ID wait calls downstream once with the original device,
swapchain, ID and timeout. Check both APIs, including the second API's
structure type, null chain and unchanged fields. A pending first ID times
out on a poll. An accepted ID without delivery times out even as counts
advance. A completed ID succeeds immediately with an unchanged or frozen
count. For a gap in issued IDs, the generated watermark first covers the
gap when the later ID completes. Generated device-loss and out-of-date
errors propagate; a failed counter read remains separate from the wait.

The 15 ms timeout matches the packaged compositor's `vkWaitForPresentKHR`
failure-marker sites. The second API is a parity check. The stream below
is a synthetic producer: calibrate over two ticks, do 3 or 8 ms of work,
submit, wait once, read the client counter and repeat. Each submission
becomes ready 4 ms later. Assign the first subsequent refresh slot, at
most one delivery per tick in FIFO order. The model excludes acquisition
stalls, queue contention and driver overhead. It measures simulated wait
duration, submission-to-delivery delay and deliveries per second through
the last assigned tick, including the initial phase. Early returns do
not count as deliveries.

With 8 ms of work at 90 Hz, 12 ms exceeds one period. Waiting for each
requested ID starts the next iteration on a tick and misses the next slot
every time. One-frame pacing can start work before delivery and recover
after the initial miss. At 72 Hz the same work fits in one period.
These timings characterize the fixture only. They establish neither the
compositor's workload nor GPU progress, physical latency or signal cause.

## Interpreting optional startup summaries

The [v1 summaries](present/README.md) used by #1325 can show `timeout`
alongside `equal`, `nextequal` or long `run64` streaks. `rt50` and `rt90`
join a caller CPU threshold with sampled RT policy in one equal run.
Compare the two claims, preserving missing coverage and phase races.
`nextadvanced` describes the next client read after a wait; a successful
baseline alone establishes no advance.

The summaries omit internal polls, requested and completed IDs, timeout
arguments and individual call ordering. A timeout can be a zero poll.
An internal counter failure need not produce `unavailable`, which describes
a failed client read. Even an observed phase cannot tie a particular wait
to a particular streak. This fixture makes no claim about calls on a headset,
scanout, service identity or the cause of SIGXCPU.
