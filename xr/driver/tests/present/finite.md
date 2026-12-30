# One timeout budget for the PICO present waits

Use the [completed-present source and prerequisites](../completed_present.md)
with Linux `SCHED_OTHER`. From the repository root:

```sh
dir=xr/driver/tests/present
TMPDIR="$scratch" sh "$dir/finite_check.sh" "$source/pico4-swapchain-usage.c"
```

`finite_check.sh` builds the pinned stock layer and a separate alternative
against the same generated FIFO dispatch. It also checks the alternative
as a shared library and runs the completed-present controls against it.
The [v1](README.md) and [v2](poll.md) comparisons use stock pacing.
No loader, GPU, Valve process or real-time scheduling is needed.

## Finite waits

The [pinned waits](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-swapchain-usage/pico4-swapchain-usage.c#L199-L277)
can grant the full timeout to a blocking wait on the preceding ID and
then start another full interval for counter pacing. This occurs even
with exact sleeps and no scheduling overhead.

The control starts with ID 1 delivered and IDs 2 and 3 queued. The client
waits on 3 with one frame ahead. ID 2 flips at 11.111111 ms. If the client
read the predicted tick at 7 ms, the flip still reports that same tick.
A 5.000001 ms wait from there spends 4.111111 ms waiting for the flip,
then stock pacing requests another 5.2 ms of sleeps. Both variants time
out. With a 13 ms budget from time zero, stock waits through the next
lead tick and succeeds late. A shared budget instead returns `VK_TIMEOUT`
before that tick. With 20 ms available, both reach the same lead tick
and succeed. The fixture checks both APIs and the unchanged caller structure.

To select the alternative explicitly, emit a fresh translation unit in
private scratch and use the original package's build flags:

```sh
sh "$dir/finite.sh" "$source/pico4-swapchain-usage.c" > "$scratch/finite.c"
```

The generator changes neither package inputs nor installed defaults.
It charges the initial probe against finite waits, grants only the
remaining time downstream, and caps each pacing sleep at the remainder.
Zero polls never request a sleep or blocking wait. `UINT64_MAX` retains
unbounded pacing. Actual dispatch and OS wakeup can still run late.
The layer still checks progress before deciding whether to sleep again.
The preceding-ID policy, blocked-flip drain rule, startup without a
baseline, counter prediction, swapchain creation and error paths remain
in place. A layer success alone cannot verify delivery of the requested ID.

## What equal reads establish

With both IDs already delivered, a generated caller can poll ID 2 sixteen
times at tick 42, reading the unchanged counter eight times after each
timeout. This yields v1 `timeout` with sampled `rt` and later `equal`,
`run8`, `rt` and `nextequal`. The same poll succeeds when the counter
advances to 43. A fresh advancing control succeeds immediately at 43.
V2 sees the equal and zero-poll group; success clears its baseline, so
the next two client reads at 43 and 44 establish change. Only the observer's
policy sample is replaced with FIFO; the fixture never changes scheduling.

This short sequence fits between display ticks. It does not require a
stalled display, a finite wait, or a watchdog crossing. V1 does not report
the timeout argument or establish a common caller across claims. A shorter
finite wait can expose more timeouts to a retrying client. Keep that
experiment separate from measuring caller CPU, voluntary switches, actual
FIFO delivery, startup and signal attribution.
