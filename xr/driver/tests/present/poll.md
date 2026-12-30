# PRESENT v2: polling on one caller

This separate diagnostic asks whether repeated client reads or zero-timeout
polls consumed substantial thread CPU without an observed voluntary switch.
It retains [v1's upstream pin, dispatch and identity checks](README.md).
Use `prepare.sh` as for v1 and add `-DFRICO_PRESENT_POLL_V2` only when
compiling the generated translation unit with the package flags. No upstream
source is vendored. There is no v2 reader, installation or activation here.

Run the generated host controls from the repository root:

```sh
TMPDIR="$scratch" sh xr/driver/tests/present/poll_check.sh "$source/pico4-swapchain-usage.c"
```

Use private scratch, Linux `SCHED_OTHER`, and the v1 prerequisites. The
fixture supplies dispatch, display counts and timestamps, and explicitly
substitutes slot setup. It uses real clocks and switch accounting. Compare
equal reads with and without sleeping at comparable caller CPU. The short
zero-poll control adds caller work **between** calls to cross 10 ms within
256 waits; the benchmark adds none. A tight loop can still block. Inspect
switch counts and achieved thresholds. Only generated samples exercise RT
classification. Five alternating v1/v2 pairs measure thread CPU on identical
generated traffic. These costs do not predict headset performance.

## Intervals and limits

The first caller owns the claim. Sample `sched_getscheduler(0)`,
`CLOCK_THREAD_CPUTIME_ID` and `getrusage(RUSAGE_THREAD).ru_nvcsw` around
the first wait and at group positions 1, 8, 64 and multiples of 512 on
equal reads or 16 on polls. RT means FIFO/RR after masking reset-on-fork.
Compare each checkpoint with position 1. A changed switch count or RT class
ends that interval without credit. New evidence starts at a fresh sample.

A group consists of consecutive equal successful client counter reads and/or
zero-timeout waits returning `VK_TIMEOUT` on one device and swapchain.
The first wait starts fresh at return. A baseline, count change in either
direction, failed read, different device or chain, or any other wait breaks
the group. CPU includes all intervening caller work. A milestone describes
the prefix when reached; later breaks leave earlier evidence intact.
Never combine separate flags to infer a common interval.

As in v1, allow five monotonic seconds from setup, 256 waits and 4,194,304
counter calls. Check first entries and returns against time; the next
over-budget call closes observation. Downstream calls still run unchanged.
First entry without recorded return means incomplete coverage, including
expiry or exit during dispatch. Later unreturned calls and internal polls
are invisible. No flags imply neither normal completion nor absence of spin.

## Optional observation after the wait cap

For isolated engineering builds only, add `-DFRICO_PRESENT_POLL_TAIL` alongside
`-DFRICO_PRESENT_POLL_V2`. Run the host controls and alternating cost comparison
with the same private scratch and pinned source as above:

```sh
TMPDIR="$scratch" sh xr/driver/tests/present/tail_check.sh "$source/pico4-swapchain-usage.c"
```

The extra build attempts one exclusive reservation during setup in a separate
private `/run/frico-present-tail` directory with the same permissions and
basename as its v2 slot. Missing storage or a collision leaves ordinary v2
coverage. No directory, reader, service or transport is installed here.
No file operations occur in the polling loop.

Wait 257 freezes the ordinary word as usual. Only a wait-cap closure starts
the extra word, using the layout below. Wait 257 is its first wait. Keep
the original owner and five-second deadline, with fresh baselines and at
most 4,194,304 further waits (including that one) and as many client reads.
Sample groups at 1, 8, 64 and every 512 calls within the group. This can
miss a final partial interval. A version-only word gives no evidence.

In the extra word, bit 13 also compares successive usable client counts
across successful zero waits on the same device and swapchain. A failed
read, wait error, nonzero wait or handle change breaks that comparison.
Change in either direction qualifies. Internal pacing reads are invisible.
Success still breaks the CPU group: repeated progress can coexist with a
long runnable interval and short or absent milestones. Never add groups
together or infer actual scanout from a changed count.

Keep these words out of the v2 endpoint. Matching names, claim order and
PIDs cannot tie them to a failure. In a controlled guest a parent can
allocate a fresh shared mapping for one single-threaded child, reap that
exact child, inspect its words and discard the mapping before the next
fork. That associates the observation and exit only for that child.
Attribution in a running service would require an independently trusted
invocation and exit boundary. Treat anonymous files as unattributed.

## Slot format

Use a separate private UID 1000 tmpfs directory `/run/frico-present-v2`
(0700). Same exclusive `first` and `replacement` claims, 0600 single-link
files, each one shared aligned atomic little-endian 64-bit word. Updates
survive process exit within the boot. Apply v1's stable-read and ownership
checks. Reject unknown versions or reserved bits. These user-owned claims
carry no identifiers and establish no service or crash identity.

| Bits | Meaning, low to high |
| --- | --- |
| 0–4 | First wait entered, returned, zero timeout argument, returned timeout, returned other error (neither result bit on return means success) |
| 5–7 | First wait RT at entry, RT at return, voluntary switch observed across wait |
| 8–10 | First wait consumed at least 10, 50, 90 ms caller CPU, including interrupted waits |
| 11–14 | First counter entered, returned, any count change, unusable client read |
| 15–20 | Group switch, group RT class change, equal read, zero poll timeout, sampled RT, sampled other (last two concern groups) |
| 21 | Unavailable or regressing accounting, or unavailable clock |
| 24–29, 30–35, 36–41 | Equal-only, poll-only, mixed prefixes respectively. Each six-bit field: ≥10, 50, 90 ms sampled other, then ≥10, 50, 90 ms sampled RT, all with unchanged voluntary count |
| 42–44 | Time, wait or counter cap reached |
| 53, 55 | Another caller or recursion within the window; observation closed |
| 56–63 | `0xa2` |

All other bits are zero. Discard a claim with bit 21 or 53; either closes
the slot and clears group milestones. A caller rejected at or after the
deadline instead sets bits 42 and 55 and preserves the observed prefix.

The [Phoenix watchdog](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/kernel/sched/rt.c#L2504-L2526)
charges scheduler ticks and [resets on RT wakeup](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/kernel/sched/rt.c#L1436-L1442).
Voluntary switches are a proxy. Preemption or runnable yielding need not
reset the watchdog. Sampled policy can miss transitions. An RT milestone
supports investigating the covered interval; it cannot establish continuous
RT execution, a watchdog crossing, signal origin or presentation failure.
