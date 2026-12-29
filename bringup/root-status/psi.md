# Optional system pressure during startup

Build the normal engineering responder with `--features psi`. The default
and `display-test` responders omit the request. With the matching client,
add `--psi` to `--display --startup`, with or without `--startup2`.
No tracking or volume option is required.

Each completed startup slot can issue one `FRICO_OS_PSI <id>` after its
existing HANDS, tracking and early platform work. The host skips PSI unless
its 0.5 s deadline fits before the next five-second slot or LOGIN boundary.
The final single-slot round uses the remaining 30 s window. There is no
catch-up or retry. Skipped startup slots also have no PSI sample. This adds
at most one round trip per slot; scheduling and transport can still overrun.
Neither startup reply changes.

The request clears any pending return challenge. A strict matching reply is
`FRICO_PSI_V1 <id> <start> <end> <cpu_some> <memory_some> <memory_full> <io_some> <io_full>`.
The header with nonce and spaces takes 30 bytes, and seven decimal u64s with
separators take at most 146 bytes, for 176 bytes before LF. `unavailable`
replaces the entire numeric payload if a clock or read fails or the kernel
format is unsupported. It follows the existing incomplete-observation
handling, including `--return-on-unavailable --reboot-bootloader`. A wrong
version, malformed transport reply or timeout stops before return.

`sample_us` gives cumulative stall totals and the device `CLOCK_MONOTONIC`
times bracketing sequential reads of the CPU, memory and I/O files in
`/proc/pressure`. Each file allows 256 bytes plus one overflow check.
`some` counts time when at least one task stalls on that resource; `full`
counts time when all non-idle tasks stall. System CPU full is not useful.
No triggers, moving averages, task identifiers or source text are exported.

`delta_us` is null for a baseline, missing slot, backward or overlapping
clock brackets, decreasing counter or span beyond two nominal slots.
Skipped-budget and unavailable records break continuity. For adjacent
samples, the elapsed bounds use the previous end to current start and
previous start to current end. Compare each delta with that range rather
than assuming a five-second interval. Do not sum overlapping stall classes.
Zero is a measured zero increment only. Global PSI cannot identify the
affected thread, prove a missed frame or rule out localized contention.

## Optional interface progress

For a later temporary kit, add `interface-progress` to the responder
features (includes `psi`). Stage the matched `transfer.py`, `client.py`
and `status_observations.py` together with the other existing host files.
Add `--interface-progress` alongside `--psi --startup --display`. This
replaces the PSI request in its existing slot, after higher-priority work,
under the same single 0.5 s deadline. No retry or fallback. Without the
flag the original PSI protocol and output apply even on an extended build.

`FRICO_OS_PSI2 <id>` clears the pending challenge. `FRICO_PSI2_V1 <id>`
returns the original PSI payload, ` / `, then a separate interface payload:

```text
start_us end_us shift_us replaced carrier carrier_changes rx_bytes tx_bytes rx_errors tx_errors rx_dropped tx_dropped
```

Either side can independently be `unavailable`. A missing counter, clock
failure, or interface replacement or carrier transition during the read
invalidates the interface sample. A carrier read alone can be unknown (`?`).
Only fixed sysfs counters for the board wireless interface are sampled.
The responder compares the index locally and sends only a replacement bit.
All values are decimal, with signed relative clock shift. The complete reply
fits within 512 bytes. No absolute wall time, network identity, endpoint,
profile, log text or application data is sent.

The host emits `interface` alongside `psi` only in this mode. It uses
monotonic brackets for elapsed bounds and computes deltas only between
adjacent received samples with known stable carrier and nondecreasing
counters. A missing slot, span over ten seconds, overlapping brackets,
replacement, reset, unknown carrier or change breaks the comparison.
Skipped-budget and unavailable replies clear the baseline. `delta: null`
means no comparison. A zero delta means no counted increment.

`clock_step_us` compares realtime minus boottime between samples (both
include suspend). A signed estimate flags a change exceeding one second
plus both read widths; zero means none detected and null means unknown.
It neither identifies the setter nor changes monotonic deltas. Avoid file
age comparisons across a step. Suspend can shorten monotonic elapsed time.

These are whole-interface counters, including background activity. They
cannot establish Steam throughput, negotiated link speed, retransmissions
or updater phase. Compare bursts or quiet intervals with local pressure
and space changes. No reliable allowlisted updater phase is available.
