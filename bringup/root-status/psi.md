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
