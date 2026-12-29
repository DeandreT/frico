# Observe a guarded installed trial

Use this host mode only for a temporary guarded installed trial with the
matching root-status responder. It neither prepares storage nor starts a boot.
The trial exposes the Phoenix root ACM function after storage admission and
first-use verification, before switching to the installed root. It expects
no upload. The USB descriptors are shared with the streamed receiver and
cannot establish which image booted. Keep the direct connection trusted.

From the repository root, arm the observer on an empty port or ordinary
single-interface Fastboot **before** the independently controlled transition.
Replace `1-3` with the selected direct Linux port:

```sh
python3 -IB bringup/full/transfer.py 1-3 --installed-trial \
  --display --startup --hands --return-on-unavailable --reboot-bootloader
```

Wait for `Waiting for installed trial` before the transition. A root already
present at startup is refused. The default enumeration budget is 7200 seconds
to allow for first-use verification; `--wait-root SECONDS` sets it to 1–7200.
The ordinary tty mapping, access and exclusive-open checks still apply.
After opening, strict status discovery has its own 120-second budget. The
first request is `STATUS`. There is no `?` greeting, stream or digest.
For observations alone, omit **both** `--return-on-unavailable` and
`--reboot-bootloader`. No return is requested in that variant.

The [transfer observation options](README.md#transfer) use the same schedule
on one raw descriptor. `--hands` runs late unless explicitly moved into a
display window. The recommended command continues through explicit
unavailable DISPLAY, STARTUP or HANDS replies to the challenged return,
then exits nonzero for incomplete observations even after detach.
Stream and pin paths, `--feed-only`, interactive `--wait`, the
RAM-only `--direct` test and UFS capture are incompatible with this mode.

### Allow more time for Steam setup

For a separate temporary installed observation, add `--login-samples 11
--extra-minutes 25` to the example above. This gives roughly 30 minutes
from the first login sample, plus probe and return time. The observer
cannot tell whether Steam finished. At the deadline it proceeds even if an
update is still running. Omit the return options for observation alone.

`--extra-minutes N` accepts 1–60 whole minutes, implies login sampling
(two samples by default), and excludes `--persistence`. It delays only
the final sample. Without it, the usual timing and 11-sample cap stand.
After `setup-window started`, the supervisor can send `SIGUSR1` to its
own running **transfer.py child** to finish the extra wait early. A request
after arming but before the window skips the extra wait. Neither request
interrupts a probe, shortens the regular schedule or commands a reboot.

The host keeps the exclusive descriptor, checks the endpoint and requests
strict systemd status at entry, every 30 seconds and on exit. Each request
has a five-second timeout. Missed checks are skipped. A failed check stops
observation before return. There are no login samples during the wait.
By default the hold makes only status checks. The final login and selected
probes run afresh; pressure and interface counters start new baselines and
tracking reports a gap. Guest
intervals and counters may span the pause and cannot show continuous
progress. Terminal probes and any requested fresh bootloader challenge
follow as usual.

### Optional interface observations during the hold

For a separately paired host and a guest with `interface-progress`, add
`--setup-progress --psi --interface-progress` to the extended
`--installed-trial --display --startup --extra-minutes 25` observation.
Stage `transfer.py`, `wait_root.py`, `root_acm.py` and `feed.py` together
with the matching `root-status/client.py` and `status_observations.py`.
The ordinary five-second [PSI2 slots](../root-status/psi.md#optional-interface-progress)
keep their own baselines and ten-second limit.

After each successful nonterminal status check, including entry, the host
can issue one PSI2 request if its separate 0.5-second deadline fits before
the next grid point. At most 50 requests fit in 25 minutes or 120 in 60.
There is no catch-up, retry, added hold time or exit probe. A finish request
does not interrupt an in-flight query. The last partial interval is unknown.
Timeout, invalid transport or a changed endpoint stops before return.
Either unavailable half follows the normal incomplete-observation policy:
`--return-on-unavailable --reboot-bootloader` allows a fresh challenged
return with a nonzero result.

`setup-progress <zero-based slot>` carries `skipped_budget` or compact JSON.
`host_elapsed_us` is relative to hold entry. `psi_available` reports only
pressure availability. Interface fields use guest monotonic microseconds,
carrier state and transition count, and the same `clock_step_us` estimate
as startup. Compare `delta` byte and event counts only on `adjacent`
intervals using `elapsed_min_us` and `elapsed_max_us`. A missed slot or
span over 60 seconds is a gap. An unavailable interface or budget skip
clears the baseline. Overlapping clocks, replacement, counter reset,
unknown carrier, carrier changes and sustained carrier down suppress
deltas. Quiet and bursty traffic can have the same average. Whole-interface
counts cannot establish connectivity, Steam throughput or setup completion.

### Optional battery and fan comparison

With a separately paired six-file host and a guest that supports
[POWER](../root-status/README.md#battery-and-fan-snapshot), add
`--power --setup-power` to `--installed-trial --extra-minutes 25`.
`--power` alone still samples only after the login observations.
`--setup-progress` works independently with its usual prerequisites.

At hold entry the host checks STATUS, runs any eligible PSI2 request, then
allows one passive POWER read on the same exclusive connection. Its full
ten-second budget must fit before the first 30-second boundary. An observed
finish or insufficient time produces `setup-power skipped_finish` or
`setup-power skipped_budget`. There is no later attempt. Finish does not
interrupt an in-flight read. The terminal `power` record stays in its usual
place after the fresh final login and selected startup observations, before
any return challenge. A timeout, malformed reply or endpoint change stops
the session before return.

`setup-power` JSON includes the entry `reading` and `start_us`/`end_us`
bracketing the request on the host monotonic clock. `setup-power-timing`
after `power` gives the terminal bracket on that same clock. Its `interval`
gives `elapsed_min_us` (entry end to terminal start) and `elapsed_max_us`
(entry start to terminal end), or null if entry was skipped. These bounds
cover the queries, including intervening final probes. They do not date
cached sensor readings.

Read capacity and fan duty as percentages, battery temperature in tenths
of a degree Celsius and fan speed in RPM. Keep battery status and the fan
error, sleep and freshness flags with their respective snapshots. Unknown
fields remain independently null, even if all are unknown. Other probes'
unavailable rules still apply. Two snapshots cannot establish current,
wattage, temperature history or future charging behavior.

### Persistence and return

With the paired persistence client and responder, add `--persistence` to
read the trial service's result once after the other observations. This
4.5-second query never starts a write. `written` records the first start;
`verified` records the later check. `failed` or `unavailable` makes the
command exit nonzero while still allowing an explicitly requested return.
A malformed reply, timeout or disconnect stops the session before return.
The option is absent when the client lacks the query.

Return requires the matching bootloader challenge on the checked connection.
An invalid response or connection change stops the attempt. There is no
normal-reboot fallback. The observer waits up to 30 seconds for detach after
the command. Verify the next boot independently; a status reply or detach
does not prove persistent state or successful bootloader entry.
