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
observation before return. There are no login or progress samples during
the wait. The final login and selected probes run afresh; pressure and
interface counters start new baselines and tracking reports a gap. Guest
intervals and counters may span the pause and cannot show continuous
progress. Terminal probes and any requested fresh bootloader challenge
follow as usual.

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
