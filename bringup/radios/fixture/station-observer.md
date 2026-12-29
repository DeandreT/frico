# Passive station observations during first setup

The [#732 seat](https://github.com/DeandreT/frico/issues/732#issuecomment-8138111680)
saw cached WPA2 before Steam. After the 893.15 s helper check, the console
reported successful supplicant deactivation. By 1283.67 s the station was
unavailable, before Steam stop and reboot. Active NetworkManager and an
active oneshot AP unit did not establish that the AP process survived.
Neither the exact transition time nor its cause is known.

The shorter Steam-masked [#751](https://github.com/DeandreT/frico/issues/751#issuecomment-8139999212)
and [#850](https://github.com/DeandreT/frico/issues/850#issuecomment-8145499553)
controls sampled a stable AP, station and owner with state/reason 30/42.
Their supplicant stops followed teardown. These controls did not cover the
longer setup interval. The console station's 300 s timeout in #497 does
not apply to this graphical seat.

## Next matched comparison only

Use the [isolated graphical lab](README.md#check-discovery-from-the-graphical-session)
through step 3, with the same offline image, fresh home, hwsim pair, UI
conditions and time limits in both arms. Leave the console station and
probe out. Install `observe-station` mode 0755 in the disposable guest's
`/usr/libexec` only. Use it in place of network queries in the UI observer.
Keep the existing UI verdict and stop path independent of sampling.

In the guest's root Bash observer after lab startup, keep one process for
the boot. Pass the current observation cutoff in Bash `SECONDS` as the
second argument. Reserve one second for clock granularity and handback.

```bash
coproc RADIO { /usr/libexec/observe-station; }
station_open=1
station_close() {
    (( station_open )) || return 0
    local tx=${RADIO[1]-} rx=${RADIO[0]-}
    station_open=0
    if [[ -n $tx ]]; then exec {tx}>&-; fi
    if [[ -n $rx ]]; then exec {rx}<&-; fi
}
station() {
    (( station_open )) || return 0
    local tx=${RADIO[1]-} rx=${RADIO[0]-} reply left
    # Confine a broken pipe to the writer. Never consume a late reply.
    if [[ -n $tx && -n $rx ]] && (( SECONDS + 1 < $2 )) &&
        { (printf '%s\n' "$1"); } >&"$tx" &&
        (( (left = $2 - SECONDS - 1) > 0 )) &&
        IFS= read -r -t "$((left < 25 ? left : 25))" reply <&"$rx"; then
        printf 'STATION %s\n' "$reply"
    else
        station_close
        echo STATION_INCOMPLETE
    fi
}
```

Use `station sample "$deadline"` before client launch, at helper readiness, at existing
setup checkpoints throughout the long wait, before navigation and immediately
before teardown. Save the UI verdict separately. Call `station teardown "$deadline"`
immediately before the first stop request. If observation time remains, sample
again after client stop. Call `station_close` at handback. A missing reply or
exhausted budget ends observation and invalidates the comparison. Always run
normal stop and reboot independently of these calls and keep the original verdict.

- `start_ns` and `end_ns` bracket sequential reads on the guest monotonic
  clock. For a changed value, bound the transition by the **start** of the
  last known old sample and **end** of the first known new one. Overlapping
  bounds give no order. A change spanning the teardown marker cannot be
  assigned to either side. The marker records intent, not shutdown completion.
- `ifindex` is the guest's `wlan0` index. `rfkill` lists sorted WLAN
  `[soft, hard]` blocked pairs, without radio identifiers. Compare these
  with the two NetworkManager switches and its `[state, reason]` pair.
  A missing NetworkManager object alone cannot establish interface removal.
- `ap` and `supplicant` are separate, run-local generations for the visible
  lab AP process (PID plus start tick) and unique bus owner. `absent` means
  no observed match. Equal samples cannot exclude a gap or a bus reset.
  `timeout` means the three-second subprocess bound expired; `unknown`
  includes nonzero command exits, bus errors and malformed or incomplete
  reads. Neither establishes loss. No sample proves beaconing or association.

## Preserve partial evidence in the combined graphical seat

For the automatic seat with a separate station watcher and service timeline,
install the [independent console copy](checkpoint/README.md) alongside the
watcher. Keep the Bash functions above unchanged. The standalone observer
does not create the two files that this companion reads.

## Read-only contract and generated controls

[systemd 257.7](https://github.com/systemd/systemd/blob/v257.7/src/busctl/busctl.c#L2107-L2145)
applies `--auto-start=no` to `call`. Use explicit `Properties.Get` calls,
[NetworkManager 1.52.1's interface lookup](https://github.com/NetworkManager/NetworkManager/blob/1.52.1/src/core/nm-manager.c#L4838-L4865)
and bus-daemon ownership queries. No call targets the supplicant.
[`ip netns pids lab`](https://github.com/iproute2/iproute2/blob/v6.17.0/ip/ipnetns.c)
compares namespace metadata in procfs. The observer keeps process and bus
identities in memory and emits only the fields described above.

Run `python3 -IB test-observe-station` from this directory for generated
files, clocks and command responses only. Never run the observer on the host.

## Add a passive event timeline to the automatic seat

The [long comparison](https://github.com/DeandreT/frico/issues/1110#issuecomment-8165499095)
brackets overlapping changes in station availability and supplicant ownership.
Keep the original samples. For finer evidence, install `station-timeline`
mode 0755 alongside `observe-station` in the disposable guest only. It uses
Python and the guest's stock `libsystemd.so.0`. Run `python3 -IB
test-station-timeline` for generated controls only.

Start the companion in the root station watcher after NetworkManager and the
lab AP, before the initial sample and SDDM. Use a fresh private directory
under guest `/run`. Keep the companion off the sample and UI request pipes:

```bash
mkfifo -m 600 "$work/end"
exec {end}<>"$work/end"
timeout -k 2s 2410s /usr/libexec/station-timeline \
    <"$work/end" {end}>&- >"$work/timeline" 2>/dev/null &
timeline=$!
```

Keep the writer in the watcher only (close it in any long-lived children).
Check the initial subscription against the initial sample; missing coverage
is a gap. Never delay login or block normal stop on observer readiness.
Use the same 20 s station cadence plus ready, helper, paint, visual and final
checkpoints. Take the final sample, acknowledge the teardown marker, then
request stop. After the follow-up sample, close the station coprocess and
`exec {end}>&-`. Reap `wait "$timeline"` within the watcher's remaining
budget, including on failure. If that budget expires terminate the owned
timeout process group and mark incomplete. Preserve independent handback.
Require exit zero and a final `closed` record; report any gaps even then.

- Each connection subscribes to NetworkManager, iwd and wpa_supplicant jobs, selected
  name changes and NM device state signals. All method calls disable
  activation. Only the selected NM owner and station object count. A false
  `station_watch` leaves the original station samples as the only state
  evidence. Removal of the selected device invalidates its object path
  even if the NM owner stays the same. Device removal and NM ownership
  changes emit a station-scoped `gap`. The original timeline verdict
  remains incomplete. Keep the service subscription and pending jobs;
  retry `wlan0` on idle after a change, then at most once per 20 s
  while unbound. A successful lookup cannot fill the gap. A systemd
  owner change or transport failure still breaks the service stream
  even if the bus generation repeats.
  A changed bus generation means a different bus instance. Never join job
  pairs across connections. `JobRemoved` gives a result, not the requester
  or job type. `paired` means a corresponding `JobNew` was seen.
  For a selected `JobNew`, `received_ns` precedes a non-activating
  read of that exact systemd job's `JobType` (200 ms maximum; requires
  `sd_bus_message_enter_container`). `seen_ns` includes that lookup.
  A vanished job, timeout, unrecognized type or EOF drain leaves the
  operation unknown. `new_received_ns` links a result within one stream.
  A job may change or merge; its sampled type does not identify a caller.
- `seen_ns` is guest monotonic **receipt** time, including any queue delay.
  Station events give `[old, new, reason]`. Order received on one connection
  cannot establish cause across senders. Use the original sample bounds
  above; a timeout or overlapping intervals cannot order changes.
- One bounded manager read covers those three units and the system
  SteamOS Manager every 20 s, also after events
  (coalesced for 2 s). `start_ns` through `unit_end_ns` brackets that read.
  Compare systemd monotonic `start_us` and `exit_us` after converting units.
  `process` tracks a run-local main PID/start-time pair. `none` means the
  manager reported no main PID. Check the start timestamp before attaching
  an exit to an earlier process. A new process generation, a name change
  and an exit are separate observations. A default `success` with no exit
  proves no successful stop. Missing or stale records cannot exclude a fast
  restart. Look for explicit timeout, watchdog, signal or OOM results.
- `no-class`, `no-wlan` and `read-error` are distinct from readable sorted
  WLAN block pairs. Compare the original NM switches separately. Presence
  of the Valve backend override does not identify an active backend.
  `override` reports only the stock two-section `99-valve-wifi-backend.conf`
  form (powersave 0–3, backend iwd or wpa_supplicant). A local metadata
  generation can distinguish equal-value rewrites, but metadata changes
  alone can advance it and multiple writes can fall between reads.
  Compare repeated NM stop/start pairs and opposite-daemon stops with
  reload jobs and powersave changes. Even identical sequences can come
  from independent service operations. Requests, requester, installation
  and effective backend remain unknown without direct evidence.
  Differences in guest-wide OOM kills or memory PSI full-stall microseconds
  supply pressure context only. Neither identifies a victim.
- Allow at most three connection attempts. Count events and snapshots
  (including recovery snapshots) toward 512 observations. Baselines, gaps
  and terminal markers are separate. Reaching 512 or 2400 guest seconds
  marks the stream incomplete, including during handback. FIFO closure
  drains pending bus messages without waiting. A local disconnect or a
  bus leaving the running state interrupts coverage even when dispatch
  reports progress. Preserve incomplete results. No service actions, network
  discovery, raw messages, journal capture or process identifiers.

### Paired stop controls for the generated caller

In the combined caller's `Trial.stop`, after visual-worker cleanup and
`bridge.notify("stop", "mark")`, name the masked command return code
`masked_rc`, including in the masked log and checks. Never bind `status`
locally: the automatic path calls the module-level `status(self.helper[0])`
after spawning the packaged stop. Check the **generated** method before use:
`status` must be absent from `Trial.stop.__code__.co_varnames` and
`co_cellvars`. Exercise both paths with stub commands, clocks and processes:

1. Masked: require the stop return code and recheck masked/inactive units,
   zero main PIDs and no client/helper. The process reader must not run.
2. Automatic: require the reader to run after spawn. Match the original
   helper start tick, zombie state and raw wait status (field 52). Check
   the command result, original client exit, remaining processes and empty
   cgroup separately. Reject a reused PID, missing exit or failed command.

Keep `bridge.notify("after", "done")` in `finally` and handback independent
of both branches. A follow-up after an exception proves at most that the
request was issued if separately recorded. It cannot certify stop completion.
