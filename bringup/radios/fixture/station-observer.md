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
