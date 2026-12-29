# PICO discovery after provider cleanup

This test-only host uses the [#759 SDK host and inventory](https://github.com/DeandreT/frico/tree/ab91135ddcecd1ed672677d2876ab9f7f56f3805/xr/driver/tests)
and the same [public transport](https://github.com/DeandreT/frico/blob/824812caa1412901c7e0a05cbb4292859b8fdf38/xr/driver/tests/hand_transport.c)
as the [stationary comparison](https://github.com/DeandreT/frico/issues/905#issuecomment-8147813137).
`compose.sh` generates a fresh source directory from those immutable Git
objects. Only the temporary SDK host gains callback counters. Both complete
contexts and their embedded driver log objects live until process exit.

## Provider-free verification

Use `bash check.sh SDK BUILD_PARENT` from this directory in a checkout
containing both source commits. Supply a private scratch parent and:

- `SDK/openvr/openvr_driver.h` from [Monado's OpenVR 1.16.8 headers](https://github.com/Nyabsi/monado-starvr/blob/3b450e37b624f5edea366492ee2d267d673a35aa/src/external/openvr_includes/openvr_driver.h).
- `SDK/pico4-monado/{pico4_ssc.h,pico4_station.h}` from
  [the pinned Phoenix package](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado).

The script checks the public header digests, runs a native generated factory
against distinct SDK sinks, then cross-links the observation host and
synthetic transport. It checks the ARM64 headers, transport dependency,
exports and partial archive inventory. The archive contains no provider,
runtime closure, kernel or guest marker. The script never invokes an emulator.

## Observation boundary

The only intended provider is the unmodified Frame PICO plugin from #472,
SHA-256 `77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a`.
Any separate guest assembly must verify that digest, the original #759
kernel and verified Frame runtime closure before staging the diskless
layout. Use the original UID, synthetic sensor transport, idle radio,
SLAM off and no network or hardware. The partial archive is insufficient
to boot. No loader tracing, additional plugin handles or forced unload.

Each open resolves `HmdDriverFactory` anew. Bracket the ordinary 003
and 004 requests separately, recording pointer presence and return code.
Expect null/105 and present/0 respectively. The chosen order makes no
claim about a particular SteamVR release. Per sink, `calls` counts all
instrumented SDK method entries, `logs` counts driver log calls and
`exact` counts only `Unimplemented interface: IServerTrackedDeviceProvider_003`
followed by exactly one newline. `outside` counts every call outside A's
active provider lifetime, including any call to B. Counts are cumulative;
compare the before and after values within each lookup. A temporal bracket
does not identify the caller thread. The final A and B records include
calls after the last lookup through the final sample. Those same records
determine `ownership` (no calls outside A's lifetime or to B) and
`active_log` (at least one log from A during its lifetime). Both must
pass. Generated cases cover a quiet active host, retired-only logging,
and calls to either sink after 004.

Only A is passed to `Init`. Activate the registered HMD and two controllers,
run the ordinary short frame sequence, deactivate in reverse order and
clean up. The second open performs discovery only. B is a distinct live
negative witness; a factory query does not hand the provider a new host.
No device, interface or factory from an earlier open is invoked after close.

Check the independent registration, delivery, task, ownership, discovery,
loaded inventory, strict disappearance and close results. Each inventory
prints and scores one task sample: more than one task during activation,
one otherwise. A later match cannot clear a mismatch. Samples cannot
establish joins. Require absence immediately and 250 ms after **each**
close, even when a retired callback is observed. The parent discards child
output except for exact station and SSC close counts; only fixed aggregate
records go to the console. Missing records or abnormal child termination
do not qualify. Residency alone proves neither a live callback nor a leak.
