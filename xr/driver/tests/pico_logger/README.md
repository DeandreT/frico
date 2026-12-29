# PICO server log lifetime

This disposable comparison uses the [Frame PICO recipe](../../frico_xr_driver/reproduce_repaired_driver.py)
and its normal checks for the approved provider. It writes no replacement.
Use the [recipe inputs](../../OPENVR_LIFECYCLE.md#steam-frame-system-image),
a native C++17 compiler, `readelf` and the [paired `frico-rs` verifier](../../../../README.md)
via `FRICO_RS_BIN`. From the repository root:

```bash
PYTHONPATH=xr/driver:system/src:src:vm python3 -B xr/driver/tests/pico_logger/check.py \
    "$PKG_DIR" "$MONADO" "$OVERPRESSURE" "$SCRATCH_PARENT"
```

The runner checks the recipe digest. Its temporary copy stops after the
baseline binary verifier, before publishing an output. It applies
`retire.patch` only to the repaired `ovrd_driver.cpp` in this build,
checks both source digests and repeats the recipe's build and strip steps.
It compares the ARM64 dependency order and exported names, then removes
both binaries with the temporary tree.

## Ownership

[Monado v25.1.0](https://github.com/Nyabsi/monado-starvr/tree/3b450e37b624f5edea366492ee2d267d673a35aa/src/xrt/state_trackers/steamvr_drv)
uses a translation-unit static `s_pLogFile` in `ovrd_log.hpp`. The server
borrows `IVRDriverLog` from the host. While the module stays resident,
`ovrd_hmd_driver_impl` can use this pointer before another `Init`.
The [Phoenix patches](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado)
and Frico's controller repair precede this test patch.

Use the existing `ovrd_log_cleanup()` helper at four exits:

- Instance creation failure: after the failure diagnostic.
- System creation failure: after destroying the instance.
- Missing head: after destroying the space overseer, devices, system and instance.
- Normal `Cleanup`: after device deactivation has joined the pose workers
  and cleanup has released the wrappers and XRT resources.

The OpenVR 1.16.8 server context macro can return before `ovrd_log_init`;
that path never acquires this logger. Each subsequent SDK `InitServer`
clears and resolves its interfaces. The patch changes neither the SDK
cache nor the separate watchdog lifecycle. It assumes ordinary serialized
provider lifetimes and leaves all diagnostic calls and factory results intact.

## Controls and limits

The native executable compiles the complete server `Init`, `Cleanup` and
factory implementation from each matched source with the original logger
and SDK. Generated XRT resources and device wrappers exercise every explicit
failure return and a successful A then B initialization in one process.
An injected teardown log checks that the sink stays usable through the
last destroy call. Discovery checks both the exact unsupported 003 message
and null/105, followed by supported 004 and an unchanged zero error.
Baseline controls expect the stale call. Corrected controls require quiet
discovery outside a lifetime and continued live logging to the current sink.

These controls exercise no actual pose workers, transports or dynamic
unload. The [separate discovery host](https://github.com/DeandreT/frico/pull/1165)
owns those observations. A successful close still requires independent
mapping and loader checks. This test implies no SteamVR query order.

Frico test code is MIT. The patch and upstream methods retain Monado's
BSL-1.0 terms; the unmodified Valve header retains BSD-3-Clause.
