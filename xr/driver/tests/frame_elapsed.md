# Isolated ARM64 Frame position transition

Use the [ordinary offline Frame inputs](../OPENVR_LIFECYCLE.md) and a
matching trusted `FRICO_RS_BIN`. In a new private scratch directory set
`WORK` to its absolute path. Supply the 31 verified driver closure archives
in `pkg/`, the pinned Monado archive as `monado.tar.gz` and the pinned
Overpressure packages archive as `packages.tar.gz`. From the repository root:

```bash
umask 077
ulimit -c 0
export TMPDIR="$WORK" PYTHONPATH=xr/driver:system/src:src:vm
python3 -B xr/driver/tests/frame_elapsed.py "$WORK"
python3 -B xr/driver/tests/frame_elapsed_check.py "$WORK"
```

Use the two commands together. The first generates a private build script
from the Frame recipe through the strip step. It applies the test patch
after verified source staging and checks both generated source digests.
Only the private test directory receives the resulting unqualified plugin
and probes. The second requires the separate candidate size, hash and build
ID before loading anything. Never pass these outputs to the board staging
or image tools. Remove the private directory after all readers exit.

The control executable links the plugin build's actual IMU object. It
checks the fixed default step, orientation stillness, elapsed position
recurrence, previous velocity, interruption and reset with synthetic data.
It exercises the transition directly; it does not feed sensors through
OpenVR. The source change alters the C++ signatures of `HighFreqSmoother::update`
and `ControllerFusion::sample_output` and adds `PositionHistory::step`.
The public plugin entry remains `HmdDriverFactory`. Do not assume binary
compatibility for direct C++ consumers.

The loader and provider checks use the verified user-mode ARM64 closure
under isolated QEMU. The provider test uses the existing OpenVR SDK context
in separate processes. Require missing settings (105), missing hardware
(108), no device registrations and successful `dlclose`. A successful
physical device activation would violate the no-device fixture. These
checks cannot establish activation, actual Frame runtime compatibility,
controller accuracy or tracking coverage.
