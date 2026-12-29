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

## Combined quiet tracking and bounded lookup

Append `--combined` to **both** commands in a fresh private directory.
This applies `frame_combined.patch` after the elapsed transition. The
additional delta comes from the [combined fixture](https://github.com/DeandreT/frico/pull/876).
Neither command needs that branch. Verify the two generated IMU digests
and the full CTrack set before and after compilation. In sorted filename
order the set digest hashes each basename, a zero byte and the binary
SHA-256 of that file. Require a fresh object for every CTrack C++ source.
The combined plugin has its own test pin. Rebuild every consumer together:
the publication now carries a startup term.

The combined probe supplies ideal optical reports, gravity and a constant
60 mm/s translation through the fusion API. At each moving publication
after the first accepted report, query offsets 0, 2, 4, 20 and 41 ms
from source time. Compare a synthetic lever-arm aim with analytic truth
and independently replay the signed lookup using the number of preceding
reports to reconstruct the ramp. Count the startup term once on translation
only. A detached angular-velocity case also checks a positive lookup
beyond the prediction stamp. Report the difference from omitting the term
as a sensitivity check. It cannot replace the original scheduled replay.

For the quiet case, change the optical anchor and check the IMU step
counter, held attitude and corrected position through 40 ms. Withhold
the next report to test expiry. Separately report loss and test hold,
tracking reset, reacquisition and motion. The injected reports bypass
camera solving, Runner scheduling, client requests and physical sensing.
The provider ABI check enumerates interfaces and tests rejection of an
unknown one in a separate process before the startup cases.

## Scope of both modes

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
