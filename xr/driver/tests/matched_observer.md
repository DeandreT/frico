# Diagnostic for the optical validity candidate

`matched_observer.py OUT` composes the diagnostic in a new disposable
directory. Run `bash OUT/frame_return.sh LOCAL_PACKAGES MONADO_TARBALL`
with private `TMPDIR` for the public host controls. This uses the original
generated histories and checks their expected strict failures. It also
compiles the observer translation unit with both by-value interposers.
Run `python3 -IB OUT/frame_runner_cases.py` for variable-rate ledger
joins, including a bad SDK grant that must leave replay and callback
records available for independent scoring.

The generated `frame_elapsed.py` uses the combined transition, checks the
original tree, applies the validity patch, then checks the corrected tree.
It patches the SteamVR provider after the cleanup repair. The native and
guest source extractions use the same tracker transition. The shared
header asserts all field offsets, 320-byte size and 16-byte alignment for
every consumer, including the predictor and `Runner::pose_at` wrappers.
Rebuild in fresh directories. Never reuse objects from the earlier layout.

For a future authorized comparison, the uninstrumented corrected build
needs its own reviewed `corrected.pin` before adding calibration and locked
hooks. The observed build needs a separate `runner.pin` for staging.
Both contain decimal size, SHA-256 and ELF build ID in that order. The
historical combined and observed pins cannot identify either new build.

## Reading the evidence

`LOCK` and its `REC` row record the published or selected state before
the request guard. The predictor records the guarded copy, including its
original source time. `DISPATCH` adds that copy's recovery stamp and the
aim function's handled result and flags. The reader joins by query number
and verifies the guard independently. A negative ordinary report revokes
position; a later generation must carry a source newer than its accepted
exposure. That recovery stamp must persist until the next ordinary miss.
A stale request changes only the copy. Callback age uses SDK
entry time, even when the request itself was timely.

An unhandled aim enters the controller placeholder path. A handled aim
can carry tracked position, inferred position, orientation alone, or no
valid components. For orientation alone, check the connected, invalid
`Running_OutOfRange` callback against the aim quaternion and rotate the
returned world angular velocity into controller coordinates. The origin
chain may synthesize a translation. Ignore invalid translation and linear
velocity. These checks establish conversion fidelity only; they cannot
establish that an application can use an invalid SDK pose.

Physical darkness uses callback time. A selection before the miss can
still fail that test even if it finishes after the miss. Causal attribution
uses the locked generation. Keep the independent optical acceptance,
confirmation, timing, coverage, peer, signed replay, truth, cadence and
unload verdicts, including failures.
