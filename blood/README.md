# PRESENT2 claims in Blood

`frico.present` is an optional, standard-library-only decoder (`caps: []`).
Use `decode` on the two claims after the request ID in a
[PRESENT2 reply](../bringup/root-status/README.md#optional-present2-polling-evidence).
It accepts at most 1,024 bytes, with one space between claims and no newline.
`project` accepts one already-read little-endian `u64`. Both paths validate
observed prefixes with the same rules.

```blood
let c = frico.present.decode("observed/time/wait-zero/?/?/?/?/?/? missing")?
let assert .Observed(p) = c.first
assert p.first_wait() == .Entered
assert p.budget() == .Time
assert c.replacement == .Missing
assert frico.present.project(0xa280040000000005) == c.first
```

`invalid` is a legitimate claim. Malformed text fails with `frico.present.Error`.
`Unknown`, `Empty` and `Expired` preserve `unknown`, `unknown/unknown` and
`unknown/time` respectively. `encode` writes canonical claim text. A discarded
prefix cannot recover its original bits.

The slots record claim order only. Entry without return leaves the outcome
unknown. Window milestones describe credited caller CPU thresholds; they do
not establish elapsed time, presentation success or shared intervals.

## Offline comparison

From `blood/` on x86-64 Linux, use Blood 0.0.27 with its matching standard
store, Clang, Python 3.11+, nightly Rust via rustup and mold. Set `TMPDIR`
to a writable, executable scratch directory outside the checkout.

```bash
set -eu
work=$(mktemp -d "$TMPDIR/present.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export BLOOD_DB="$work/store" BLOOD_OFFLINE=1
blood --frozen check
blood --frozen lint
blood --frozen test --engine vm
blood --frozen test --engine vm --seeds 128
blood --frozen build parity.main -o "$work/parity"
python3 -B ../bringup/root-status/compare_present.py "$work/parity"
```

The separate `parity` consumer uses standard I/O for generated cases.
The [runner](../bringup/root-status/compare_present.py) compiles the constants
and pure projection functions from [poll.rs](../bringup/root-status/src/present/poll.rs)
in scratch. It compares word projections, then checks text acceptance,
canonical output, first calls, budgets and windows against
[the Python decoder](../bringup/root-status/status_observations.py).
The corpus samples bit mutations and malformed payloads. It does not cover
every word, capture files, transport deadlines, a guest or hardware.
