# Trace LOGIN in a disposable graphical guest

Use this opt-in diagnostic only with the [offline seat](virtual-seat.md).
Keep the historical protocol pair together. Never apply the patch in a
checkout or install either copy on a physical target. Use an empty private
`WORK` directory, with the retained executable at `$WORK/original` and its
paired client at `$WORK/client.py`.

From the repository root, stage the original code first:

```bash
set -euo pipefail
rev=3664f443ba22bbd343997a2565eb8d6ebc8b9d40
src=$PWD/bringup/full
mkdir "$WORK/baseline" "$WORK/full"
git archive "$rev:bringup/root-status" | tar -xC "$WORK/baseline"
git show "$rev:bringup/full/feed.py" >"$WORK/full/feed.py"
cd "$WORK"
cmp client.py baseline/client.py
build() {
  RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
    cargo +nightly build --locked --offline --release --target aarch64-unknown-linux-musl \
      --manifest-path "$1/Cargo.toml" --target-dir "$WORK/$1-arm"
}
build baseline
cmp original baseline-arm/aarch64-unknown-linux-musl/release/frico-root-status
cp -R baseline observed
git -C observed apply "$src/seat-login-progress.patch"
python3 -B "$src/check_login_progress.py" "$WORK"
for d in baseline observed; do
  (cd "$d" && python3 -B -m unittest test_client)
  cargo +nightly nextest run --locked --offline --manifest-path "$d/Cargo.toml" \
    --target-dir "$WORK/$d-tests" -E 'test(one_pty) | test(login::)'
done
build observed
```

Stop on any mismatch. The generated host checks compare the original
and observed writes, return values and errors under the same simulated
clock. The PTY tests use generated records. Run them in separate nextest
processes: each test installs its own diagnostic sink. Only test builds
substitute empty system data to exercise the two skip paths.

In the private overlay, stage the observed ARM64 executable separately
as `/usr/libexec/seat-status`. In the last guest root-status drop-in,
clear `ConditionPathExists` and `ExecStart` as in the virtual seat recipe
and use `ExecStart=/usr/libexec/seat-status --guest-tty /dev/ttyAMA1`.
Keep the original gate, handback unit and observer. Load the private host
copy once and retain its progress even if the serial sequence fails:

```python
client = runpy.run_path(str(work / "observed/client.py"))
try:
    seat_serial.observe(vm, output, client)
finally:
    progress = client["progress"]
```

The caller owns the ordinary outer deadline, console, QMP and process
cleanup. Check shutdown separately. Never issue a recovery command after
a serial failure.

Each host login has its own list of `(elapsed_ns, stage, count)` records.
Count `request` and `retry` attempts separately from complete `sent`
frames. Sum `written` and `received` bytes. `reject` counts unmatched
complete lines; `match` precedes semantic parsing. `reply-timeout` carries
the buffered partial line length. Preserve the exception and last stage:
for example, `write-timeout` can follow earlier successful sends.

Guest console lines contain `LOGIN_PROGRESS`, microseconds since the
responder opened its diagnostic sink, and a fixed stage. A probe return
can include unknown fields. A skip means the existing condition excluded
that probe. `reply-done` means the tty accepted the write. Console writes
are nonblocking and best effort; missing markers cannot prove a stall.
The two clocks have independent origins and rates. Retries share a token,
and no token is recorded, so do not assign a dispatch to a particular
attempt or infer one-way latency. Keep only aggregate results and remove
private copies, traces and build outputs after review.
