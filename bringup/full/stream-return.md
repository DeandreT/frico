# Bootloader return during a temporary USB root transfer

For a new volatile trial, build a separate `phoenix-root` with
`--features trial-stream-return`. Use a fresh private target directory so
the ordinary binary stays available. From the repository root:

```bash
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/full/Cargo.toml \
  --locked --offline --release --target aarch64-unknown-linux-musl \
  --target-dir "$WORK/trial" --features trial-stream-return --bin phoenix-root
```

Pass `"$WORK/trial/aarch64-unknown-linux-musl/release/phoenix-root"` to
`--init` in the [volatile root recipe](README.md#prepare). For return after
systemd starts, also include the independent
[root-status trial drop-in](../root-status/README.md#bootloader-return-for-a-future-full-root-trial).
Neither option activates the other. Existing media keep their original behavior.

Confirmed battery emergencies always power off directly, even if the transfer
also failed. PID 1 joins the monitor and checks once more before recovery.
If opening the initial USB stream or receiving and verifying the root fails,
PID 1 closes the stream and checks the Phoenix compatible strings and the exact
`bootloader` token in `/sys/class/reboot-mode/qcom-pon/reboot_modes`. The trial
requests Linux `RESTART2("bootloader")` once. If the checks fail or the syscall
returns, PID 1 powers off. The ordinary build powers off on transfer failure.
Storage-backed boot, installation and failures after successful transfer
remain outside this path.

USB disconnect alone does not establish Fastboot entry. A normal restart can
select the same installed trial again. Check the actual endpoint independently;
the trial never restores stock contents.

## Diskless ARM64 check

Use the generic kernel and BusyBox from the [ACM fixture](ACM.md). Build
`--example stream_failure` twice with the flags above in place of `--bin
phoenix-root`: once without the feature in `$WORK/default`, once with it in
`$WORK/trial`. Run:

```bash
release=aarch64-unknown-linux-musl/release/examples/stream_failure
PYTHONPATH=vm:src:. python3 -B bringup/full/stream_failure_guest.py \
  --kernel "$KERNEL" --work "$WORK" \
  --default "$WORK/default/$release" --trial "$WORK/trial/$release"
```

The example requires QEMU `virt` and both ends of `dummy_hcd`. It uses the
real ACM greeting, gzip decoder, zram receiver, failure handler and power-off
path. Only the guest example supplies synthetic mode lists and battery files.
After verifying the dummy controller, it bind-mounts a Phoenix compatible
string over the guest property to exercise the pre-ACM callback. The `virt`
control retains the original property.
It withholds payload bytes while hot or empty readings appear, checks the
59.0 °C boundary, and injects danger at digest failure and after a valid ACK.
The `virt` case
uses the physical compatibility check unchanged. A corrupt payload has a valid
gzip envelope and a wrong root digest. The runner distinguishes Linux's exact
restart argument and QMP reset from power-off, and checks the verified ACK
and zram contents for a valid transfer. This exercises no physical PMIC or
bootloader.
