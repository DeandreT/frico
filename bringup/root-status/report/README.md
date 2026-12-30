# Local Phoenix setup report

From a terminal in the existing `steamos` session, choose one scope:

```sh
frico-setup-report --current
frico-setup-report --previous
```

Both commands read the system journal under the caller's permissions.
The command requires real and effective UID 1000. It does not grant access,
start a service, request an update or save a report. A working desktop and
permission to read the system journal are separate requirements. Neither
Fastboot return path provides a terminal. If setup blocks access, the command
cannot help until a local session is available.

## What the report means

* **Boot selection.** Require a visible system record for the current kernel.
  `--previous` selects the preceding visible retained boot, which may skip a
  lost boot. Both queries use that same boot ID. No ID is printed.
  Unavailable includes denial, missing tools, timeout and overflow. No data
  means a successful query found no usable rows. A partial tail may omit
  evidence; even an uncapped tail depends on permissions, logging and retention.
  A hard power loss can lose the final records or the entire boot.
* **SteamOS.** [Updater](../updater.md) rules select root `atomupd.service`
  and `rauc.service` reports (128 rows combined, 256 KiB). Failures and retry
  progress can coexist. A slot lookup error need not mean an installation
  failed. These markers cannot explain a dialog or establish activation.
* **Compositor.** The [XCPU](../README.md#compositor-sigxcpu-limits) filters
  cover eight candidate reports at most (64 KiB). Only a single verified
  signal-24 report can show monotonic report time and soft/hard limits.
  CPU time uses seconds and real-time timeout uses microseconds. These
  snapshots cannot establish the cause. No core is opened.
* **Only with `--current`:** the existing `bootstrap_log.txt` tail (64 KiB)
  under `/home/steamos/.local/share/Steam/logs` is **undated history**.
  Neither an old file nor a replacement establishes the boot or attempt.
  The command ignores rotated siblings. The live volume setting comes from
  the launch environment of the current `steam.service` main process (128 KiB
  maximum). This can be a launcher. It does not prove how Steam handled a
  key. The command skips `wpctl` unless the user manager reports
  `pipewire.service` active. If the service exits between that check and
  connection, socket activation can still restart it. The Steam setting
  remains independent. The default sink reports the `wpctl` scalar and mute flag;
  it cannot recover earlier volume or establish audibility.

## Optional full-build overlay

From `bringup/root-status`, use the existing nightly ARM64 musl toolchain,
locked offline dependencies, a separate target directory and a fresh overlay.

```sh
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --release --locked --offline --target aarch64-unknown-linux-musl \
  --target-dir "$TARGET" --features setup-report --bin frico-setup-report
install -Dm755 "$TARGET/aarch64-unknown-linux-musl/release/frico-setup-report" \
  "$OVERLAY/usr/bin/frico-setup-report"
```

Use `--overlay "$OVERLAY"` in the permanent full build. The only file is
`private/usr/bin/frico-setup-report` in the archive. The static command uses
Frame's `/usr/bin/{timeout,prlimit,journalctl,systemctl,wpctl}`, procfs,
`openat2`, the existing user manager and PipeWire. Individual sources can
be unavailable independently. No root-status layer, unit or new storage is
needed. Check the final archive delta and fit during assembly.

For synthetic checks, run `cargo +nightly nextest run --locked --offline
--features setup-report --bin frico-setup-report`. Tests use generated files,
records and command replies, without querying a live session.
