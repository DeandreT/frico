# Standalone Monado helper

The `device-tools` binary `standalone-session` installs as
`/usr/libexec/frico/pico4-monado-standalone` with mode `0755`. The separately
pinned GNU ARM64 client `/usr/libexec/frico/pico4-xr-identity` (`0755`) and
`/usr/lib/systemd/user/frico-pico4-monado.service` (`0644`) accompany it only
with `--include-standalone-session`. The unit has no `[Install]` section or
automatic activation. The base continues to exclude diagnostic executables.

The helper reads the installed root, checks the ordinary user and PICO 4
board, and checks the required runtime, device access and power telemetry.
Only the native board can reach bounded, read-only `systemctl show` queries
for the fixed fan and battery units. `--check` and `--dry-run` report
prerequisites and return `0` for ready or `2` for blocked. A normal
invocation reaches the fixed upstream wrapper only after every check
passes, using the allowlisted environment and forwarding arguments after
`--`. Failure to exec returns `126`. The installed CLI has no fixture-root,
board, clock, or system-service override. Its reports do not certify
rendering, tracking, scanout or physical thermal/battery safety.

## While the opt-in unit runs

After preflight, the launcher checks its own unified cgroup membership.
Under `frico-pico4-monado.service` it stays in the foreground and supervises
the fixed wrapper, which execs Monado. A direct invocation outside that unit
retains the original `exec` behavior and has **launch checks only**. Unknown
membership blocks launch. Neither reporting mode starts a monitor.

The manual unit uses `Type=notify`, `NotifyAccess=main` and a 90-second
start limit including preflight. After spawning the wrapper, the supervisor
starts power observation immediately and gives the client at most 60 seconds
of monotonic time. The wrapper uses `exec /usr/bin/monado-service`, preserving
its PID. The client waits for `$XDG_RUNTIME_DIR/monado_comp_ipc`, opens
`/usr/lib/libopenxr_loader.so.1` with the fixed Monado runtime manifest and
queries instance and HMD system properties without creating a session.

The client requires a recognized Monado runtime and an exact `Monado: PICO 4`
system. The same successful `xrGetSystemProperties` report must explicitly
advertise both orientation and position tracking. Missing properties or either
flag being false block startup. The diagnostic `--require-pico4` option
continues to check identity alone.
While that instance lives, the client requires a new connected Unix socket
at the expected path with `SO_PEERCRED` matching the foreground PID and
effective UID. It rejects inherited or ambiguous matching connections and
searches only descriptors 0–1023. The supervisor sends `READY=1` after
success, a protected power sample and a final check that Monado is alive.
Neither service child receives the notification socket variable.

Stock Monado can choose `Monado: Simulated HMD` after a failed sensor probe
or retain the PICO name with only IMU orientation if SLAM creation fails.
Both cases fail the startup check. Clients should wait for the unit start
job to succeed; the socket can appear earlier. These reported capabilities
do not establish ongoing tracking, actual poses, their provenance, SSC
streaming, Basalt convergence or rendering.

The supervisor reads battery capacity, status and temperature, checks both
system services and their main processes, and checks the fan daemon's
bounded state file every five seconds. It uses one reader with one request
outstanding. Each service query has a two-second limit. A stalled reader
gets five seconds in total; the supervisor then stops the child without
waiting on the reader or starting another. It never opens the fan UART.

- A reported 0% or temperature above 59.0 °C ends the session on that
  observation, even while charging or if another reading is missing.
  The driver caches temperature for about 30 seconds. Re-reading the
  cache cannot confirm a second measurement. The 58 °C warning and
  screen-off low-charge policy stay with the system guard.
- Twenty-five seconds of awake time without a complete healthy observation
  ends the session. This allows for the stock two-second service restart,
  ten-second RPM refresh and polling delay. Normal charging transitions
  and fan boost are valid. The fan's once-per-second publication must
  change and be within five seconds of wall time. Sleep, stale state,
  daemon errors and absent positive RPM at duty ≥30% cannot renew the
  deadline. Suspend pauses the monotonic clock; after wake the daemon
  must publish fresh awake state. The battery service has no heartbeat;
  its process and readable properties cannot prove forward progress.

After readiness the supervisor returns the child's exit code (128 plus signal
on signal death). Before readiness even a clean service exit fails startup.
Identity failure, timeout, failed notification or loss of protection stops
both owned children. They share one cleanup deadline: TERM, KILL after three
seconds if needed, and up to eight seconds total to reap before returning 2.
Ordinary unit stop
uses systemd's existing control-group termination and ten-second timeout.
The unit never restarts automatically. A separate XR client may continue
running after losing Monado. This guard cannot guarantee airflow, timely
kernel I/O or physical safety, and never controls system services or power.

The display check requires the default combined Phoenix DRM device. It
matches the primary and render character nodes to that DPU's sysfs
device numbers, checks access as the caller, and reads the primary's
connected DSI connector and advertised `4320x2160` mode. It separately
observes the pinned Adreno and bonded-panel bindings. Split GPU/KMS is
unsupported. These checks do not open DRM nodes or prove GPU
initialization, active mode, refresh rate or scanout.

The tracking, fan UART, and SLPI checks apply the same non-following
character-device and sysfs/Device Tree correlation without opening device
nodes. Tracking correlates `894000.spi` (`geni_spi`, `spi0` alias,
`spidev0.0`), `984000.serial` (`qcom_geni_serial`, `serial1`/`hsuart1`
alias, `ttyHS1`), `ac6a000.camss` (`qcom-camss`, at least four
caller-accessible CAMSS `video*` nodes excluding Venus, and one CAMSS
`media*` graph node), and all four `pico,phoenix-ov7251` tracking sensors
bound to `pico4-ov7251` with registered `v4l-subdev*` nodes. Cooling fan
protection also verifies the correlated `ttyHS1` character node without
requiring caller read/write access or opening the serial port. SLPI checks
`5c00000.remoteproc` (`qcom_q6v5_pas`, `state='running'`,
`recovery='enabled'`), the bound `qcom,fastrpc` SDSP rpmsg channel, and
the `/dev/fastrpc-sdsp` character device without requiring caller
read/write access; operator-run `hexagonrpcd` readiness and live QRTR IMU
streaming remain unverified.

## Offline asset

Use the cached locked dependencies, the installed AArch64 musl target and
the pinned nightly compiler `87e5904f5eb6398af6b22eac2802c78934260c48`
(`1.99.0-nightly`, LLVM `22.1.8`). Use private physical scratch outside the
checkout. Run from its physical checkout root. The recipe remaps the checkout,
Cargo registry, and compiler sysroot (including `rust-src`, when installed) so
the ELF reproduces across checkout, cache, and toolchain locations without
embedding host paths:

```bash
CHECKOUT=$(pwd -P)
CARGO_REGISTRY=${CARGO_HOME:-"$HOME/.cargo"}/registry/src
SYSROOT=$(RUSTUP_AUTO_INSTALL=0 rustc +nightly --print sysroot)
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
printf -v CARGO_ENCODED_RUSTFLAGS '%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s' \
  '-Zthreads=4' '-Clinker=rust-lld' '-Clinker-flavor=ld.lld' '-Ctarget-feature=+crt-static' \
  "--remap-path-prefix=$CHECKOUT=/frico" "--remap-path-prefix=$CARGO_REGISTRY=/cargo/registry/src" \
  "--remap-path-prefix=$SYSROOT=/rust" \
  "--remap-path-prefix=$SYSROOT/lib/rustlib/src/rust=/rustc/87e5904f5eb6398af6b22eac2802c78934260c48"
export CARGO_ENCODED_RUSTFLAGS
cargo +nightly build --manifest-path rust/Cargo.toml --package device-tools \
  --bin standalone-session --offline --locked --release --jobs 2 \
  --target aarch64-unknown-linux-musl --target-dir "$PRIVATE_WORK_DIR/cargo" \
  --config 'profile.release.strip="symbols"' --config 'profile.release.opt-level="z"' \
  --config 'profile.release.lto="fat"' --config profile.release.codegen-units=1 \
  --config 'profile.release.panic="abort"'
unset CARGO_ENCODED_RUSTFLAGS
export FRICO_STANDALONE_SESSION_BIN="$PRIVATE_WORK_DIR/cargo/aarch64-unknown-linux-musl/release/standalone-session"
make -C xr standalone-identity OUT_DIR="$PRIVATE_WORK_DIR/identity"
export FRICO_XR_IDENTITY_BIN="$PRIVATE_WORK_DIR/identity/pico4-xr-identity"
```

The client uses the XR GNU build with matching nightly `rust-src`, Zig,
libclang and Khronos headers. Its runtime dependencies are `libc.so.6`,
`libdl.so.2` and the dynamically loaded OpenXR loader. The supervisor stays
static musl. Every new `--include-standalone-session` stage checks the
supervisor, identity client and the
[current pinned DSP ELF](pico4-dsp-runtime.md#offline-build-and-staging)
(`FRICO_DSP_RUNTIME_BIN`). Only `--profile default` (including
`frico_native build`) installs the DSP helper. `--profile xr-core` and
custom package selections require it as an input and omit it from the overlay.
Read-only verification needs no local ELFs. It has independent
digest, byte-length, mode and ELF-role checks. It does not use the staging
environment variable or trust a digest merely because it appears in the
manifest. Previous Rust helpers and the historical Python helpers from
`0c68e48`, `07f2213` and `c9367b5` are recognized only for read-only
verification by their exact identities.

## Offline tests

Run as an ordinary Linux user with the installed pinned nightly, mold,
Bubblewrap, CPython 3.15.3, and (on x86-64) `qemu-aarch64`. Export
`FRICO_STANDALONE_SESSION_BIN` and `FRICO_XR_IDENTITY_BIN` as above and
`FRICO_DSP_RUNTIME_BIN` from the DSP recipe. Those inputs are also required by
`target/tests/test_staging_and_system_handoff.py` and
`native/tests/test_optin_integrations.py`. Target staging verification
and the native suite also use the usual `FRICO_RS_BIN` artifact verifier.
Only the standalone Python suite needs the standalone Rust test executable.

```bash
test_target=$(mktemp -d "$PRIVATE_WORK_DIR/standalone-libtest.XXXXXXXX")
RUSTFLAGS="-Zthreads=4 -Clink-arg=-fuse-ld=mold" cargo +nightly test \
  --manifest-path rust/Cargo.toml --offline --locked --bin standalone-session \
  --no-run --jobs 2 --target-dir "$test_target"
export STANDALONE_SESSION_TEST_BIN=$(find "$test_target/debug/deps" \
  -maxdepth 1 -type f -executable -name 'standalone_session-*')
test -x "$STANDALONE_SESSION_TEST_BIN"
PATH="$(dirname "$(rustup which --toolchain nightly rustc)"):$PATH" \
  TMPDIR="$PRIVATE_WORK_DIR" PYTHONPATH=target/src \
  python3.15 -B -m unittest discover -s target/tests -p test_standalone_session.py
```

To run the same suite against the ARM64 test executable, build the test
binary with `--target aarch64-unknown-linux-musl` and the same target
Rust flags as the release recipe. Select its executable from
`aarch64-unknown-linux-musl/debug/deps` within the private target directory.
On x86-64, the test driver uses `qemu-aarch64 -cpu cortex-a76` for it.

The suite builds its own synthetic roots and checks 56 authored
preflight expectations with libtest-only character-device metadata. The
real installed ELF must refuse regular and FIFO device placeholders in
Bubblewrap. Packaging tests check the exact historical registrations and
reject substituted bytes. No Git checkout or legacy helper source is
needed. The standalone production ELF has no fixture interface.

`make -C xr test-standalone-identity OUT_DIR="$PRIVATE_WORK_DIR/identity-test"`
exercises the host client with the installed Khronos loader and a mock whose
socket exists only for the instance lifetime. It covers the correct and wrong
peer PIDs, simulated and unknown headsets, unavailable properties and all
four tracking flag combinations. It checks the diagnostic CLI separately
with the same partial-capability fixtures. The Rust
guard tests exercise notification and cleanup separately.

### Installed lifecycle in an isolated ARM64 guest

With the pinned nightly toolchain on `PATH`, supply the Phoenix 7.2-15
FOSS `Image.gz` already pinned in `vm/manifests/holo_core_aarch64_preview.json`
and the exact release ELF. This separate proof requires Bubblewrap and
`qemu-system-aarch64` but is not required to run unittest discovery.

```bash
TMPDIR="$PRIVATE_WORK_DIR" PYTHONPATH=target/src \
  python3.15 -B target/tests/standalone_guest.py \
  --kernel "$PINNED_PHOENIX_IMAGE_GZ" --standalone "$FRICO_STANDALONE_SESSION_BIN"
```

The runner checks both kernel digests and boots a disposable initramfs
without network or host devices. Inert character-device metadata exists
only inside the guest. An unprivileged process runs the installed ELF
through readiness, dry-run, sanitized stub exec, and refusal cases.

### Staged readiness in an isolated ARM64 guest

The optional readiness mode takes a verified opt-in stage instead of
`--standalone`. Supply the manifest and overlay tree pins from the stage
owner and the digest of `usr/libexec/pico4/monado-service` from the verified
`pico4-session` payload. Use a paired `FRICO_RS_BIN`, the kernel above, Zig
and the installed OpenXR headers. The input directory needs the pinned Holo
`glibc`, `readline`, `ncurses`, `openxr`, `jsoncpp` and `gcc-libs` archives
from `vm/manifests/holo_core_aarch64_preview.json`, plus the base's Bash
hotfix from `steamframe/manifests/steamframe_systemd_257_foss.json`.

```bash
TMPDIR="$PRIVATE_WORK_DIR" PYTHONPATH=target/src:system/src:src \
  python3.15 -B target/tests/standalone_guest.py \
  --kernel "$PINNED_PHOENIX_IMAGE_GZ" --readiness-stage "$STAGE" \
  --manifest-sha256 "$MANIFEST_SHA" --tree-sha256 "$TREE_SHA" \
  --wrapper-sha256 "$WRAPPER_SHA" --holo-inputs "$INPUTS"
```

The runner reads the stage without changing it. Only the disposable guest
gets a fixture service and mock OpenXR runtime. The staged supervisor starts
the stock wrapper, which execs the fixture service. The staged identity
client loads the real GNU and Khronos libraries. Guest PID 1 checks process
ancestry, mapped libraries, the runtime's socket connection and the sender
of `READY=1`. It holds the property query open to catch premature readiness.
The timeout case waits for the production 60-second deadline. The guest
also injects an unsafe battery temperature while the query is blocked and
after readiness, then checks the shutdown reason and child removal.

The fixture uses synthetic devices, power observations, calibration and a
notification receiver. It cannot establish user-manager acceptance, stock
Monado startup on hardware, live tracking, pose provenance or physical safety.
