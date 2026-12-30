# Phoenix full-root status and return

For a permanent installation, see the separate [local setup report](report/README.md).
It runs on demand without this service or a host connection.

This optional service runs in the temporary OS after the [root loader](../full/README.md)
executes systemd. Use the Frame profile with `usb-gadget.target` masked. The
loader closes its serial descriptor and moves `/dev` and `/sys`, including the
configfs mount, into the new root. The service reads `acm.root/port_num` under
`usb_gadget/frico-root` and reopens that `ttyGS` port raw, without echo or
the loader's input timeout. It never rebinds the controller. The standalone
diagnostic uses a different product and protocol.

For a guarded installed trial, the optional [two-start persistence
check](persistence.md) uses a separate service and a read-only status query.
The [setup updater observation](updater.md) compares Steam bootstrap log
growth with current-boot SteamOS updater reports.

## Add the overlay

From the repository root with a private work directory:

```sh
export CARGO_TARGET_DIR="$WORK/status-target"
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/root-status/Cargo.toml \
  --locked --offline --release --target aarch64-unknown-linux-musl
sh bringup/root-status/stage.sh \
  "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/frico-root-status" \
  "$WORK/status-overlay"
```

Pass `--overlay "$WORK/status-overlay"` alongside the other overlays to
`bringup/full/pack.py`. The unit starts with `sysinit.target` so it can report
while the OS is still starting. It skips machines without the loader's port.

## Optional Turnip check on the combined operator image

For a new image with the controller helper below, build the static binaries
as above, then stage **one** status layer in a fresh directory:

```sh
bin="$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release"
bash graphics/native/build.sh arm64 "$WORK/gfx"
sh bringup/root-status/stage.sh "$bin/frico-root-status" "$WORK/combined-status" \
  "$bin/pico-station" "$WORK/gfx/frico-gfx-check-aarch64"
```

Use `--overlay "$WORK/combined-status"` in place of the previous status
layer. Keep the PICO providers, [panel overlay](../graphics/README.md),
controller rules and any separately authorized UFS overlay. Use this
combination only on a trusted direct link: it includes pairing capability.
Use the matching `client.py`. Leave the port exclusive during root or UFS
transfers. After the initial status, take both login observations before
starting user tools. On the same open descriptor:

```python
print(client.login(fd))
# Observe again after allowing the session to settle.
print(client.login(fd))
print(client.services(fd))  # msm_render, cached bonded_panel and unit state
print(client.turnip(fd))
```

Alternatively, after login observations use `python3 bringup/root-status/client.py
"$ACM" --services --turnip`. `FRICO_OS_TURNIP <id>` accepts no options and
clears any reboot challenge. The reply is `FRICO_TURNIP_V1 <id> <stage>
<13 flags>`. Only fixed labels and `1`, `0`, `?` cross the link. The helper
runs for up to eight seconds as `steamos` with its supplementary groups,
system ICD discovery, no user home settings and no inherited Vulkan overrides.
It samples the installed stack independently of any running compositor.
It creates no Vulkan device, acquires no display and performs no modeset.

- `manifest` means the installed ARM64 Freedreno manifest is missing,
  unreadable or does not match the expected layout. `imports` means the
  library or a dependency failed immediate loading. `negotiation` means
  the ICD interface or entry points failed. `loader`, `extensions` and
  `instance` locate failures in the Vulkan loader, instance extension list
  or instance creation, including layer problems.
- `empty` means successful enumeration returned no GPU. `enumeration`
  means the call failed, which also happens without a GPU. Check `msm_render`,
  firmware and access. `other` means devices were found but none matched
  the [graphics policy](../../graphics/README.md) for integrated Qualcomm
  Adreno 650 with Mesa Turnip. `unknown` includes absent helper, timeout,
  crash or malformed reply. Status and a fresh reboot request remain separate.
- For `a650`, inspect each named extension. `direct_extensions_advertised`
  requires the graphics direct-display set **and** `VK_EXT_direct_mode_display`.
  A false value identifies incomplete support; null means incomplete evidence.
  The first four flags are instance-wide. The six device flags refer only
  to the matched GPU. Never infer device support from instance flags alone.
- `vk_display=false` means a successful Vulkan query saw no displays.
  `native_72` and `native_90` check 4320×2160 at the corresponding refresh
  across visible displays. Both false means mode queries succeeded without
  a matching mode. Null means unavailable evidence. Compare `bonded_panel`
  separately: cached DSI geometry does not establish refresh, Vulkan access,
  panel ownership, compositor connection or scanout.

### Optional packaged DXVK prerequisites

With a matching responder and [graphics helper](../../graphics/README.md#packaged-dxvk-prerequisites),
run `python3 bringup/root-status/client.py "$ACM" --dxvk`, call
`client.dxvk(fd)`, or pass `--dxvk` to [transfer.py](../full/README.md) for an
opt-in terminal check after `--vkd3d` and before return. The CLI drains
delayed STATUS replies before the
single query. Only add `--login` if you also want the login observation.
The responder clears any pending return challenge and runs only
`gfx-check --dxvk-status` in default hardware mode with Turnip's
unprivileged account, environment and eight-second deadline. An older packaged
`gfx-check` without `--dxvk-status` fails the helper step and yields `unknown`,
while an older responder without `FRICO_OS_DXVK` times out.

`FRICO_OS_DXVK <id>` takes no other arguments. The reply is
`FRICO_DXVK_V1 <id> <stage> <revision> <53 flags> <push bytes> <heap> <storage>`.
The revision identifies the packaged rules. The flags follow the fixed
`CHECKS` order in [dxvk.rs](src/turnip/dxvk.rs). `1`, `0` and `?` mean
true, false and unavailable. The client names missing and unavailable
checks separately. `a650` indicates a selected Turnip adapter;
`unavailable` can retain the loader check alone. `unknown` covers
helper failure, invalid output or an older responder timing out.

The default disables descriptor heaps, so the 256-byte minimum applies
even if the heap extension is advertised. Eight-bit storage is informational.
Only the bounded fields cross ACM. This query cannot establish DXVK
initialization, rendering or presentation.

For offline tests, set `FRICO_DXVK_REPORTS` to a private directory
containing `lavapipe-test.json` and `hardware.json` from the helper's
`--dxvk-status --mode` queries with only Lavapipe visible. The tests
check the genuine key set and hardware no-match, then use synthetic
adapter evidence to exercise every named position across the PTY.

### Optional vkd3d-proton prerequisites

On new combined images, after both login observations, use `client.vkd3d(fd)`
or `python3 bringup/root-status/client.py "$ACM" --vkd3d`. The single
`FRICO_OS_VKD3D <id>` request clears the pending reboot challenge and runs
the [hardware query](../steam-play/proton/D3D12.md#inspect-the-selected-linux-adapter)
with the same account, environment and deadline as Turnip. It accepts no
arguments beyond the request ID. No driver strings or logs cross the link.

`FRICO_VKD3D_V1 <id> <stage> <13 flags> <3 limits> <buffer>` uses `1` for
true, `0` for false and `?` for unavailable. `a650` means a matching adapter
was observed. `unavailable` means no selected adapter evidence; the loader
check may still be known. `unknown` covers helper failure, invalid output or
no matching reply (including older responders).

The client names each prerequisite under `required` and lists `missing`
and `unavailable` separately. `descriptor_set_path` reports whether sampled
images, storage images and storage buffers each reach 1,000,000 per stage.
These limits apply only on the descriptor-set path. `descriptorBuffer`
reports feature support alone. Neither runtime path selection nor D3D12
readiness follows from this query.

### Offline Turnip verification

For offline verification, run `bash bringup/root-status/test-turnip.sh
"$FRAME_ROOT" "$PICO" "$PROVIDERS" "$WORK/combined-status"` on the matching
private extracted Valve tree and trusted layers. The x86-64 bwrap fixture
uses QEMU user mode, no GPU, the image's original loader and display-info
sonames, and temporary masks for broken inputs. Keep private material local.

## Optional PICO controller first use

For a temporary root with a **trusted, directly attached operator**, add
`"$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/pico-station"` as the
third argument to `stage.sh` above. Use that layer in place of the ordinary
status layer. Include the [controller rules](../controllers/README.md),
driver, models, tracking and session layers. Keep the Frame firmware
programmer masked. The default two-argument staging leaves this helper out.
Anyone controlling the root cable can request pairing on an opted-in image;
the prompt below protects against operator error, not an untrusted host.

After the root transfer, wait for the `steamos` SteamVR session. Use the
same operator and port, with no other reader or transfer in progress:

```sh
python3 bringup/root-status/client.py "$ACM" --hands
```

Wake both controllers with a button and allow at least 20 seconds. Repeat
`--hands`. A controller bonded under PICO OS can reconnect without setup.
`connected` means the driver saw a connection. `away` means the driver
remembers a bond; check the battery and wake the controller. **`unknown`
does not prove a hand is unpaired.** A fresh home has no history of sleeping
controllers. The driver learns hands on connection and maintains
`~/.local/share/pico4/paired-controllers`. Keep that home; never seed or
delete this file to force pairing.

Only for a hand you know is missing, run one command and confirm the exact
hand when prompted. Listening can discard an unseen bond even on timeout.

```sh
python3 bringup/root-status/client.py "$ACM" --pair-missing left
```

Substitute `right` for the other hand. The helper checks again after a
20-second reconnect window and skips a known hand. After about 25 seconds
from confirmation, hold that controller's **Trigger + Home for six seconds**
within the 60-second listening window. Wait for the result before using the
port again. `paired` means the driver reported that hand paired and stopped
listening. Check the subsequent live states. A connection on the opposite
hand does not finish the request. Repeat separately only if necessary.

`unavailable` means the helper, driver socket or valid reply was missing.
Check SteamVR, station access and power. `busy`, `refused`, `noreply` and
`timeout` do not establish success. If the cable drops, the guest request
can still finish. If `stop-failed` appears, the radio may still be listening;
stop the session normally before continuing. Never blindly repeat a request.
The driver has no atomic “pair only if unbonded” operation. Avoid concurrent
pairing tools. The helper uses UID 1000 and only the driver's private
`SOCK_SEQPACKET` endpoint. It sends no unpair, direct SPI or reset commands.
The wire carries only fixed states, never controller serials.

### Getting a pointer

With neither controller connected, the PICO driver uses the headset pose
for the SteamVR laser. Aim with your head, tap **Volume Up** to select and
**Volume Down** to toggle the dashboard. This depends on SteamVR tracking,
the headset key grab and compositor bindings. The [driver starts the key
thread](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_hmd.c#L1899-L1917)
only after station setup and `ble_mcu` discovery, so this fallback cannot
compensate for a failed radio stack. A connected hand disables
head control. The station handles connections and camera sync; SLPI
`ble_mcu` supplies keys and IMU. The `pico_controller` compositor binding
uses aim for the pointer and trigger for left click. A station connection
alone proves neither tracking nor Steam setup interaction. The Frame
controller page is not the PICO radio pairing interface. The board's
`pico4-station` diagnostic can expose identifiers and tries direct device
access first for pairing. Use the socket-only helper for this procedure.

See the pinned [station protocol](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_station.h#L387-L407),
[bond and reconnect policy](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_pairing.h#L13-L45)
and [headset bindings](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4-hmd-vrcompositor-bindings.json).

## Optional installed references

The separate [UFS overlay](../ufs/README.md) adds a fixed, encrypted export
on this same connection. Without the helper the service returns unavailable.
The operator must finish the transfer before any other query and obtain a
fresh status challenge for reboot.

## Query the booted OS

Use a trusted direct connection. After `feed.feed(fd, stream, pin)` returns,
the same operator can call `client.status(fd, timeout=120)` on the same open
descriptor. `client.reboot(fd, timeout=10)` queries again, requests a normal
reboot and returns the state seen immediately before the request. Both calls
restore the descriptor settings. If the feeder has already closed, select the
current **Frico Phoenix root** ACM device and run one client at a time:

```sh
python3 bringup/root-status/client.py "$ACM"
python3 bringup/root-status/client.py "$ACM" --login
python3 bringup/root-status/client.py "$ACM" --services --audio
python3 bringup/root-status/client.py "$ACM" --reboot
```

`FRICO_ROOT_VERIFIED` covers the decompressed bytes in RAM. A fresh
`FRICO_OS_V1 pid1=systemd state=…` response requires `/proc/1/exe` to match
`/usr/lib/systemd/systemd` by device and inode and a successful live
`systemctl show --property=SystemState --value`. `starting` and `degraded`
are reported as observed. Even `running` says nothing about graphics, games,
timing or the health of a particular application.

The wire format uses ASCII lines terminated by LF. `FRICO_OS_STATUS <id>`
returns `FRICO_OS_V1 <id> pid1=systemd state=<state>`. The client generates
a fresh 16-digit hexadecimal ID to reject stale responses. The attached host
can send `FRICO_OS_REBOOT_NORMAL <id>` with the latest ID to request
`systemctl --no-block reboot`. The ID does not authenticate the host.
There is no shell, automatic return timer or confirmation of the next OS.
Observe the next boot separately. A timeout or disconnect is inconclusive.

### Bootloader return for a full-root trial

The [late failure diagnostic](late_trial/README.md) is a separate opt-in
for a pair of temporary installed boots. Return works without it.

**A normal reboot can select the trial again** if it occupies the ordinary
boot partition. Builds without trial opt-in support only normal reboot.
The [physical RAM trial](../../docs/pico4-stock-restore.md#ram-startup-and-interrupted-root-transfer)
returned to Fastboot with the opt-in service. Never substitute `--reboot`
for a failed trial return.

For a new trial only, build and stage the updated responder as above. Add
`etc/systemd/system/frico-root-status.service.d/trial.conf` inside that
new overlay before packing the full root:

```ini
[Service]
ExecStart=
ExecStart=/usr/lib/frico/root-status --allow-bootloader
```

The [pinned full Phoenix release](../../native/src/frico_native/pins.py)
has `POWER_RESET_QCOM_PON`, `REBOOT_MODE` and `INPUT_PM8941_PWRKEY` built
in. Its enabled PM8150 `pon@800` maps `mode-bootloader` to `2`. On the
ordinary ACM endpoint the responder also requires the exact `bootloader`
token in `/sys/class/reboot-mode/qcom-pon/reboot_modes` at startup.
The [diagnostic trial](../kernel/README.md) uses a separate PID 1.

After confirming systemd status, call `client.reboot_bootloader(fd)` on
the same exclusively held descriptor. The standalone client option is
`--reboot-bootloader`. The client sends `FRICO_OS_STATUS_BOOTLOADER <id>`
and requires `FRICO_OS_BOOTLOADER_V1 <id> pid1=systemd state=<state>`
before sending `FRICO_OS_REBOOT_BOOTLOADER <id>`. A normal challenge
cannot authorize this command or vice versa. A new status replaces the
previous challenge. A wrong request or either UFS export clears it.
Unsupported services time out without a normal reboot fallback.

The service runs `systemctl --no-block --reboot-argument=bootloader reboot`.
The client returns the observed pre-request state. Confirm the actual
bootloader separately: Linux cannot guarantee PMIC persistence or how
the bootloader will handle the restart. This request does not restore
the boot partition.

## Passive Bluetooth readiness

Only a temporary diagnostic built with `--features bluetooth-probe` and
running with bootloader return enabled accepts `FRICO_OS_BTREADY <id>`.
The feature is off by default and excluded from `display-test`. On a
matching connection, `client.bluetooth(fd)` sends one strict request
(eight seconds, no retries). Like other trial observations this clears
any pending return challenge. No transfer schedule requests it.

`FRICO_BTREADY_V1 <id> <five bits>` uses `1`, `0`, `?` for true, false,
unknown (Python `None`), in order:

- `registered`: the fixed local HCI controller directory exists in sysfs.
  A missing class or dangling link is unknown.
- `bluez_owned`: the system bus reports an existing BlueZ name owner.
- `powered`: `Adapter1.Powered` at the fixed local adapter path, queried
  only after positive registration and ownership checks.
- `soft_blocked`, `hard_blocked`: independent rfkill flags. Only a single
  Bluetooth switch directly under that controller qualifies. Missing,
  ambiguous or incomplete classification leaves both unknown.

Both bus calls run as the ordinary Frame account with activation and
interactive authorization disabled. There is no privileged fallback.
Failure, denial or timeout gives unknown for the affected read. Success
does not establish graphical session permissions or pairing capability.
These sequential checks can race state changes. They do not establish
firmware health, radio traffic or accessory operation. The probe never
lists peers, reads pairing stores, scans, or requests a settings change.
During rfkill registration, reading `soft` can complete synchronization
that the kernel already queued (Phoenix 7.2-15, `net/rfkill/core.c:750–759`).

## Battery and fan snapshot

On a matching image, `client.power(fd, timeout=10)` sends one
`FRICO_OS_POWER <id>` request. `transfer.py --power` samples after both
login observations; `client.py --power` samples once on an existing full
OS connection. Omit the option on older images.

`FRICO_POWER_V1 <id> <capacity> <status> <temp> <duty> <rpm> <flags>`
uses `?` for unknown fields or bits (JSON null). The battery supply's
`capacity_percent` (0–100), `status` (`charging`, `discharging`,
`not-charging`, `full`) and `temp_decicelsius` (tenths of °C, accepted
range −500 to 1500) are independent. These are parsing bounds, not
operating limits.

The three flags describe `/run/pico4-fan/state.json`: `fan_error`,
`fan_sleep`, `fan_fresh`. Freshness uses the daemon's wall timestamp,
allowing five seconds of age and 0.1 seconds of rounding ahead. Flags
describe the recorded sample even when stale. Only a fresh, awake record
with explicit null error and measured `fan_rpm` (including zero) can
report `fan_duty_percent`. The daemon's `duty` is the last acknowledged
setting in live mode; dry runs also set it but never measure RPM. Neither
the snapshot nor unit state proves airflow or thermal safety. This query
starts no service and clears any pending reboot challenge.

## Observe graphical login first

On images with login support, call `client.login(fd)` before probing user
services or audio. The CLI runs `--login` after status and before either of
those optional checks, regardless of argument order. For a second observation,
repeat the login query before starting any user tools. Earlier images still
support their original requests; omit `--login` on those images.

`FRICO_OS_LOGIN <id>` returns `FRICO_LOGIN_V1 <id>` with four fixed unit
records (`sddm`, `user_manager`, `logind`, `gamescope`) and six flags:

- `can_graphical` is logind's `CanGraphical` for seat0.
- `sddm_session` requires a local, non-closing steamos user session on
  seat0, registered with logind by SDDM or its autologin service. A greeter,
  remote login or `runuser` session does not count. This identifies a
  registered session; it cannot diagnose individual PAM modules.
- `graphical_session` also requires Wayland or X11. `graphical_active`
  requires such a session to be active on the seat.
- `gamescope_notify_ready` checks whether the notification-based
  `gamescope-session.service` is active and running. `gamescope_main`
  independently checks that its main process belongs to the expected user
  and executes the installed Gamescope binary. The unit allows notifications
  from its children. Neither flag proves that frames reached a display.

The probe reads the system manager first. It queries logind only while
running. It queries Gamescope only through the existing user manager's
private socket when `user@1000.service` is active and running. It uses no
PAM login, user bus activation, session launcher or unit start. A skipped
or unavailable observation yields `unknown` or null. No account names,
session IDs, process IDs or journal text are returned. Values are sampled
in sequence and can change during startup.

## Display and crash evidence

Use the matching responder and `client.py` with `--display`. The standalone
client takes one login and display sample. During a [root transfer](../full/README.md#transfer)
the host calls `client.display(fd)` immediately after **each** login on the
original connection. `FRICO_OS_DISPLAY <id>` takes no arguments beyond the
request ID. The host accepts a single matching `FRICO_DISPLAY_V1` reply
within 30 seconds. No listener, service change or capture is required.

- Compare `MainPID`, `NRestarts` and monotonic main start/exit times (µs
  since boot) for Gamescope, SteamVR and Steam. Zero can mean no current
  process or no timestamp. `ExecMainCode` 1 means exit, 2 signal and 3
  core dump; read it with `ExecMainStatus`. A repeated result can describe
  one exit. An external start need not increase the automatic restart count.
- `signatures` lists matches from the current boot. `last_fatal` and
  `last_fatal_us` identify the latest recognized fatal body in Gamescope's
  service output, including X11 abort, runtime version mismatch, dummy
  texture, headless commit and Vulkan failures. `vk_result` preserves a
  signed result for those Vulkan calls (−1 host memory, −2 device memory,
  −4 device lost). Orderly X11 shutdown has a separate marker. Compare
  `xwayland_exit_us`, `x11_io_abort_us` and `main_abrt_us` with unit times.
  Children inherit the stream and two Xwayland instances may run.
- `gamescope_core` and `xwayland_core` give the latest matching journal
  report's PID, signal and monotonic report time. Reporting can lag the
  fault. Compare the PID to earlier samples. The responder requests only
  selected metadata for those executables in the Gamescope user unit.
  It never opens a core file. Neither journal text nor paths leave the OS.
- Each journal read covers at most 512 selected records and 1 MiB, with
  a four-second timeout and one-second kill grace. `boot-tail` means the
  tail included Gamescope service or manager evidence; `empty` means none
  was recognized. `unavailable` means the service log query failed.
  Missing signatures and null crash records are inconclusive. Old markers
  can persist after recovery or fall outside the tail.
- `panel` summarizes `frico-pico4-panel.service`. The responder checks the
  `msm_dpu` DSI connector's connected and enabled states and advertised
  4320×2160 mode. `bl_power` is the requested power setting (0 unblank,
  4 power down). The write-access check uses the session account and its
  configured groups without writing. Neither sysfs nor readiness confirms
  light, display acquisition or presented frames.
- `worn` and file age in seconds describe the last recorded state, which
  can outlive its producer. The volatile marker's wall-clock age is unknown
  if negative, greater than boot time including suspend, or unverifiable.
  Smaller clock changes can still distort it. `station_socket` checks only socket type, UID
  and mode. The VR process flags check non-zombie user processes by name;
  `monado_mapped` checks the server's driver mapping. None establishes
  tracking or controller connectivity. Compare available RAM and total/free
  swap (KiB) with changes in the system-wide `oom_kills` counter.

These are sequential observations. Missing fields stay unknown. During
transfer, `--return-on-unavailable` with an explicit bootloader return
allows later samples after a display journal failure and preserves a
nonzero result. A timeout or malformed reply still stops the transfer.

## Optional Sharp panel history

On a future matched responder, use `client.panel(fd)` or the standalone
`client.py "$ACM" --sharp-panel` after transfer. Keep a single port reader.
`FRICO_OS_PANEL <id>` cancels a pending return and takes no other arguments.
There is no automatic query. A missing or malformed response fails the
single request (4.5 s deadline).

`FRICO_PANEL_V1 <id> <before> <after> <enabled> <journal> <prepare0> <prepare1> <wake0> <wake1>`
reports the latest retained event of each kind independently per link.
Each slot is `?` or `source_us/received_us/read|error|short`. The
[Sharp driver](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/panel/panel-pico4-ls026b3sa.c#L128-L282)
reports preparation after sending its initial sequence. A failed power-mode
read still witnesses that stage. Wake reports come from a separate unblank
path and may repeat. `read` on wake describes the final register read only;
`short` means zero bytes on that read. Never pair independent slots into
an assumed attempt or infer enable, delayed work, scanout or light.

The query selects the current boot, kernel transport, kernel facility 0,
priority 6 and the primary `mipi-dsi` device. The [DSI name](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/drm_mipi_dsi.c#L149-L156)
uses the [DSI0 host](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/arch/arm64/boot/dts/qcom/sm8250.dtsi#L4862-L4865)
and [channel zero](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts#L705-L715).
Require both `+mipi-dsi:ae94000.dsi.0` and the exact
`panel-pico4-ls026b3sa ae94000.dsi.0:` [device prefix](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/base/core.c#L4946-L5023).
No identifiers or messages leave the device.

History covers a selected tail of at most 128 records and 128 KiB
(1.5 s plus 0.2 s kill grace). `limited` means the record cap was reached,
`tail` a shorter nonempty result, `empty` no returned records, `unavailable`
failed or ambiguous evidence. The unique MSM DSI `enabled` read follows
the query, bounded by device monotonic microseconds. A missing connector
leaves that bit unknown; journal failure preserves the DSI sample. Events
can arrive late, fall outside the tail or be lost. Silence cannot exclude
preparation.

The paired client prefixes `FRICO_OS_PANEL <id>` in the same write with
`FRICO_OS_PANEL_REASON <id>`. This line cancels any return challenge and
produces no reply. Only an immediately following PANEL with the same ID
can append one reason to `unavailable ? ? ? ?`. Older responders ignore
the prefix; older clients receive the original eight fields. The query
count, deadline and failure status stay the same.

When present, `journal_reason` in the host JSON distinguishes:

- `boot` (boot ID unavailable) or `clock` (invalid DSI time bounds);
- `spawn`, `io`, `exit124` (timeout wrapper status 124), `query` (other
  unsuccessful exit) or `size` (byte or record limit exceeded);
- `export` (invalid framing or encoding), `duplicate` (repeated field),
  `identity` (missing or mismatched attribution), `message` (unrecognized
  driver record), `stamp` (missing or invalid time), `boottime` (conflicting
  source clocks) or `order` (invalid timestamp ordering).

The reason describes the failed check only. All four history slots stay
unknown. No journal text, subprocess diagnostics or device IDs are returned.

For more detail use `client.panel_order(fd)` or `--sharp-panel --sharp-order`.
In the same write the host prepends `FRICO_OS_PANEL_ORDER <id>` immediately
before `FRICO_OS_PANEL_REASON <id>` and `FRICO_OS_PANEL <id>`. All three
IDs must match. The extra prefix cancels a pending challenge, makes no
query and has no reply. Older peers still return `order` or no reason.
Only this opt-in replaces `order` on matched peers. The first rejected
event in export order wins. For simultaneous failures use this precedence:

1. `source-regression`: source precedes the previous event's source.
2. `receipt-regression`: receipt precedes the previous event's receipt.
3. `source-ahead`: source exceeds its own journal receipt timestamp.
4. `receipt-future`: receipt exceeds the start of the DSI read.

Equality passes. These comparisons identify a failed predicate, not its
cause. In particular `source-ahead` does not prove a future event.

[Journald](https://github.com/systemd/systemd/blob/v258/src/journal/journald-kmsg.c#L196-L285)
preserves the printk stamp in `_SOURCE_MONOTONIC_TIMESTAMP` and may also
label it `_SOURCE_BOOTTIME_TIMESTAMP`. `__MONOTONIC_TIMESTAMP` measures
receipt. The [printk clock](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/kernel/printk/printk.c#L2296)
uses `local_clock()`. Its name in the journal alone gives no skew guarantee.
Only compare consecutive disabled samples from a known uninterrupted boot
with a justified clock error bound. `client.intervening_prepare(a, b,
same_boot_clock_error_us=bound)` returns positive link witnesses strictly
inside the gap after allowing for that uncertainty, with receipt before
the second observation. Without that bound, after reconnect or suspend,
or for overlapping or missing evidence, leave ordering unknown. Never
substitute host times or journal receipt alone.

## Early SteamVR and Steam evidence

`--startup` requires `--display` on both host commands. Use the matched
`client.py`, `transfer.py` and static responder. The existing service
executes the same `/usr/lib/frico/root-status` binary (mode 0755) for two
bounded reads. No unit, group, log forwarding or driver changes are needed.
Older responders ignore the request; a timeout ends the transfer before
return. The standalone command takes one sample. The [transfer command](../full/README.md#transfer)
uses the original exclusive descriptor and samples between logins.

`FRICO_OS_STARTUP <id>` clears pending return challenges. The host accepts
one matching `FRICO_STARTUP_V1` reply within 4.5 seconds. Each helper gets
1.5 seconds plus 200 ms kill grace. `file_probe` and `system_probe` report
helper availability separately. During transfer an explicit helper failure
is incomplete; use `--return-on-unavailable` with `--reboot-bootloader` to
continue through the remaining observations and return with exit 1.
Missing individual sources stay unknown. A malformed or lost reply stops
the run. Nothing starts or repairs a session.

Read the numbered records in order. Keep the first failure even when
later samples show a different process or successful startup.

- `journal_first` and `journal_last` cover the first and last 192 selected
  entries this boot from Steam, SteamVR and its log forwarder. Each gives
  up to three ordered marker runs with monotonic milliseconds. `null`
  means unavailable, `[]` means no recognized event in that window.
  `core_query` covers a separate tail of 256 Steam and SteamVR core metadata
  records. Each class reports its earliest and latest matches in that tail
  (PID, signal, report time in ms). Classification uses executable basename
  or command name. No core contents are read. Each query caps output at
  512 KiB. Reports can lag exits and overlapping windows repeat events.
- The file helper runs as `steamos` (UID 1000 with configured groups).
  It reads only single-link regular files owned by that user under
  `~/.local/share/Steam/logs`, without following symlinks or crossing mounts
  beneath `/home`. `vrstartup`, `vrserver` and `vrcompositor` refer to
  `.txt` files; `_previous` reads `.previous.txt`. `steam_output` reads
  `steam_output.log`. These labels describe filenames, **not boot or
  attempt identity**. `age_s` is file modification age, not event time.
  These files can predate boot. Exclude ages spanning a wall-clock correction.
  Missing or rejected files yield null. The helper reads up to 128 KiB per
  file (first and last 64 KiB for larger files), skipping lines over 4 KiB.
  It keeps the first and last three marker runs when necessary and marks
  skipped events and middle bytes. No paths or log text go on the wire.
- `vr_init_307` means an invalid compositor connection response, distinct
  from HMD absence (108) and interface rejection (105). Compare startup,
  driver load, permission, pipe, direct surface, swapchain, assertion and
  present-wait markers with the core timeline. Steam display-open and GLX
  errors, repair, extraction and no-space markers are observations only.
  Both `steam.service` and `steamvr.service` can invoke the Steam health
  check. Journal source `steam` or `steamvr` identifies the emitting unit.
  With queued repairs, the exact stdout line `Frico: Steam repair requested`
  records `repair` for either service. Only Steam pre-start preparation
  emits `Frico: unpacking Steam repair` (`unpack`). The separate missing
  sentinel notice and completion line consume no slots. The first and last
  three events can miss intervening attempts; requests may coalesce or
  precede an unpack in another boot. Neither marker proves success.
  With the stock helper, `repair` includes a missing install
  sentinel or backup preparation. `unpack` includes an attempted **or
  failed** unpacked reset. First launch and recovery after repeated
  failures can produce the same pair. Neither proves success or a retry
  loop. Compare distinct timestamps with Steam exits and restart counts.
  Files may rotate more than once between reads. No marker proves a frame.
- `primary_read/write` and `render_read/write` check access to matching
  `msm_dpu` device nodes without opening them. Compare with the compositor's
  open descriptor flags and Gamescope's native `vrclient.so` mapping.
  The system probe checks UID 1000 and `/usr/bin/gamescope` under both
  `gamescope` and the Wayland loop's `gamescope-wl` task name. With exactly
  one qualifying live Gamescope leader and a nonempty, readable maps snapshot
  within the size limit, the flag is `true` if the native path appears and
  `false` otherwise. No qualifying leader, multiple qualifying leaders, or an
  empty, unreadable or oversized maps snapshot leaves the flag unknown.
  Access and open descriptors do not establish DRM master or acquisition.
  Compare up to two live Xwayland PIDs and start times (boot ms) with Steam
  failures. `shm`, `home`, `tmp` and `var` report filesystem type, available
  KiB and free inodes where meaningful. A snapshot can miss brief exhaustion.

## Investigate a dark display

Use `client.services(fd)` and `client.audio(fd)` sequentially on the same
open descriptor. Each takes an optional timeout in seconds (default 30).
The CLI prints the PID 1 check first, then any requested summaries as JSON.
Status and reboot work independently of either probe. If a summary times
out, a separate `reboot(fd)` still makes its own fresh status check.

`services` returns `ActiveState`, `SubState`, `Result` and `ExecMainStatus`
for these fixed groups:

- `display_manager` follows `display-manager.service` (SDDM on Frame).
  `gamescope`, `steamvr` and `steam` query `gamescope-session.service`,
  `steamvr.service` and `steam.service` in the steamos user manager.
- `imu`, `fan` and `battery_guard` query `pico4-imu-ready`, `pico4-fan`
  and `pico4-battery-guard`.
- `persist`, `wlan0`, `wifi_mac`, `network_manager`, `wpa_supplicant`,
  `resolved`, `hci0`, `bluetooth_mac`, `bluetooth` and `iwd` cover the
  persistence service, radio device units, address setup and network
  services. An inactive alternative supplicant is normal.

`missing` means systemd returned `LoadState=not-found`. `unknown` means
the probe could not establish a recognized value. `failed` is a manager
observation. `ExecMainStatus` is null without a recorded process exit.
Interpret `Result` alongside activity: an inactive service can have a
default result of `success` without ever starting.

`msm_render` checks for a DRM character device matching the sysfs device
number on the `msm_dpu` driver. `bonded_panel` checks for a connected DSI
connector advertising the combined 4320×2160 mode. These read-only checks
do not force detection, open the GPU or establish visible output.

`audio` returns the three state strings for `frico-pico4-{adsp,audiopd,audio}`
and `wpctl_ok`, `speaker_present`, `speaker_default`, `mic_present`,
`mic_default`, `auto_null_present`. It runs `wpctl status -n` as steamos
(UID 1000) with `XDG_RUNTIME_DIR=/run/user/1000`. Only exact PICO speaker
and microphone nodes in the sink and source lists count. Unknown booleans
are null. Default routing does not prove playback or capture.

`FRICO_OS_SERVICES <id>` and `FRICO_OS_AUDIO <id>` return fixed-order
`FRICO_SERVICES_V1` and `FRICO_AUDIO_V1` records with the same ID. No
caller-supplied unit, command, filename or user is accepted. Probes return
only selected states, exit codes and flags. They omit logs, account and
device identifiers, network addresses, profiles and raw audio listings.

## Optional dashboard initialization history

For a matched temporary engineering build, stage the normal dashboard
with [the opt-in initialization producer](../controllers/controls/README.md#optional-native-initialization-evidence)
(`--observe-init`). Build the responder with `pico-init` and the existing
`--allow-bootloader` guard, without `display-test`. Neither option enables
the other. Ordinary dashboard builds emit no such evidence.

On the already checked, exclusive root-status descriptor, use
`client.pico_init(fd)` with the matching `status_observations.py`. No
additional host file is needed. Make this optional observation once after
the timed windows and terminal probes. Check the same endpoint before and
after it. `FRICO_OS_PICOINIT <id>` cancels any pending challenge; use a
fresh challenge for return. There is no discovery, retry or fallback.
The host enforces one absolute eight-second deadline. The responder runs
one journal query (four seconds plus one second kill grace, 128 KiB).

The scope is **boot-tail**. Select the last 64 current-boot stdout-transport
records for UID 1000 and `frico-pico-controls.service`. This transport
includes stderr. Read the stream without a message filter so split lines
and later invocations remain visible. Use the last contiguous invocation,
even when it has no markers. Require Python 3 executable attribution and
one stream for its markers, nondecreasing monotonic journal stamps and an
initial `begin`. Reject split records, reappearing invocation IDs, reused
marker streams and ambiguous attribution. At the row cap require a visible
invocation boundary. A restart, missing metadata, log loss or rotation can
hide evidence. No live service lookup is made; a retained attempt cannot
identify the currently running dashboard.

`FRICO_PICOINIT_V1 <id>` carries either `missing`, `ambiguous`, `malformed`
or `unavailable` alone, or these fixed fields:

```text
coverage compositor instance-list instance device-list device output diagnostic end
```

`?` is unknown. Lists carry `state/bytes/tokens`; the decoder retains
token counts only for valid and empty lists. A single trailing separator
is allowed by the producer. Output carries `state/adapters`. Diagnostic
distinguishes an unavailable observation export, loader or enumeration
failure, absent Qualcomm device and missing graphics queue. No names,
handles, identifiers, journal text or timestamps cross the port.

`complete` means the observed path reached its expected terminal marker,
including explicit failures. `partial` preserves a valid prefix or an
ordinary fallback open without full measurements. Output can follow failed
device creation. Even `end=opened` establishes neither texture submission,
visibility, continued operation nor Proton compatibility. All valid replies
are informational; malformed wire data and transport failures remain strict
errors. The observation does not change the trial verdict.

## Optional presentation summary

Only for a separate temporary installed diagnostic, build the normal
responder with `present-summary` and keep the existing guarded
`--allow-bootloader` service. Stage the matching `client.py`,
`status_observations.py` and `transfer.py`. Add `--present-summary` to
`--installed-trial --display`. It makes one strict one-second request
after the display window and other terminal probes. The existing tracking
and PSI2 slots retain their deadlines. No persistence request is implied.
This option does not install the layer or prepare its storage.

`FRICO_OS_PRESENT <id>` cancels any pending challenge. The reply
`FRICO_PRESENT_V1 <id> <first> <replacement>` describes the two claims
in the [v1 producer contract](https://github.com/DeandreT/frico/blob/c931a59969d53d60d8a2ed6e29d50ce46cb791c8/xr/driver/tests/present/README.md).
Claim order cannot identify a service invocation, process or restart.
The reader checks the UID 1000 private tmpfs directory (0700) under
`/run`, pins each single-link regular slot (0600, same owner, eight
little-endian bytes), compares two bounded reads and rechecks identity
and metadata. Read after the attempts stop. A stable pair cannot prove
the producer finished or prevent a subsequent change.

Missing, invalid, unstable and unknown results carry no phase evidence.
`phase-race` suppresses both phases. `truncated` means the observation
budget closed; otherwise completion is unknown. Each `observed` claim
lists only classifications seen through the first unsuccessful wait
inclusive and later, with the first failure's policy if available.
Missing flags imply no conclusion. `rt` means FIFO/RR. `run8` and
`run64` concern consecutive equal counter reads, `cpu` suffixes denote
caller CPU milliseconds, and only `rt50` and `rt90` join those CPU
thresholds with RT at a sample. `next` refers to the next same-chain
read following a wait. A timeout can include a poll. Neither aggregate
activity nor a long run proves a watchdog crossing or its cause.

The user-owned hints never control a return or its verdict. Even two
unavailable slots allow the independent fresh challenge. Transport or
framing failures retain the existing strict failure handling.

## Optional PRESENT2 polling evidence

For a matched engineering responder, enable `present-poll` and the existing
`--allow-bootloader` guard without `display-test`. This feature and
`present-summary` are independent. Neither prepares or activates the
[v2 producer](https://github.com/DeandreT/frico/blob/f35510956a1a3949cbb1cea806d0b3f3e98ae963/xr/driver/tests/present/poll.md).
Use matching `client.py` and `status_observations.py` on the exclusive,
already verified descriptor. `client.present_poll(fd)` makes one strict
request under an absolute one-second deadline. There is no discovery,
retry, v1 fallback or automatic transfer request. Check the same endpoint
before and after the call. As with v1, use a fresh return challenge.

`FRICO_OS_PRESENT2 <id>` clears any pending challenge. Its reply is
`FRICO_PRESENT2_V1 <id> <first> <replacement>`. The suffix versions this
reply grammar. Only `0xa2` words under `/run/frico-present-v2` qualify.
Both slots use the v1 ownership, pinning and stable-read checks above.
Read after attempts stop. The two reads cannot establish finality, an
atomic pair, writer identity, service order or a crash association.

Each claim is `missing`, `invalid`, `unstable`, `unknown`, `lost` or
`overlap` without measurements, `unknown/<budget>` without call evidence,
or `observed/<budget>/<flags>/<equal-other>/<equal-rt>/<poll-other>/<poll-rt>/<mixed-other>/<mixed-rt>`.
Budget is `unknown`, `time`, `waits` or `reads`. Each milestone is `?`
or the highest credited caller CPU threshold in milliseconds (10, 50, 90).
Flags follow set bits 0–20 in order, joined by hyphens:

```text
wait returned zero timeout error entryrt returnrt interrupted cpu10 cpu50 cpu90
counter read changed broken switch policy equal poll rt other
```

`entered` without a recorded return leaves the outcome unknown. Only a
recorded first wait return with neither error nor timeout yields `ok`.
First-wait CPU includes interrupted waits. `read` records a counter return;
`changed` and `broken` can refer to later reads. Group milestones distinguish
equal successful reads, zero-timeout waits returning timeout, and mixed
prefixes. Each credits one sampled policy class with unchanged voluntary
switch count. Separate flags or thresholds need not share an interval.

Lost accounting or another caller within the window discards the claim.
Expiry, including a late foreign caller, preserves the prefix. The five
second, 256 wait and 4,194,304 counter limits bound producer observation;
an open budget says nothing about completion. Later unreturned calls can
be invisible. Caller CPU includes intervening work, policy changes can
escape sampling and voluntary switches only approximate watchdog resets.
Neither missing nor positive evidence establishes continuous RT execution,
a watchdog crossing, signal origin or presentation outcome. Valid replies
are informational; framing and transport failures remain strict errors.

## Controller tracking detail

Stage `status_observations.py` beside `client.py` for display, startup and
tracking requests. The minimal ACM and seat clients use only the standalone
operations in `client.py`.

Build the normal responder with `tracking-detail` and use the matching
client and transfer script. Add `--tracking-detail` to `--display --startup
--tracking --tracking2` for ordinary Basalt. For a stock trial also build
`stock-tracking` and replace `--tracking2` with `--stock-tracking`.
The selectors do not switch trackers. Default and display-test responders
ignore both new requests. No changes to HANDS or startup are required.

`FRICO_OS_TRACKING3 <id>` uses the two interval queries below, including
controller reports in the lifecycle search. `FRICO_TRACKING3_V1` keeps
the last 16 events per lane to leave room for both hands within 1,024 bytes.
`FRICO_OS_STOCK2 <id>` pairs the existing feed sample with one joint
journal query. `FRICO_STOCK2_V1` adds the window start and both summaries
to the stock reply. Both requests replace one 4.5-second slot. Each
helper retains the 1.5-second timeout and 0.2-second kill grace.

Only TRACKING3 can extend `ph/ms` to `ph:speed:disagreement/ms`.
The matching client exposes `speed_cm_s` and `velocity_disagreement_cm_s`
on that `runaway-hold` event. Both are unsigned integers (0–65535) from
the same [driver warning](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_hmd.c#L438-L441),
which already rounds to two decimal places in m/s. Older replies and
unrepresentable pairs keep the bare marker and omit both fields. Zero
disagreement can also mean no comparison was available. The warning
does not identify a tracker generation, stillness or which guard fired.

Read `controllers` alongside the headset evidence. The
[driver](https://github.com/overpressure/packages/blob/a7886717/phoenix/pico4-monado/pico4_ctrack.cpp#L79-L118)
emits `INFO [log_status]` every 250 submitted LED sets. Monado's
[Linux logger](https://github.com/Nyabsi/monado-starvr/blob/3b450e37b624f5edea366492ee2d267d673a35aa/src/xrt/auxiliary/util/u_logging.c#L392-L449)
writes stderr. Accept only current-boot UID 1000 `steamvr.service`
stdout journal records. The separate `vrserver` forwarder carries
OpenVR events. `sets`, `solved` (processed with a head transform) and
`imu_timeouts` are shared totals. `left` and `right` describe the runner's
last reported state: tracked, IMU samples for the interval, matched LEDs
and inliers. If solved is zero or did not advance across consecutive
reports, both hands are unknown. These fields do not measure accuracy,
drift, connection, or the age of an individual optical solution.

`slamd` accepts only root `pico4-slamd.service` stdout with identifier
`pico4-slamd`. The [daemon](https://github.com/overpressure/packages/blob/a7886717/phoenix/pico4-slamd/pico4-slamd.c#L970-L1029)
keeps a copy of journal stderr. Compare its cumulative `sets_fed`,
`imu_fed`, combined skip count and positive-confidence `tracked_poses`
with feed publication progress. `longest_gap_tenths_ms` covers only the
last daemon reporting period. Increasing consumption with zero tracked
poses means no positive result observed in that daemon lifetime.
`loss_rows` count reported confidence transitions from one to zero;
`restart_rows` count watchdog restart attempts in the window. These
attempts retain daemon counters. No observed loss row cannot rule out loss.

Times use device monotonic journal receipt in `[start_ms, sample_ms)`.
`age_ms` is relative to the head sample, not sensor time. The latest
report older than one normal 30-second slot is stale. Missing, ambiguous,
malformed or truncated evidence stays unknown. A capped 128-row search
must reach before the interval. Stream changes and counter regressions
mark a reset; gaps break continuity. Compare totals only across continuous
samples within one epoch and feed generation. No raw messages, stream
identifiers, positions or orientations leave the responder.

## Tracking milestones

`FRICO_OS_TRACKING <id>` replies `FRICO_TRACKING_V1 <id> unavailable` or
`FRICO_TRACKING_V1 <id> <sample_ms> <head> <tail> [class/first_ms/last_ms ...]`.
The strict client uses a single 4.5-second deadline. This separate request
clears any pending reboot challenge and leaves STARTUP V1 unchanged.

For UID 1000 in the current boot, two journal searches take the oldest
and newest 128 candidate records (256 KiB each, 1.5 seconds plus 0.2
seconds to kill each helper). `limited` means the cap was reached;
`ok` means fewer records. Failed, malformed or oversized reads are
`unavailable`. An empty successful window has no matching markers.
Times are observed bounds in these windows, in device `CLOCK_MONOTONIC`
milliseconds. They can include previous launches; the middle may be
missing. Absence is inconclusive.

The [pinned driver](https://github.com/overpressure/packages/tree/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado)
uses `steamvr.service` stdout (`steamvr`): `imu-request`, `imu-lost`,
`imu-back`, `sensor-worn`, `sensor-off`, `tracker-start` (Basalt banner),
`first-set` (first complete set submitted), `set-rejected`, `fusion-start`
(first accepted fusion), `fusion-gap` (reacquisition), `position-hold`,
`tracker-reset` and `test-reset`. Silent fallback may leave no marker.
The forwarded `steamvr-logs.service` journal identifier `vrserver` supplies
`pose-thread` and `adapter-worn`/`adapter-off`. Only the latter two follow
the pose callback. Neither thread start nor presence establishes position
tracking. Even an accepted fusion event cannot establish continuity or
tracking quality. The responder exports no message text or sensor values.

## Tracking intervals

Build the normal responder with `--features tracking2` and select
`--tracking --tracking2` in the [transfer](../full/README.md). Default
and `display-test` builds ignore `FRICO_OS_TRACKING2 <id>`. The new request
clears the reboot challenge and uses the same deadline, sources and helper
limits as TRACKING. Both searches take the newest candidates, separately
for lifecycle and camera events, so rejection bursts cannot evict wear or
fusion markers.

`FRICO_TRACKING2_V1 <id> <start_ms> <sample_ms> <lifecycle> <camera>`
uses device monotonic journal times in `[start_ms, sample_ms)`. The first
interval starts at boot. The responder cuts each interval before searching
and advances even if a helper fails. A clock failure returns `unavailable`
instead of an interval. A changed boundary (including a responder restart)
flags a gap. `ties` and `start_marker` describe only retained events.
Repeated start markers may span launches; no process identity
or continuous wear is inferred.

Each search returns `unavailable` or `coverage/observed` followed by up to
24 newest `code/ms` entries. `ok` means fewer than 128 candidates, `limited`
means 128 reach back before the interval, and `gap` means the cap may hide
its beginning, including ties. `observed` counts recognized rows in the
interval before reply clipping. The client reports `omitted` and flags gaps
on clipping or unavailable evidence. Equal milliseconds have no implied
order. Even `ok` cannot rule out missing, buffered or rotated messages.

The client distinguishes sensor and adapter transitions, IMU recovery,
runaway hold, correction after a gap, re-anchor, automatic and test reset
requests and VIT reset failure. A request cannot confirm success. Camera
events distinguish inconsistent exposure or analog gain across cameras,
counter mismatch, adopted offset, timeout, scene stall and capture restart
reason. Basalt's throttled IMU and frame replacement notices indicate
queue pressure; their frequency cannot quantify losses.

In the pinned `pico4_slam.c`, `push_group` reports Basalt scene mailbox submission
1 and every 250 thereafter. The client compares the driver's current scene
settings to the default exposure limit (400 lines of 19,069 ns) and analog
gain limit (248, or 15.5×). These fields cannot verify applied settings or
runtime limits. The stock tracker returns after `stock_publish` before this
summary. Its separate `to pico4-slamd` message is excluded, so stock settings
and submission age are unknown through this observation.
`submission_age` compares the rounded `latency` in ms (monotonic time minus
the first scene frame's grouping key, SOF less half exposure) to one nominal
25 Hz scene period (40 ms); negative values are unknown. This excludes the
controller LED stream, digital gain and IMU offset. Neither these categories
nor synchronization errors establish darkness, texture, pose age or
motion-to-photon latency.

## Stock tracking

The optional `stock-tracking` feature adds `FRICO_OS_STOCK <id>` only to
normal builds. It clears the reboot challenge. Select `--tracking
--stock-tracking` on the [transfer](../full/README.md) to replace the usual
tracking request within its original 4.5-second slot. The observer neither
activates the [stock trial](https://github.com/DeandreT/frico/blob/5b5b57be/bringup/full/stock-join.md)
nor reads the journal.

`FRICO_STOCK_V1 <id>` returns `unavailable` on clock failure, otherwise:

```text
sample_ms cdsp_unit listener daemon cdsp feed generation camera imu poses pose_age confidence heartbeat
```

The first three states come from one system-manager query (1.5 seconds,
0.2-second kill grace, 4 KiB) for `pico4-cdsp`, `pico4-cdsprpcd` and
`pico4-slamd`. The CDSP oneshot can remain completed after a failure of
the DSP itself. `cdsp` separately samples the remoteproc named `cdsp`.
Unit state, remoteproc state and feed are sequential observations.
An active listener or daemon cannot establish DSP execution.

The driver and daemon share the [public PCO4FED7 layout](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-slamd/pico4_slam_feed.h)
(overpressure contributors, BSL-1.0). The responder pins the fixed
`/dev/shm/pico4-slam` file, checks regular root:video 0660 tmpfs metadata,
exact size, magic and version 1, then uses positioned reads. It reads only
the first 48 bytes and the latest published timestamp and confidence.
It rechecks the first 40 bytes across the read (up to three attempts)
and verifies the path still names the same file. The heartbeat is advisory:
the [daemon](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-slamd/pico4-slamd.c#L769-L775)
updates it even while waiting. `recent` means less than one second old.
Short reads or persistent churn yield unknown evidence. There is no atomic
snapshot across producers.

Generation zero means waiting. The first nonzero generation, a changed
generation, replacement or a counter regression establishes a baseline.
Across comparable observations, `advancing` means the publication count
increased; `stationary` means it did not. Camera counts represent complete
scene sets. Progress cannot establish consumption or continuity.
Pose slots lack generation tags. Only a later publication with a positive
sample timestamp after the baseline and no later than the observation
qualifies for age and confidence. A rising pose count with an untrusted
timestamp also gives `unknown` for pose progress: a previous generation
can still publish an in-flight result. No published result in a comparable
interval gives `absent`; retained or ambiguous results give `unknown`.
The [driver threshold](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-monado/pico4_slam.c#L1710-L1732)
is **positive confidence and age strictly below 200 ms**. The two fields
are independent. Age uses device `CLOCK_MONOTONIC` nanoseconds before
rounding the observation time to milliseconds. Neither stale output nor
zero confidence proves a held position, lighting condition or latency.

## SteamVR startup evidence on a dark display

On a new image with this responder, use `client.steamvr(fd)` or
`python3 bringup/root-status/client.py "$ACM" --steamvr` on the trusted
link. Omit the option on older images. The CLI still asks for status first.
This request reads the system journal directly without opening a user
session, querying a GPU or starting SteamVR. It clears any reboot challenge.

`FRICO_OS_STEAMVR <id>` returns `FRICO_STEAMVR_V1 <id> <scope> <flags>`.
`boot-tail` covers up to the last 512 current-boot journal entries across
the two UID 1000 user units below. The query has a four-second timeout,
one second to kill and a 1 MiB output limit. `unavailable` means the query
failed or exceeded a limit. Each flag is `1` (reported, JSON true) or
`?` (unknown, JSON null), in this order:

- `platform_rejection`: the explicit SM8650/SM8250 fatal message on
  `steamvr.service`'s journal stream. The packaged selector executes
  `vrstartup` with inherited output. This marker depends on the message
  reaching that stream; the file scraper alone cannot establish it.
- `direct_enabled`, `direct_surface`, `hmd_swapchain`: `vrcompositor`
  reported direct mode enabled, a nonzero direct surface handle or a
  positive swapchain image count, respectively. Feature discovery alone
  sets none of these.
- `direct_failure`: `vrcompositor` reported no direct display or failed
  to create the direct surface.
- `hmd_not_found_108`, `ipc_307`: `vrstartup` reported HMD not found or
  an invalid compositor connection response. IPC 307 gives no cause.

The last six markers come from native journal messages sent by
`steamvr-logs.service`, identified by the log filename stem. The shipped
forwarder starts at EOF, skips `.previous.` files and strips recognized
timestamps and severity tags. Rates, rotation, restarts, missing metadata
and the bounded tail can hide evidence. These are reports from user
software. **Different attempts can set different flags in one response.**
No ordering, latest attempt or live state is implied. All nulls can also
mean an empty journal. Silence never establishes platform acceptance.
Even a reported swapchain does not establish a present or panel scanout.

### Compositor SIGXCPU limits

`client.xcpu(fd)` or `client.py "$ACM" --xcpu` requests one current-boot
journal tail. The strict `FRICO_OS_XCPU <id>` request clears any pending
return challenge. Allow eight seconds. The helper has a four-second timeout,
one second to terminate, a 256 MiB address-space ceiling, 64 KiB output
and 8 KiB per row. No message, core, environment or command line is requested.

`FRICO_XCPU_V1 <id>` carries `unavailable` (query or framing failure), or
`candidates verified` followed **only for `1 1`** by
`reported_us cpu_seconds rt_us`. Counts cover at most eight retained rows;
eight means capped. Zero says nothing about lost or delayed reports.
The fixed filter selects native coredump journal reports for UID 1000,
`steamvr.service`, the packaged ARM64 `vrcompositor` executable and comm,
and signal 24. Verification rechecks these fields, the collector executable
and its socket service instance. Repeated or non-scalar fields, missing
sender evidence or conflicting matches prevent selection. Multiple candidates
remain ambiguous even if only one verifies.

Time is the journal's device monotonic report time in microseconds or
`unknown`. Each pair is `soft/hard` with decimal values or `unlimited`;
`absent` means missing metadata or row, `unusable` means elided or malformed
data, and `ambiguous` means repeated limit rows. The CPU pair uses seconds,
the real-time pair microseconds. These are report-time snapshots: the kernel
can advance a soft limit before collection, even past hard. They establish
neither earlier limits, scheduling grants, signal source, invocation nor
cause. No RT promotion is attributed.

### Compositor abort callers (matched images only)

`client.aborts(fd)` or `client.py "$ACM" --aborts` requests one anonymous
summary. Ordinary requests never run this query. The strict request
`FRICO_OS_ABORTS <id>` clears a pending reboot challenge. Allow eight seconds.
`FRICO_ABORTS_V1 <id>` carries `unavailable` (client `None`) or eight decimal
counts: `reports missing truncated unusable ambiguous usable abort_chain perception`.

The middle five partition the last 16 matching reports this boot. The query
requires the native systemd core message ID, UID 1000, `steamvr.service`,
SIGABRT, `vrcompositor` comm and the packaged ARM64 executable. The parser
also checks the reporting system unit and matches the victim PID in the
message. Missing means a selected report lacks a trace. An absent report
cannot be counted. Zero reports cannot rule out a crash.

- Truncated includes the core truncation flag, elision, a missing architecture
  trailer, or reaching the first thread's frame cap. Unusable includes a
  malformed sequence or no recognized abort chain. Ambiguous includes repeated
  fields, conflicting evidence and an unresolved caller.
- `abort_chain` requires ordered libc pthread kill, raise and abort symbols
  starting at frame zero of the first dumping thread. `usable` additionally
  requires a named immediate caller. `perception` counts only an adjacent
  `oc_fatal_error` or `oc_assert_failure` in `libArcturusPerception.so`.
  These local names may be unavailable. Other named callers may be wrappers;
  no count identifies a platform check, another attempt or the underlying cause.

This relies on Phoenix's [dumping thread first](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/fs/binfmt_elf.c#L1873-L1895),
elfutils 0.191 note order and [systemd 257.7 formatting](https://github.com/systemd/systemd/blob/v257.7/src/shared/elf-util.c).
Only the first thread contributes callers. Module inventories, offsets and
other messages never supply evidence. A silently incomplete unwind can hide
frames even in a well-formed report.

The query uses `--all` with a fixed field list to avoid JSON's 4096-byte
elision. It requests no dump or dump filename. The journal reader has a
256 MiB address-space limit and a four-second timeout with one second to
exit. Failed queries, incomplete JSON lines and output over 8 MiB discard
the whole result. No journal text or identities cross the protocol.

### Platform rejection detail (matched images only)

Use `client.platform(fd)` or `client.py "$ACM" --platform`. In `transfer.py`
add `--platform` to `--steamvr` for one strict request after the ordinary
SteamVR query, outside the sampling windows. Allow eight seconds for the
reply. Like other observations it clears a pending reboot challenge.

`FRICO_OS_PLATFORM <id>` returns `FRICO_PLATFORM_V1 <id>` followed by
proc compatible, proc model, sysfs compatible, sysfs model, coverage,
rows, skipped, matches, classes, first and last. The responder reads only
`compatible` and `model` under `/proc/device-tree` and
`/sys/firmware/devicetree/base` (4096 bytes per property). The two views
can alias. Compatible lists preserve order with `/` separators (up to eight
entries); the first element is the leading string. `unavailable` denotes
a failed read, `empty` an empty value and `malformed` invalid or oversized
data. These are the responder's observations at query time. They cannot
establish what a process read in its own namespace or at launch.

The independent current-boot tail uses the same time and byte limits as
STEAMVR, selecting only UID 1000 `steamvr.service` stdout. `limited` means
the 512-row ceiling was reached; even `tail` cannot establish completeness.
On `unavailable` all six journal values are `?`. Skipped rows include
unreadable messages, split lines and unrecognized fatal framing. Zero
matches means no selected, classifiable record. Classes are the sorted
distinct labels across matches. First and last give `monotonic-us/class/journal_exe`
in journal receipt order by device clock (ties retain input order); all
three fields are `?` without matches. Only exact trusted `_EXE` paths under
`/opt/steamvr/bin/linuxarm64/` yield `vrstartup`, `vrserver` or
`vrcompositor`; otherwise `journal_exe` is `unknown`. This is journal
metadata only. Inherited stdout can retain the stream opener's executable,
and forwarded text can carry a relay's metadata. It establishes no actual
writer, originating PID, launch or association with a core.

After removing terminal SGR colors and an optional leading `❌ `, the
fixed fatal must start the line. The exact stem ending in `got platform`
alone means `empty` (no visible payload): journald can strip trailing
whitespace. A payload requires a literal space after the stem. The parser
removes `. Maybe a new device to be added to the supported list?` only
once, at the very end of that same message. Plain values still work.
The model's terminating NUL ends the `%s` substitution without appearing
in the output. A newline in the model can split stdout; the parser never
joins rows. A plain value alone cannot distinguish those cases, and
`empty` cannot distinguish an empty model from a read failure.
The remaining text and device-tree strings
use the same exact labels: `phoenix` (`pico,phoenix`), `pico4`
(`PICO 4 (phoenix)`), `virt` (`linux,dummy-virt`), `deckard`
(`valve,deckard`), `sm8250`, `sm8650`, `kona` and `kona-mtp` (each with
`qcom,` prefix), `bare8250` and `bare8650` (`SM8250` and `SM8650`).
Other printable text, including unfamiliar punctuation, becomes `other`.
No unknown strings, journal identifiers or paths cross the link.

## Tests

Run `cargo +nightly nextest run --manifest-path bringup/root-status/Cargo.toml --locked --offline`
and `python3 -B -m unittest discover -s bringup/root-status`. The PTY test
uses the existing feeder, a synthetic state and the actual client and parser.
It stops before calling systemctl.

For an optional private transport check, use only synthetic files in a
disposable directory. Load the shipped `steamvr_logs_to_journald.py` with
its `inotify_simple` module and set `journal_sock` to one end of a private
Unix datagram socket pair. Call `add_watch_recursive`, append timestamped
`[Info] - ` lines to `vrcompositor.txt` and `vrstartup.txt`, and pass the
inotify events to `handle_event`. Collect the binary journal fields from
the other end. Keep the forwarder away from the host journal and real logs.

In a diskless ARM64 guest, wrap those fields in journal export records
with synthetic timestamps, the guest boot ID, UID 1000, user unit
`steamvr-logs.service` and transport `journal`. Supply a separate synthetic
fatal on `steamvr.service` with transport `stdout`. Import with
`systemd-journal-remote --split-mode=none` into the guest's volatile
journal. Use the static responder's `--guest-tty` and `client.steamvr(fd)`
directly. Check direct reports, errors and unknowns separately, including
wrong UID, other unit and previous boot controls. This exercises message
transport and filtering with supplied metadata, without a live session.

Run `bash bringup/root-status/test-station.sh "$WORK/status-overlay/usr/lib/frico/pico-station"`
to exercise the optional ARM64 client against a synthetic station in a
private namespace, including a reconnect during the real wait interval.

For a `linux,dummy-virt` guest with a second serial port, add the following
guest-only drop-in at `etc/systemd/system/frico-root-status.service.d/guest.conf`
and pull the unit into the test boot with `Wants=frico-root-status.service`.
Keep the guest running for the client's `--reboot` request. Use the second
port's host PTY, separate from the console.

```ini
[Unit]
ConditionPathExists=
[Service]
ExecStart=
ExecStart=/usr/lib/frico/root-status --guest-tty /dev/ttyAMA1
```

For the trial control, insert `--allow-bootloader` before `--guest-tty`
and use `client.reboot_bootloader(fd)`. Only the QEMU endpoint omits the
Qualcomm registration check. Use real systemd as PID 1, `panic=0`, QEMU
`-no-reboot` and QMP. Require shutdown target activation, filesystem
unmounts, `Rebooting with argument 'bootloader'.`, then the kernel line
`reboot: Restarting system with command 'bootloader'` and a QMP `SHUTDOWN`
with `guest=true`, `reason=guest-reset`. The ordinary control must reject
the trial challenge and log `reboot: Restarting system` without an argument
after a fresh normal request.
