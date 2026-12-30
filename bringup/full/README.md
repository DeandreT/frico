# Phoenix system root

The default profile below streams a temporary root. For local startup and
persistent `/home` and `/var`, see [storage-backed Frame](STORAGE.md).
For the optional pre-storage checkpoint see [permanent return](PERMANENT-RETURN.md).

This route uses the full Phoenix kernel and a separate Android v2 boot image.
The shutdown diagnostic remains independent. Use a private working directory
and trusted, verified local inputs. Keep all filesystem images, firmware,
session data, generated files and console logs private.

## Wake the headset

If SteamVR put the display in standby while Linux kept running, putting
the headset back on can wake the display through the wear sensor. If you
briefly pressed Power to suspend Linux, press Power briefly again to wake
it. Wearing the headset alone won't resume Linux. A [two-second hold](../power/README.md)
requests shutdown. Physical suspend and resume remain unverified on Phoenix.

## Prepare

For both standard PICO 4 profiles, use Bash at the repository root. Set
`WORK` to a new absolute private directory outside the checkout and export
`FRICO_RS_BIN` to the paired Rust artifact verifier. Use a pinned native bundle,
its matching board-layer export and the independently recorded manifest digest.
`ROOT` is a whole aligned filesystem image (up to 6 GiB), **not** a disk with a
partition table. The Btrfs profile assumes the Frame recovery root, subvolume 5.

```bash
set -euo pipefail
umask 077
export PYTHONPATH=vm:native/src:system/src:board:target/src:steamframe/src:src:.
RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/full/Cargo.toml \
  --target-dir "$WORK/target" --target aarch64-unknown-linux-musl --locked --offline --release
INIT="$WORK/target/aarch64-unknown-linux-musl/release/phoenix-root"
```

Follow [standard PICO 4 assembly](ASSEMBLY.md) in the same shell to stage
the inputs and define `common`. The session layer alone omits the Frame
driver, providers and hardware services. For [persistent state](PROVISION.md)
skip the next block.

## Streamed media

```bash
gzip -1nc "$ROOT" > "$WORK/root.gz"
python3 bringup/full/pack.py "${common[@]}" \
  --overlay bringup/memory/overlay --output "$WORK/media"
```

Use Python 3.12+, AOSP `mkbootimg` and `unpack_bootimg`. By default the loader
must decompress `Image.gz`; `--raw` packages the unpacked ARM64 Image. The
header offsets are loader metadata. Readback verifies the header and payloads;
it cannot establish loader placement or device acceptance.

`--firmware` takes an already verified stage whose `usr/` contains only the
runtime payload. Initramfs `/lib` points at its library tree for early probes.
Repeat `--overlay` for trusted root-relative session, provider and service trees.
These merge with the firmware tree; conflicting entries fail. Directories use
0755, files 0644 or 0755, and symlinks retain their targets. The merged tree
overrides the board's `/overlay`, which overrides the read-only OS. A tmpfs
upper provides writable `/etc` and `/var`. Frame uses a fresh tmpfs `/home`
and stock home creation. The packer replaces the stock `home.mount` with
a tmpfs unit matching the mount PID 1 made. Keep this unit loadable: masking
it can prevent systemd from starting the graphical target. The replacement
has no Frame partition or filesystem-check dependencies. The profile also
disables the offload target and the stock `/var/log` and `/var/tmp` bind
mounts, which would otherwise populate `/home` before compression starts.
The Frame profile masks `usb-gadget.target` so udev cannot start a second
gadget on the controller already bound to the initramfs ACM function.
Use [verified PICO CV exclusion](CV.md) to prepare and check the selected
filesystem and mask `dsp_service.service`. The earlier `--cv-excluded`
remains a manual, mask-only option for separately verified graphical RAM
roots. It does not inspect or change the supplied filesystem.
The two 3 GiB tmpfs ceilings share actual RAM with the compressed root,
applications and swap. All volatile changes disappear on shutdown.

For the Frame client's first unpack, the command above uses a
[compressed writable home](../memory/README.md) in RAM. The stock
home creator and client updater still run against `/home`.

The [Frame startup policy](frame-session.md) also excludes Frame-only board
programming and checks for the virtual camera before starting its forwarder.

## Isolated display control

Use only for a deliberately assembled, volatile Frame display trial.
Build **both** `phoenix-root` and `frico-root-status` with the additional
Cargo feature `display-test`. Keep the trial's existing stream-return
choice. Stage the [status overlay and trial drop-in](../root-status/README.md#bootloader-return-for-a-full-root-trial)
as usual. Keep the power and panel overlays. Pass `--display-test` with
the trusted ARM64 graphics helper to `pack.py` when building the streamed
Btrfs image. Do not add session fixtures, login overrides, alternate
targets or a state image. Omit optional interactive tools and UFS capture.

The packer adds a private default target, masks graphical login and user
managers, and includes a fixed initramfs opt-in. Only the matched RAM init
creates the boot marker after verifying the stream and target. The normal
multi-user power services and independent early status service remain in
the transaction. The display unit waits for multi-user startup and the
panel probe. A skipped board-specific probe on a virtual machine allows
the helper to report missing hardware. A failed required probe blocks it.

The one-shot supervisor runs as `steamos`, without capabilities, and
starts the fixed helper once. Systemd terminates the control group after
30 seconds with two seconds of kill grace. The supervisor accepts at most
16 fixed stdout lines of 64 bytes each and replaces a private volatile
summary. There is no serial start, retry, file selection or log command.

For the matching transfer add `--direct --power --return-on-unavailable
--reboot-bootloader`. This replaces the login sequence. Use the same
exclusive descriptor for status, `DIRECT2`, `DISPLAY`, power and a fresh
challenged return. The host waits up to 120 seconds for a terminal result,
plus in-flight queries. After the first pending stage 7 report, the host
requests one optional `display after-stage-7` sample. The helper may have
started black or finished by the time DISPLAY reads the state. This sample
cannot establish overlap with the pattern hold. A terminal report triggers
a separate `display final` sample even if the host missed stage 7.
A failed, unavailable or timed-out check still permits
the requested return with a nonzero host exit. Malformed replies and
transport failures stop the sequence.

Use a matched helper, responder and transfer kit. `FRICO_OS_DIRECT2 <id>`
reads `FRICO_DIRECT2_V1 <id> <state>` with optional decimal
`stage reason vk hz ack kms release legacy` fields (`?` for unknown Vulkan
result). `pending` and `timeout` may include the last valid record.
`unavailable` has none. `failed 1 3 ? 0 0 0 0 0` reports missing hardware;
`failed 0 2 ? 0 0 0 0 0` reports a guard rejection. `kms_result` decodes
the [routed primary check](../../graphics/README.md); `legacy_fb` reports
whether the designated primary had a framebuffer (`null` if unknown).
Older `DIRECT` records cannot establish this check. Only a successful exit
and `passed 10 1 ? 90 3 1 2 L` (`L` = 1 or 2) establish both presentation acknowledgements,
native active framebuffer verification and a reported clean release.
Neither a timeout nor an early exit proves clean release.

## Transfer

Have the feeder ready before a temporary boot. Select the actual Phoenix root
ACM endpoint on a trusted direct connection. The digest exchange identifies
the expected filesystem; it does not authenticate the USB peer.

On Linux, run **one** command from the repository root before the transition.
Replace `1-3` with the trusted direct USB port. Use the unpadded gzip stream
and the matching packer's digest of the raw filesystem. For an ordinary
image without the optional [status service](../root-status/README.md):

```sh
python3 bringup/full/transfer.py 1-3 "$WORK/root.gz" "$WORK/media/root.sha256" --wait --feed-only
```

For an image with status and login support, use this instead:

```sh
python3 bringup/full/transfer.py 1-3 "$WORK/root.gz" "$WORK/media/root.sha256" --wait --login
```

`--wait` reads the pin and opens the local stream before prompting. Press
Enter when the previous device detaches or the root gadget starts enumerating.
Omit `--wait` to start immediately at that transition. The command keeps
one exclusive connection through `feed.py` and the paired `client.py`.
When staging a new host kit for display, direct mode, startup or tracking, copy
`bringup/root-status/status_observations.py` beside `client.py` from the
same revision. Keep already paired kits together.
Without `--feed-only`, allow up to 120 seconds for the first systemd reply.
`initializing`, `starting` and `degraded` are observations, not login results.

For unattended transfer, replace `--wait` with `--wait-root SECONDS`:

```sh
python3 bringup/full/transfer.py 1-3 "$WORK/root.gz" "$WORK/media/root.sha256" --wait-root 120 --login
```

Start on an empty direct port or while ordinary single-interface Fastboot
(`ff/42/03`) is still present. After `Waiting for Phoenix root`, initiate
the separately authorized transition independently. The command has already
read the digest and holds the stream open. It polls Linux sysfs every 50 ms,
issues no Fastboot commands and never opens a preceding device. It accepts
only the exact root gadget on that port. A different observed device,
replacement during root selection or timeout stops the attempt. Polling can
miss short attachments; descriptors and connection numbers are not identity
proof. Keep the cable and port trusted throughout.

The 1–300 second limit covers the wait through tty open, including up to
10 seconds for root enumeration and permissions once configured. It does
not extend the receiver's 25-second first-read window. Have scoped tty access
and `cdc_acm` ready beforehand. Use `--feed-only` instead of `--login` for
an image without status support. No boot or return is requested by this flag.

Let `transfer.py --wait-root` handle discovery. Its deadline ends when the
serial port opens. A second timeout waiting for the older diagnostic USB
product can [stop a working root transfer](../../docs/pico4-stock-restore.md#ram-startup-and-interrupted-root-transfer).
Wait for the feeder's acknowledgment before reporting root verification.

`--login` takes two samples by default. To observe longer, use
`--login-samples COUNT` (2–11, implies `--login`, excludes `--feed-only`).
The first query follows systemd status. Each later query starts 30 seconds
after the previous reply, so the pauses total 30–300 seconds plus time for
the queries. Missing or positive readiness evidence never shortens the
window. These snapshots cannot establish visible presentation or stability.

With the matching [display responder and client](../root-status/README.md#display-and-crash-evidence),
add `--display` to observe each login on that same connection. It implies
login sampling. Each display query starts just after the login reply and
uses part of the 30-second pause. Compare main process start and exit
times across samples: repeated `core-dump` status 6 can describe one exit.
Use `--display --login-samples 11` for the longer window. No storage
capture is needed. Older responders do not answer this optional request.

For short SteamVR and Steam restarts, add `--startup` alongside `--display`
with the [matching startup responder](../root-status/README.md#early-steamvr-and-steam-evidence).
For example, `--display --startup --login-samples 11` observes startup
inside the same five-minute window. The first `startup 1.0` line follows
the first display reply. Slots `.1` through `.5` target 5, 10, 15, 20 and
25 seconds after the login reply. Late slots are skipped; the final login
has only `.0`. Keep the numbered JSON output private. There is no separate
log destination or storage capture. Omit both return flags unless the
trial calls for a challenged bootloader return.

To read the controllers while the station may still be available, use
`--display --hands --hands-on-display`. This moves the single read-only
`HANDS` query to the first sample where `vrserver_live`, `monado_mapped`
and `station_socket` are all true and the full 12-second timeout fits
within 30 seconds of the login reply. With `--startup`, the immediate
`.0` query still goes first. Later slots keep their original times;
missed slots are skipped. If no window qualifies, the query runs once
in its usual late position. There is no retry or pairing.

The `hands-window` JSON line reports `display_sample` (one-based),
`after_display_ms` from the display reply to the query start, `duration_ms`
and `result` (`answered` or `unavailable`). The first two fields are null
for the late fallback. These are host timings. A socket can outlive its
server; only an answer produces the usual `hands` line. In this mode an
explicit station `unavailable` counts as the attempt, permits a requested
return and causes exit 1. Malformed replies, timeouts and disconnects stop
the transfer. Keep `--return-on-unavailable` with `--reboot-bootloader`
to continue past unavailable display or startup evidence too.

With a matching normal responder and client, `--display --startup --tracking`
adds one [tracking observation](../root-status/README.md#tracking-milestones)
per paired display, including the final pair, even without a live server.
Immediate STARTUP `.0` and any eligible `--hands-on-display` request go
first. `tracking N skipped_budget` means fewer than 4.5 seconds remained
in that 30-second window. Later STARTUP slots still skip elapsed times.

`tracking N` JSON reports the previous sampled window and a `gap` for
intervening skipped or wholly unavailable reads. The first usable sample
sets a baseline. `previous` includes repeated timestamps; `since_previous`
means the latest marker is newer than the previous device sample time.
Partial coverage retains usable evidence. Any unavailable window requires
`--return-on-unavailable` to continue and leaves an incomplete result.
A malformed reply, timeout or disconnect stops transfer before return.

For [passive interface progress](../root-status/psi.md#optional-interface-progress)
on a matching temporary kit, `--interface-progress` replaces the existing
`--psi` query without changing the startup schedule.

With `--installed-trial --display`, use only options supported by the
matched guarded responder and paired host kit. Transfer checks the selected
client methods and decoders before opening the port. It does not probe the
responder for support or activate a producer.

- Choose at most one of `--present-summary` for [v1 presentation claims](../root-status/README.md#optional-presentation-summary)
  or `--present-poll` for [v2 polling prefixes](../root-status/README.md#optional-present2-polling-evidence).
  Each uses one second. The two slots indicate claim order only.
- Add `--pico-init` alone or with either presentation option for
  [dashboard initialization history](../root-status/README.md#optional-dashboard-initialization-history)
  (eight seconds). A retained open does not establish current visibility.

After the final sample and terminal probes including volume, transfer reads
presentation first, then dashboard history, each once on the same checked
descriptor. It prints each selected label and its typed JSON before any
requested persistence check and fresh return challenge. Valid negative,
missing or partial evidence leaves the existing verdict unchanged.
Malformed replies, timeout or a changed endpoint stop collection before
return. No option implies persistence or reboot.

For [per-hand optical evidence](../root-status/README.md#controller-tracking-detail),
add `--tracking-detail` to either of the following modes with the matching
`tracking-detail` build. This changes only the request in the tracking slot.

With a normal responder built with `tracking2`, add `--tracking2` to
`--display --startup --tracking` to replace that request in the same slot.
The `tracking N` line then reports [interval events](../root-status/README.md#tracking-intervals)
and coverage separately for lifecycle and camera messages. Compare scene
settings and submission age with camera rejection, hold and recovery times.
Missing scene summaries leave the settings unknown. The same skip, failure
and return rules apply.

For a stock tracker trial, `--display --startup --tracking --stock-tracking`
uses the [stock metadata observation](../root-status/README.md#stock-tracking)
in the same slot. It requires a `stock-tracking` build and excludes
`--tracking2`. It does not select a driver or start any service. Compare
successive samples: a baseline or generation change alone cannot establish
progress. Missing publications between observations can go undetected.

For a normal diagnostic with the matching PLATFORM responder, add
`--early-platform` to `--display --startup`. Only new SteamVR service
`platform_rejection` markers in the first or last STARTUP journal window
trigger a read. File markers and forwarded messages do not. The host
coalesces identical device milliseconds across the run, even after a miss.
It sends at most one request per display window, after any eligible HANDS
and TRACKING. The full eight-second deadline must fit within the original
30 seconds. Late markers carry to the next fitting STARTUP slot; any still
pending at the end print as `early-platform skipped_budget`. There is no
extra wait or retry. Slow replies can consume later STARTUP slots.

`early-platform N.S` identifies the request slot. `marker_ms` lists trigger
times in device milliseconds. The separate PLATFORM window reports counts,
classes and first/last endpoints in device microseconds. `same_ms` means one
marker and one classified row share a millisecond. `ambiguous` means multiple
markers or rows could overlap, `unrelated` means the observed times exclude
overlap, `missed` means no classifiable row and `unavailable` means no usable
window. Even a shared millisecond cannot identify a row, writer, launch or
crash. The independent final `--steamvr --platform` query still runs when
selected.

Append any of `--power --services --steamvr --turnip --vkd3d --dxvk --audio --hands` to
the same command on a [compatible image](../root-status/README.md).
Each implies login sampling. By default, selected queries run in the order shown after
the last sample, before any separately requested return.
`--power` reads one battery and fan snapshot. Missing readings are null
and do not prevent later queries or an explicit return.
Journal markers, Vulkan prerequisites and audio routes do not prove a
working session, DXVK initialization or game compatibility. A null field means evidence is missing; an `unknown`
hand does not establish that it needs pairing. `--hands` only reads status.
VKD3D `unavailable` can still report the loader check. `--dxvk` is separate
from `--vkd3d`, runs after it and before `--audio`, `--hands` or return, and
queries the 53 packaged DXVK prerequisites through `client.dxvk` (11 s host
timeout, 8 s guest helper limit, with endpoint continuity checks). It requires
a matching `client.py`, a responder with `FRICO_OS_DXVK` and a packaged
`gfx-check` supporting `--dxvk-status`; an older helper without
`--dxvk-status` returns `unknown`, and an older responder times out before
return. An `a650` reply with `required.status` equal to `missing` is valid
negative evidence; DXVK `unavailable` can retain the loader check. VKD3D or
DXVK `unknown`, an unavailable station or a failed journal query stops the
command with a nonzero exit before return. Earlier results remain printed.

On a matching normal image, append `--sharp-panel` for one strict
[Sharp history and DSI sample](../root-status/README.md#optional-sharp-panel-history)
on the same port (4.5 s deadline). It adds no login samples and runs after
the timed windows, `--steamvr --platform` and any pending HANDS, before
capture or a fresh return challenge. `sharp-panel` JSON retains the DSI
sample even if the journal is `unavailable`. `empty` means the query returned
no records and succeeds. Neither result establishes illumination or scanout.
Do not combine with `--direct` or `--feed-only`.

Add `--sharp-order` alongside `--sharp-panel` to distinguish the four
timestamp checks on matched peers. Older responders keep their usual
reason or omit it. An unavailable history still fails the observation;
`--return-on-unavailable --reboot-bootloader` still requires a fresh
challenge and exits 1 after return.

With a matching [abort counts responder](../root-status/README.md#compositor-abort-callers-matched-images-only),
`--aborts` requests anonymous counts once after other probes, before capture
or return. It adds no login samples and excludes `--direct` and `--feed-only`.
Allow eight additional seconds before the fresh return challenge. An all-zero
reply is a successful empty window; `null` means unavailable.

`--xcpu` requests [compositor SIGXCPU limits](../root-status/README.md#compositor-sigxcpu-limits)
once after sampling and any ABORTS, before volume metadata, capture or
return. Allow eight seconds. It adds no login samples and excludes `--direct`
and `--feed-only`. Empty, ambiguous and missing-field results describe
coverage. Only an explicit `unavailable` yields `null` and follows the
optional return policy.

For a matched normal engineering build, [passive split-key metadata](../root-status/volume.md)
adds one optional `--volume-metadata` query after ABORTS and before capture
or a fresh return challenge. Allow eight seconds outside the sampling windows.
The default responder has no VOLUME handler.

For a [prepared V2 UFS recipient](../ufs/README.md#receive-in-the-existing-operator-process),
add `--capture-ufs "$CAPTURE"` to this same invocation. It implies login
sampling, excludes `--feed-only` and runs once after the selected probes.
Only this option needs host `cryptography`. The host rechecks systemd on
the same connection before any separately requested return. Inventory alone
exits 1 even after a requested return. Capture or status errors stop the run.
After flashing a trial, the boot readback contains that trial, **not the
original Android boot**.

For an intentional
[trial return](../root-status/README.md#bootloader-return-for-a-full-root-trial),
add `--reboot-bootloader` to the same invocation. It requests return last,
after a fresh opt-in challenge. The tty stays raw while the final write
drains and the command waits up to 30 seconds for the original USB device
to detach. A timeout exits nonzero. Confirm the next boot separately. A failed
transfer or status query stops the command; there is no automatic reboot.

For a trial with optional hardware, use the matching host scripts and add
`--return-on-unavailable` **alongside** `--reboot-bootloader` and one or
more of `--display --steamvr --sharp-panel --aborts --xcpu --turnip --vkd3d --dxvk --hands`. A display journal
`unavailable` or unavailable startup helper then permits later samples.
An explicit early PLATFORM or terminal ABORTS `unavailable` also permits
continuation under this policy. After all login samples,
explicit journal or station `unavailable`, Turnip `unknown`, VKD3D
`unknown` or `unavailable`, and DXVK `unknown`, `unavailable` or an `a650`
reply with `required.status` equal to `unavailable` let later observations and
the challenged return proceed. An `a650` DXVK reply with `missing`
prerequisites remains valid negative evidence rather than an incomplete probe.
The command lists incomplete observations and exits 1 even
after detach. Malformed or unexpected replies, timeouts, a changed connection
or a failed challenge still stop the return. No return command is retried.

`open_root` waits up to 10 seconds for enumeration and read/write access,
checks the USB and tty mapping again after opening, and excludes further
opens. A wrong product or interface fails closed. Without `--wait-root`,
start at root enumeration if the boot delay can exceed that budget. Do not open the tty separately
or switch ports on failure. A successful transfer and a matching systemd
response are separate observations.

The full-root product differs from the bootloader trial and sets no
manufacturer string. If ordinary access is missing, a host administrator
can scope a **separate** udev rule to the selected direct port and operator.
Example only: replace both port references and the account name locally.

```udev
ACTION=="add|change", SUBSYSTEM=="tty", KERNEL=="ttyACM[0-9]*", DEVPATH=="*/1-3/1-3:1.0/tty/ttyACM[0-9]*", KERNELS=="1-3", SUBSYSTEMS=="usb", ATTRS{idVendor}=="1d6b", ATTRS{idProduct}=="0104", ATTRS{product}=="Frico Phoenix root", OWNER:="operator", MODE:="0600"
```

The gadget's first read starts after binding the USB controller. Enumeration
and opening the port can consume part of the nominal 25-second wait. A
configured USB function or asserted DTR alone supplies no greeting. Start
the feeder promptly. The timeout applies to each inactive read, not the
whole transfer. The sender allows 10 seconds for the greeting response,
30 seconds without write progress and 120 seconds for verification after
sending. Use one reader and keep the stream available throughout.

Phoenix PID 1 checks battery temperature and capacity before opening the
USB gadget or looking up installed state. It polls every five seconds
independently of USB or storage progress, including while building the
first fs-verity tree. It checks again before systemd or USB transfer-failure
recovery. Installed failures still power off directly.
Either a temperature above 59.0 °C or a capacity of 0% triggers direct
power-off, even while charging. Missing or malformed readings do not
block startup or invalidate the other channel. The PM8150B driver owns
charging and refreshes its temperature cache on a 30-second poll.

Installed startup requires the battery polling thread before it opens
storage. In parallel, the [RAM blower worker](../power/ram/README.md)
checks the Phoenix device tree and waits for a validated `ttyHS1` without
holding up storage. A missing UART or unavailable blower thread does not
prevent boot. The worker can power off independently on sustained heat
with a failed blower. **An F1-only reply can set panel brightness to 63**
without restoring the previous setting.

PID 1 stops and joins the blower worker before moving `/dev` and `/sys`.
It sends no final zero duty. Battery monitoring continues through the join,
with a final check after the root switch. The [system services](../power/README.md)
take over after systemd starts. Streamed startup leaves the blower to them.

On failure, discard the session. Check the selected image, gzip stream
and raw filesystem digest before a fresh temporary boot. The receiver checks the
decompressed length and SHA-256 before mounting the new read-only zram device.
The acknowledgment records that verification only. Mount or exec errors
power down the guest. The full OS can run hardware services and access storage;
review the supplied units before device use.

## Offline checks

Run `cargo +nightly nextest run --manifest-path bringup/full/Cargo.toml --locked --offline`
and `python3 -m unittest discover -s bringup/full` with the paths above.
For the actual sender, configfs gadget, Linux CDC ACM host and subsequent
status exchange inside a diskless VM, see [ACM verification](ACM.md).
For an isolated guest, pack into a fresh directory `$WORK/test` with the extra
`--overlay bringup/full/fixture`. The smaller native combined ext4 fixture
also works with `--kind ext4` and no firmware or session inputs.

```sh
gzip -dc "$BUNDLE/board/Image.gz" > "$WORK/Image"
cp --reflink=auto "$WORK/root.gz" "$WORK/test.disk"
truncate -s '%512' "$WORK/test.disk"
timeout 1050 qemu-system-aarch64 -no-user-config -nodefaults \
  -machine virt,gic-version=3 -accel tcg,thread=multi -cpu max -smp 4 \
  -m 7680 -display none -nic none -serial stdio -no-reboot \
  -kernel "$WORK/Image" -initrd "$WORK/test/initramfs.gz" \
  -append 'rdinit=/init rootfstype=tmpfs fstab=no systemd.gpt_auto=no console=ttyAMA0 systemd.log_target=console systemd.unit=frico-test.service panic=-1' \
  -drive "if=none,id=stream,file=$WORK/test.disk,format=raw,readonly=on" \
  -device qemu-xhci -device usb-storage,drive=stream,removable=on,serial=FRICO-TEST
```

Require `FRICO_ROOT_SYSTEMD_OK` and guest poweroff. QEMU supplies its own DT
and an emulated read-only USB disk carrying the gzip stream. This exercises
PID 1 and the root switch. Physical ACM, remote processors, graphics, Steam
provisioning and the graphical session require separate checks.

For a Frame default-target check, use `systemd.wants=frico-test.service`
instead of `systemd.unit=frico-test.service` and add a guest-only drop-in
with `[Unit]` and `After=graphical.target`. Verify `graphical.target` is
active, `home.mount` is loaded, and `steamos` can write under `/home/steamos`.
With the memory overlay, check that `/home` resolves to Btrfs and
`frico-compressed-home.service` succeeded. Inspect failed units separately:
an active target can still have failed dependencies on missing hardware.
