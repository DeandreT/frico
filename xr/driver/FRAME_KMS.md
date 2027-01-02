# SteamVR with a virtual KMS display

This optional ARM64 guest separates display output, OpenVR tracking and
compositor startup. Use only authorized offline inputs. The guest runs no
Steam client or login manager. It uses a private temporary home and a RAM
overlay on a read-only Frame Btrfs image. QEMU has no network card, host
shares, host GPU or physical device passthrough. Keep the staging tree,
serial logs and runtime private. Never install this fixture on a board.

## Inputs

For a diskless DRM ownership check alone, supply only the indexed Debian
kernel described below. With Zig, libdrm headers, QEMU, kmod, cpio and an
absolute private `TMPDIR`, run `python3 -B xr/driver/tests/virtio_handoff.py KERNEL`.
Two unprivileged guest processes open virtio DRM separately. The first drops
master and keeps its framebuffer alive. The second replaces only the primary
plane's framebuffer. The host compares full QMP frames before and after the
transfer and the first process's exit. A second trial records what happens
when the first exits before replacement. This checks sampled virtual output;
it cannot establish gapless scanout, panel timing or compositor compatibility.

Use an empty private directory `$I` on build storage, with space for a
temporary initramfs alongside each new log. Use simple paths without commas.
Supply the following trusted inputs; the runner does not authenticate an
owner image or fetch dependencies.

- `rootfs-A`: clean, uncompressed Frame Btrfs image with `/opt/steamvr`,
  `select_steamvr.sh`, Xorg modesetting, xauth, xsetroot, xdpyinfo, xrandr,
  modetest and vulkaninfo. The server-only session also uses `pipewire`,
  `pipewire-pulse` and `pactl`. `busybox`: its static ARM64 `/usr/bin/busybox`.
- `kernel`: extract `data.tar.xz` from Debian's
  [6.12.117 ARM64 package](https://deb.debian.org/debian/pool/main/l/linux-signed-arm64/linux-image-6.12.117+deb13-arm64_6.12.117-1_arm64.deb)
  (SHA-256 `73805585385c78e048e63fdfba66da36bab724c2cdebd96a3055a8a4f1ae287a`).
  The runner reads the raw ARM64 Image in `boot` and resolves the NVMe,
  Btrfs, overlay and virtio PCI/GPU modules with the host's `modprobe`.
  It never loads a host module. The Phoenix kernel lacks virtio GPU.
- `extra`: ARM64 Holo Lavapipe `libvulkan_lvp.so`, `libLLVM.so.21.1`,
  `libxml2.so.16`, `libicuuc.so.78` and `libicudata.so.78`; Ubuntu Noble
  software GL `libLLVM-17.so.1`, `libglapi.so.0`, `libGLX_mesa.so.0.0.0`,
  `swrast_dri.so` and `libedit.so.2`. Use regular files readable by UID
  1000. Keep the Frame loader, glibc and Turnip. Put the matching Lavapipe
  ICD manifest at `$I/lvp.json` with its library resolving under `/usr/lib`.
- `board`: assemble a **guest-only copy** of the
  [Frame providers and driver resources](OPENVR_LIFECYCLE.md#steam-frame-system-image).
  Include `usr/share/steamvr-monado`, `usr/share/pico4-basalt`,
  `usr/lib/libbasalt.so*`, the PICO swapchain layer and implicit manifest,
  `usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings}`, and the private
  session's controller remapping and `60-pico4-env.conf`. Preserve symlinks
  and searchable directories. Replace the guest plugin with the pinned
  [Frame controller fixture](OPENVR_LIFECYCLE.md#optional-valve-arm64-host-check-private-guest-only).
  Copy that procedure's observer to `$I/probe`. Both host and guest check
  the fixture digest. Never point `board` at a live system.

From the repository root, with GNU cpio, kmod, QEMU and Zig available:

```bash
umask 077
depmod -b "$I/kernel" -m /usr/lib/modules 6.12.117+deb13-arm64
zig cc -target aarch64-linux-gnu.2.39 -O2 xr/driver/tests/frame_reap.c -o "$I/reap"
runner=xr/driver/tests/frame_kms_guest.py
python3 -IB "$runner" "$I" "$WORK/server.log" --server-only
python3 -IB "$runner" "$I" "$WORK/display.log"
```

## Interpret the two boots

Both use Xorg's modesetting driver on `virtio_gpu`, with shadow framebuffer
and acceleration disabled. `FRAME-KMS` and `FRAME-RANDR` indicate a connected
connector. The display run uses QMP to check every pixel of red and blue
1280×800 frames before starting SteamVR. It deletes each capture immediately.
This proves virtual scanout only. Check `FRAME-VULKAN` per ICD: a failed
Turnip device query on virtio supplies no information about Adreno support.
Surface and swapchain support alone cannot establish direct display.

The server control invokes the vendor selector with `bin/linuxarm64/vrserver`.
Connect the background client promptly: waiting for driver activation first
can leave the server waiting for a client. `--ongoing` checks two pose
windows separated by four seconds on one connection. Require both windows,
correct hand roles and grip centers, changing HMD transforms, normal server
shutdown and no compositor. The guest returns failure on an early quit.

### Server audio and shutdown

The manual guest starts D-Bus without a systemd user manager. Start the
image's PipeWire and Pulse compatibility services in that guest and wait
for `pactl info` before launching the server. The session script does this
for `--server-only` and keeps both processes alive through server exit.
`FRAME-AUDIO-READY` checks the endpoint. The server log must independently
confirm a ready Pulse context and completed audio cleanup. No physical
audio endpoint is needed.

Check `FRAME-OBSERVER` (probe), `FRAME-SHUTDOWN` (stop client) and
`FRAME-STARTUP` (server wait status) separately. The explicit test also
requires the server to attribute quit to `vrstartup`. For the passive
restart control in a [packed guest](FEX_OPENVR.md#checking-a-packed-persistent-root),
create `/run/passive-stop` in the guest's temporary `/run` before starting
the session. Expect `FRAME-PASSIVE-STOP` and no stop client. Both paths
require graceful server exit. On failure, inspect the private `startup.log`
diagnostics: a Pulse mainloop assertion during teardown can follow successful
pose thread shutdown and driver deactivation.

On stock Frame, the non-root user manager enables `pipewire-pulse.socket`
under `sockets.target`, listening on `%t/pulse/native`. The socket belongs
to the user session and remains enabled across a SteamVR-only stop. The
[board audio overlay](../../bringup/audio/README.md) adds a SteamVR want
for PipeWire and configures ALSA. Frame orders PipeWire and WirePlumber
after SteamVR, and the Pulse service starts after them. The Phoenix
[full Btrfs pack](../../bringup/full/frame-session.md) lifts only the core
server's ordering behind SteamVR so Gamescope can acquire its stream node.
WirePlumber and Pulse retain their stock ordering. The socket can
therefore accept a connection before the service handles it. On a joint
shutdown the services can stop before SteamVR. Unit ordering alone cannot
confirm a live Pulse context throughout logout. Keep the manual readiness
check confined to this guest.

### Connected shutdown under the Frame user manager

Use a separate, offline [virtual seat](../../bringup/full/virtual-seat.md)
with a fresh home and the same pinned simulated provider and observer. Boot
the installed systemd as PID 1. Omit the manual session script and its audio
daemons. Keep the stock user sockets, WirePlumber, SteamOS Manager, SteamVR
audio ordering and the board audio overlay's user dependencies. Exclude
hardware-only helpers, including microphone mute and speaker volume.

1. Load the Debian guest's `uinput` and `evdev` modules before login. Wait for
   udev and check `uaccess` on `/dev/uinput`. Use a system service with
   `User=steamos`, `PAMName=login`, `StandardInput=tty-force` and
   `TTYPath=/dev/tty1`, as in the [local login fixture](../../bringup/radios/fixture/wifi-station.service).
   Keep the login open. Inside it, require `loginctl show-session self` to
   report active, local `seat0` on `tty1` and verify a write-only open of
   `/dev/uinput` succeeds before session services start. Let logind manage
   access. A seatless manager can stall during screen-reader setup.
2. In the guest only, run authenticated Xvfb as `gamescope-session.service`
   and retain its vendor wants. Use the selector with `bin/linuxarm64/vrserver`
   and the simulated WinMR settings as the SteamVR service's main process.
   Clear the compositor startup, charger and display cleanup commands. Keep
   the original `ExecStop` and timeout. Append a success marker as a second
   `ExecStop` and capture `SERVICE_RESULT`, `EXIT_CODE` and `EXIT_STATUS` in
   `ExecStopPost` outside the ephemeral user runtime directory.
3. Require the Pulse socket before SteamVR starts. Check for a ready Pulse
   context in the server log and match `steamvr.service`'s `MainPID` to
   `application.process.id` in `pactl list clients`. Check the user SteamOS
   Manager and audio services are active. Run `probe --wait-quit` as the
   guest user from a separate system service outside the manager being
   stopped. Wait for `FRAME-WAIT-QUIT` after the pose checks.
4. End the PAM login and stop `user@1000.service` from the guest system
   manager. Compare `journalctl -b -o short-monotonic` service stops and
   socket closures. Distinguish a connected client losing Pulse during
   logout from one that never connected. Require the launcher-initiated
   quit in the server log, `FRAME-QUIT`, observer exit zero, completed
   audio cleanup, graceful server exit and `success exited 0` for the
   service. Check the manager result and individual unit timeouts separately.

This exercises the packaged stop command with a connected background
client. It bypasses the compositor-dependent `vrcmd` waiter and does not
test presentation or physical audio.

### Explicit unit stop with the PICO background client

Use a fresh offline guest with the installed manager and local PAM checks
above. This variant isolates a `steamvr.service` stop from logout. Keep
the user manager, SteamOS Manager, PipeWire, WirePlumber and Pulse running
through outcome collection. Never install these test files on a board.

* Use the [PICO synthetic hardware inputs](PICO_SERVER.md#prepare-two-independent-boots)
  and the `request-shutdown` and `hold-client` flags. Stage the observer,
  bindings, sensor library and flags under the guest's `/run`. These flags
  select the short connected pose window. Do not start the manual session
  or its shutdown helper. Seed the private home, set `PICO4_SLAM=0` and
  use authenticated Xvfb on `:0` with `%t/managed.auth`. Keep the board
  audio ordering described above. Do not preactivate Pulse with `pactl`.
* In the temporary guest overlay, put
  [the drop-in](tests/managed-stop/zz-managed-display.conf) under
  `/etc/systemd/user/steamvr.service.d/` and
  [the probe](tests/managed-stop/managed-probe.service) under
  `/etc/systemd/system/`. Check the resolved unit before activation.
  The first `ExecStop` must still be the non-ignored vendor selector with
  `bin/linuxarm64/vrstartup -shutdown`, followed only by the success marker.
  Require the original 20 s timeout, an empty service and fresh marker paths.
* Start the independent probe from the system manager. When it creates
  `%t/ready` in the guest user's runtime directory, start SteamVR once
  through the user manager. Pin both main processes with pidfds and check
  their birth ticks, executables and service membership. Once the server
  starts Pulse initialization, create `%t/start`. Wait for `%t/observed`
  and the server's context-ready log entry. The probe has a bounded quit
  wait; abort the measurement if either original exits.
* Use [the evidence checks](tests/managed_stop.py) in the guest controller.
  Verify each dependency's active running state, zero restarts and
  `dependency_matches` against its MainPID executable and unified cgroup.
  The Pulse executable can resolve to PipeWire; its unit must still be
  distinct. Pass `stop_ready` the current service properties (join repeated
  `ExecStop` rows), pinned server PID and invocation, `pactl list clients`,
  server and probe logs, pending user jobs and fresh dependency and pidfd
  checks. Require the same invocation in the server environment. Only on
  success, timestamp and issue a single user-manager stop of `steamvr.service`.
  A refusal ends measurement. Never use a saved result for dispatch.

Record the selector's monotonic command row, main exit, job return,
`%h/selector-succeeded`, `%h/server-result`, probe acknowledgment and
independent exit status. Match `VRMsg_StartVRCompositor` to the requesting
process. Check compositor signals, prior loss, spontaneous quit and forced
termination separately from the server's shutdown-client attribution.
A successful unit can coexist with a failed compositor. A coredump notice
timestamps reporting, and a pidfd timestamps observed exit; neither gives
the signal generation time. Check audio-default cleanup, disappearance of
the server's Pulse client and continued service identities before separate
audio teardown, logout and manager stop. This control cannot qualify the
packaged waiter or a natural live window.

### Display launch

The display run uses `bin/linuxarm64/vrstartup`. Inspect the compositor
connection separately from OpenVR client initialization. `FRAME-REAP` reports
Linux `waitid` results for adopted children: code 1 is an exit status, code
2 a terminating signal. A compositor exit followed by IPC 307 fails the
check. `FRAME-QUIT` indicates the client acknowledged the server's request
to leave. A successful launcher alone does not prove ongoing presentation.
Check compositor lifetime and actual frame delivery independently. A last
log message is insufficient to identify a crash cause.

## Vulkan direct display on virtio

This separate engineering test uses Mesa's `VK_KHR_display` backend. It
targets one QEMU `virtio_gpu` card and a 1280×720 virtual output matching
the simulated HMD. Keep the patched ICD and its build tree private and
out of board images. It is a software test of Vulkan WSI and KMS; it
does not qualify a physical panel, GPU, pacing or zero-copy presentation.

Upstream Lavapipe initializes software WSI without a display FD. Mesa's
display backend imports DMA-BUFs, whereas Lavapipe's linear images are
CPU-mapped. `tests/frame_direct.patch` opens the guest's virtio card,
checks card identity and dumb buffer support, and connects Lavapipe to
Mesa's display, present ID and present wait implementations. The display
path copies each completed BGRA8 image into a mapped XRGB8888 KMS buffer,
respecting both pitches. Mesa still acquires master, creates framebuffers,
sets the mode and queues page flips. Its event thread processes completions
even when the producer pauses between frames.

### Prepare a fresh private input directory

Follow the inputs above with these changes:

- Keep the simulated plugin pin. Copy only its runtime providers,
  driver manifest and resources, OpenVR settings, remapping and environment
  drop-in. No board plugin, camera services or implicit PICO layer are needed.
- In `extra` omit `libvulkan_lvp.so`. Use the Holo LLVM 21.1 runtime
  with its dependencies. The existing `lvp.json` must point at
  `/usr/lib/libvulkan_lvp.so`. The compositor trial also needs guest Xvfb.
- Supply a private ARM64 Frame sysroot `$SYS` with `usr/include`,
  `usr/lib/{gcc,pkgconfig}`, the link libraries, startup objects and
  `usr/share/pkgconfig`. Preserve symlinks inside the sysroot. Use simple
  absolute paths without quotes or colons. The build needs host Clang,
  LLD, LLVM tools, GNU ar, tar, patch, Meson, Ninja, pkg-config, Python
  with Mako, PyYAML and packaging, Bison and Flex.
- Stage the public [Mesa 26.3.3 source](https://archive.mesa3d.org/mesa-26.3.3.tar.xz)
  and [Debian ARM64 LLVM headers](https://deb.debian.org/debian/pool/main/l/llvm-toolchain-21/llvm-21-dev_21.1.8-16_arm64.deb)
  separately. The offline script checks both digests and the LLVM runtime,
  extracts headers only from the Debian package and builds the ICD and probe.

```bash
umask 077
tests=xr/driver/tests
bash "$tests/frame_direct_build.sh" "$I" "$SYS" "$MESA_TAR" "$LLVM_DEB"
python3 -IB "$tests/frame_kms_guest.py" "$I" "$WORK/direct.log" --direct direct-only
python3 -IB "$tests/frame_kms_guest.py" "$I" "$WORK/compositor.log" --direct direct-compositor
```

### Qualify a shared ICD before a packaged OpenVR seat

For this optional build, include Wayland client development files and
protocols in the sysroot and `wayland-scanner` on the host. In a fresh
input directory supply only the kernel, BusyBox, read-only `rootfs-A`,
`lvp.json` and the LLVM runtime with its dependencies in `extra`. The
preflight needs neither a board overlay nor a SteamVR installation in the
ramdisk.

```bash
bash "$tests/frame_direct_build.sh" "$I" "$SYS" "$MESA_TAR" "$LLVM_DEB" --multi-client
python3 -IB "$tests/frame_kms_guest.py" "$I" "$WORK/clients.log" --direct multi-client
```

This variant builds Wayland and X11 WSI. Only instances enabling
`VK_KHR_display` open the virtio primary node in the driver. An ordinary
client enables Wayland, XCB and Xlib surfaces and keeps its enumerated
device alive while a separate process runs the direct check below on
1280×720 virtio with EDID off. The child opens the card before creating
its display instance. It must already have master without a takeover.
After the child exits, the first client checks a fresh master open.
This tests extension availability and coexistence, not window creation.

For the [packaged seat](../../bringup/full/virtual-seat.md), use that same
ICD for all three units with the seat's software GL dependencies. Keep
the stock readiness helper and inspect the environment it actually
exports. Correlate `DIRECT-WSI` PID, display request, open and master
state with service logs. The driver reports its own descriptor at
initialization only. Another display-enabled instance can still take
master first.

### Read the two results separately

`direct-only` runs before X or SteamVR. UID 1000 opens the connected
virtual connector and resolves it with `vkGetDrmDisplayEXT`. A second,
non-master open must fail `vkAcquireDrmDisplayEXT` with
`VK_ERROR_INITIALIZATION_FAILED`. The master must succeed. The probe
checks the native extent, mode, plane, surface support and formats. It
transfers three tiled patterns through Vulkan, presents them and waits
for each ID with `vkWaitForPresentKHR`. It reads the active CRTC and
framebuffer from DRM. The host compares every RGB byte in each QMP
screendump to an independently generated pattern. `DIRECT released`
and successful guest shutdown are required.

`direct-compositor` first performs the same check, then uses Xvfb for
the control desktop so Xorg does not own DRM master. The unmodified
SteamVR launcher gets the same ICD and an idle virtual connector.
Check `DIRECT-WSI` lines from the launcher by PID against `vrserver`'s
compositor log. Enumeration means Mesa returned a connected display;
`first present` marks entry to the copy path, before the flip. Neither
proves that the compositor connected or that a compositor frame appeared.
Compare Monado's `Window Bounds` with the Vulkan output's native size.
The simulated driver asks for 1280×720. Leaving the virtual connector at
1280×800 can give a null WSI selection even when display enumeration works.
Check `Selected display mode`, `Direct mode surface`, `HMD swapchain` and
`Direct mode: enabled` to distinguish selection from later failures.
Require independent connection and scanout evidence for those claims.
The three earlier captures belong exclusively to the standalone probe.
Keep launcher errors, child signals and IPC status separate.

### Match the PICO provider extent

`--direct pico-selection` runs the stock launcher once on a fresh RAM
home with Xvfb and no standalone probe. Use the same direct ICD and
software libraries, but keep the [production plugin and sensor
transport](PICO_SERVER.md) in `board`. Include the provider libraries,
manifest, resources, remapping, session environment and unmodified
`steamvr.vrsettings` and `openvrpaths.vrpath`. Place the test-only
`pico_sensors.c` build at `board/run/sensors.so`. This mode uses synthetic
sensor callbacks with SLAM off. Omit Basalt, implicit layers, the observer
and SteamRT. The Frame guest needs Python 3 with ctypes and `modetest`.

```bash
python3 -IB "$runner" "$I" "$WORK/selection.log" --direct pico-selection
```

QEMU requests 4320×2160 with its default EDID and timing. The guest
checks master availability, closes the descriptor, reports DRM timings
and classifies the EDID against the stock direct-mode pairs. It stops
before startup if the extent is absent. Compare the actual refresh with
the provider separately. The window origin is a desktop offset; do not
add it to the requested width. Keep the guest platform unchanged.
`FRAME-SELECTION-END` means the observation finished and no VR process
remained at that check. The host also requires successful startup, clean
guest shutdown and normal zero exits for every reaped VR child. If the
server was still running, its shutdown command must also succeed. Review
selection evidence separately even on failure. Neither selection nor
swapchain creation proves a present or headset output.

### Inspect the direct swapchain at the guest driver

Use a fresh selection directory with the approved PICO implicit manifest
and its matching library in `board`. Keep the original pacing settings,
sensor transport and launcher. Build the X11 variant in its own directory:

```bash
bash "$tests/frame_direct_build.sh" "$I" "$SYS" "$MESA_TAR" "$LLVM_DEB" --trace-display
python3 -IB "$tests/frame_kms_guest.py" "$I" "$WORK/trace.log" --direct pico-trace
```

This uses the same 4320×2160 virtio connector with EDID off. The guest
checks the 1/5000/1 launcher environment and samples the lead file on
return. The optional Mesa patch observes direct surfaces only. Each
entry reserves a slot in a fresh 128-record shared tmpfs file and
commits its event type last. The snapshot includes guest monotonic
nanoseconds and clock samples for comparison with wall-clock logs.
Chain and call ordinals are the first corresponding slot numbers.
The host requires a single matching reaped compositor and rejects an
empty, over-limit, incomplete or mixed-writer snapshot.

Read count-only queries (`array=0`, no input capacity) separately from
array calls. Result 5 is `VK_INCOMPLETE`; follow any later calls for the
same chain. Only `valid=1` supplies an acquired index. A present entry,
Mesa's per-chain result and the final queue return are distinct events.
An unmatched entry has no observed return. No entry covers only the
recorded interval at this driver boundary. None proves physical output.
The host reports the trace before applying the normal lifecycle checks;
an observed swapchain cannot turn a failed startup into success.

### Compare motion smoothing in fresh homes

For a matched `pico-trace` pair, place a guest-readable `frame-motion` file
in the private `board/run` directory. Use `false` for the first boot and
`true` for the second, with separate logs and the same other inputs.
The guest checks the OpenVR registry for `/opt/steamvr` and the normal
Steam config directory. It changes only `steamvr.motionSmoothing` in the
second RAM home before launch. Keep the original PICO template unchanged.

`MOTION-VALUE` reports the file before launch and after the usual drain.
Neither value proves which setting SteamVR used. `MOTION-MAPPED` gives the
compositor PID and guest monotonic nanoseconds at the first observation of
the packaged Arcturus library. Compare the PID to `FRAME-CHILD`. Sampling
at 100 ms intervals can miss a mapping; each read covers at most 1 MiB.
`MOTION-SAMPLES` counts readable snapshots and those reaching the cap.
A mapping does not establish a call, a fatal writer or a rejection cause.
Keep ordinary motion diagnostics and all serial output private.

### Observe presentation before shutdown

For a private `pico-trace` package-selection guest with `frame-motion`
set to `false` and `frame-package` present, add `board/run/frame-prestop`.
After startup returns zero, wait 15 guest seconds before checking for a
server and issuing the usual conditional shutdown. Keep the four-second
drain. `FRAME-PRESTOP` records the end of the wait. Use the upper bound
of `BOOT-CLOCK returned` and the lower bound of `BOOT-CLOCK shutdown` for
the conservative interval. Without a stop, report through the end of the
wait and leave the trial unqualified.

Require two complete acquisition and presentation cycles inside that
interval, matching acquired image indices, successful chain and queue
results, no unterminated calls at snapshot and normal parent-observed
exits. Keep the 128-slot recorder; overflow invalidates the trace.
Returned queue calls alone do not establish visible scanout or continuous
presentation throughout the interval.

For the late-compositor diagnostic, also add `board/run/frame-late`.
The motion sampler records the first observed server and compositor by
executable, PID and process start time. On startup status 255 the fixture
waits 15 guest seconds only if both original processes are live at the
beginning. It checks their identities again after the wait. A missing,
replaced or ambiguous process invalidates the observation. Sampling cannot
identify a process that vanished before the first sample. The zero-status
path keeps its full wait. Neither path starts a second session.

Read `FRAME-WINDOW`, `FRAME-SKIP` and `FRAME-LIVE` with the paired clocks,
startup-complete event, attributed quit and parent reaps. Elapsed time
alone does not establish child survival. Count completed pairs from the
startup return through the conservative stop boundary; without a stop,
use the observation end for diagnostics only. A call open at stop can
still return before the snapshot. Overflow leaves only a prefix with
unknown terminal outcomes. Startup 255 always fails, even if later
presentation progresses and shutdown succeeds.

### Localize the first DISPLAY present

For a disposable diagnostic build use `--trace-first` in place of
`--trace-display`. Apply `frame_first.patch` after both existing patches
to the pinned Mesa source. Add `board/run/frame-first` alongside the late,
pre-stop, package and false motion controls. The marker selects the host
decoder. It does not change the client, observer timing or launch commands.

To query the original live pair after successful startup, see the separate
[native Background client](tests/frame_requirements.md). Omit `board/run/vrreq`
for the original observation.

For a one-worker comparison with [#1204](https://github.com/DeandreT/frico/issues/1204),
add only an empty regular `board/run/frame-one-worker` to a fresh `pico-trace`
first-image fixture without `vrreq`. The default remains `LP_NUM_THREADS=2`.
The marker sets `LP_NUM_THREADS=1` on the startup process tree. The observer
checks the original compositor's exec environment while it maps Lavapipe;
missing or conflicting evidence disqualifies the comparison. This verifies
the setting, not the number of scheduled threads. The marker does not select
or change the optional native client.

Keep the same scene, pacing and deadlines. An open binary pending wait
without a correlated push still stops before enqueue. A push alone shows
progress past that boundary; require the existing WSI, first-image, lifetime
and shutdown checks for success. Improvement suggests sensitivity to worker
concurrency under emulation. Another timeout cannot distinguish slow execution
from a missing signal or establish a physical PICO failure.

#### Compare a live binary wait

For the virtual pre-enqueue stall in [#1204](https://github.com/DeandreT/frico/issues/1204)
and [#1567](https://github.com/DeandreT/frico/issues/1567), build with
`--trace-sync` instead of `--trace-first`. This applies `frame_sync.patch`
last. Use the same first-image markers, default two workers and no optional
client for comparison with #1204. Keep the normal deadlines and scoring.

The worker borrows the final Lavapipe signal targets immediately before
command execution and withdraws them before the final flush. The presenter
borrows binary wait zero around `vk_sync_wait`. The second arrival compares
live `vk_sync` object identities under a diagnostic mutex. Neither side holds
it over a driver call. At most one extra slot (kind 32) carries the present
ordinal, queue, executing serial and equality bit. No pointer leaves the process.

Read `Live binary sync` for an open single wait before enqueue:

- `same`: this execution targets the waited object. Check `flush` (45) for
  passage beyond the command loop, `signal` (46) for return from that flush
  and `driver-done` (47) for submission return. Raster task milestones alone
  do not establish any of these. A match cannot prove signal delivery.
- `different`: that execution targets other objects. Identify the actual
  producer before attributing the wait to this command buffer.
- `unknown`: no supported overlap or insufficient evidence. The comparison
  requires one device queue, a complete preceding submission history and
  one to eight distinct unflagged binary targets. Missing, duplicate, stale,
  unsupported or cut-off evidence cannot establish inequality.

Generated host controls: compile `frame_sync_control.c` with `-std=gnu11
-pthread` and assertions enabled, then run it and `python3 -B -m unittest
test_frame_sync test_frame_first` from `xr/driver/tests`.

#### Locate execution after a live match

`--trace-scene` adds one overlay to `--trace-sync`. Use the same virtual
first-image configuration. Mesa 26.3.3 calls `finish_fence` inside command
handlers (including pipeline barriers) and again after command traversal
and unbind. Each call flushes, waits with `OS_TIMEOUT_INFINITE`, then
releases the reference. Event waits can still spin after this helper.
All of these precede the queue's final flush (45).

For the first selected single-buffer execution, slot kind 51 reserves a
cursor. Its timestamp marks **reservation**. Only its aligned result word
changes: command entries visited (including nested lists) times 16 plus
the latest phase. No per-command clock or log slot. Kind 54 records return
from `lvp_execute_cmds` before the sync probe withdraws its borrowed targets.

Kinds 52 and 53 pair by anonymous scene ordinal in the call field.
52 marks dispatch to the rasterizer. 53 requires the software fence count
to reach rank under Mesa's existing mutex. The worker copies the ordinal
before signaling and samples the cursor after unlocking. The submitter can
already have resumed by then. No fence or scene is read back. A larger final
ordinal proves further command entries after that sample; an unchanged
ordinal cannot distinguish expensive work, descheduling or deadlock.
Rank alone does not identify the object of a later wait.

Use `Execution` only with a matching live sync and consistent queue history.
Missing rank evidence stays unknown even with two pre-signal markers. The
fifth scene emits cutoff 55; the entire extension uses at most eleven slots.
Run `test_frame_scene` alongside the first-image controls and compile
`frame_scene_control.c` with `-pthread` and assertions enabled.

#### Time direct draws in the virtual fixture

`--trace-draw` layers a submit-worker timing window on `--trace-scene`.
Use the same first-image markers, two workers and clocks. Read `Draw
timing` after the original compositor exits. The header gives the monotonic
origin in ns. Each entry is `command ordinal:phase@elapsed microseconds`.
Subtract paired timestamps on the same ordinal. An open phase has unknown
duration; compositor reap is not its return. Compare timestamps with the
scene rank publication and watchdog separately.

- `progress` samples every sixteenth command entry outside direct draws.
  `draw` / `indexed` precedes state emission; `state-ready` follows it.
  `submit` and `submit-done` surround the actual Gallium `draw_vbo` call.
  `draw-return` marks handler return. Inside submission, `derived` and
  `geometry` bracket llvmpipe state updates and geometry processing with
  their `-done` partners. Geometry return does not establish raster completion.
- `fragment`, `setup` and `vertex` start synchronous variant callbacks.
  `variant` follows any context lock. `LLVM` through `LLVM-done` includes
  module preparation and function lookup (ORC may compile on lookup), plus
  the fragment variant's linear check where applicable. `variant-done`
  follows unlock. These are inclusive wall times, not CPU or pure compiler
  times. Other threads, indirect draws and other shader stages are outside
  this attribution. A missing callback cannot establish a cache hit.

Kind 56 counts transitions. Up to 32 kind 57 slots retain the latest
transitions as atomic words. Slot timestamps only record allocation.
Read complete sequences from a retained command boundary; a clipped
prefix cannot supply an entry time. Invalid clocks, sequence loss, phase
conflicts, missing reap or unsupported sync/scene evidence give `unknown`.
The recorder disables itself on clock failure or range exhaustion.
`test_frame_draw` exercises the native recorder with a generated clock.

#### Compare compiled objects in the offline fixture

Build once with `--trace-cache` in place of `--trace-draw`. Use the
two-worker, client-free first-image inputs with the same pinned Mesa,
LLVM and application files for all boots. For a separately authorized
pair, supply a fresh private output path on the fixture volume:

```bash
python3 -B "$tests/frame_cache_pair.py" "$I" "$OUT"
```

The default is a cold/warm pair. For a separate comparison, add
`--cumulative` to run exactly three arms: `cold`, `once` (one prior fill)
and `twice` (two prior fills). Each comparison starts with a new private
ext4 image. Each boot has a fresh overlay and home. Only published
multi-file entries from the selector's `MESA_SHADER_CACHE_DIR` cross
boots. The mutable index and unfinished writes stay behind. No host
mount or imported cache is used.

The guest records the session result before cleanup. After the subreaper
returns, the guest checks for remaining session users' processes before
copying. It verifies the copy before publication and unmounts the image.
The next boot checks the predecessor's digest before launch and creates
fresh seed links. The second fill must preserve the first and add entries.
Growth alone cannot identify which variants were saved. A carried sample
identifies a delivery from that arm's seed, not the boot that created it.

The runner checks both library digests between boots. A failed trial
still fails the comparison, even if cleanup succeeds. An ordinary selector
failure can supply a fill only with complete transport, original child
exits, verified transfer and validated worker evidence. Missing evidence
stops the comparison. Interrupted calls have unknown outcomes and durations.
Compare completed DISPLAY presentations independently of cache hits.
Keep serial logs private and dispose of them after reporting.

Mesa 26.3.3 uses MCJIT here. `lp_screen.c` keys llvmpipe's disk cache
by driver and LLVM identifiers, Gallivm flags, CPU capabilities and
vector width. Fragment and vertex use serialized NIR and variant state;
vertex also keys the input count. The draw context wires vertex lookup
to the same llvmpipe cache. Missing identifiers, disabled or unwritable
storage, empty objects and fallback fetch helpers embedding native
pointers can prevent reuse. Writes can still be pending at process loss.
Setup passes `NULL` to `gallivm_create` and only reuses live variants.
All three paths have in-process variant caches.

Kind 58 records up to 36 synchronous fragment and vertex samples on the
selected worker. Each atomic word holds three 20-bit samples, oldest in
the low bits: LLVM completion sequence (14 bits), stage (2), outcome (4).
The decoder checks each retained completion against its stage and sample.
When the timing window wraps, earlier samples keep their own stage and
sequence; their timing remains unknown. An interruption between LLVM
completion and publication leaves the final sample unobserved. A callback
that exits before LLVM completion supplies no sample. Overflow invalidates
the cache evidence.

The warm guest keeps a fixed seed link for each restored multi-file entry.
Mesa compares the open descriptor of the validated read with that seed's
device and inode before closing it. Renaming or removing the live path
does not change which object was read. A carried hit also requires MCJIT
to receive a buffer. The report separates other deliveries, compilation,
unknown origin, multiple object notifications and no observed object.
Only a single carried delivery establishes cross-boot reuse.
An in-process hit bypasses these callbacks. Neither file counts, Vulkan
pipeline cache activity nor aggregate exit statistics prove object delivery.

Compare first presentation, loss and shutdown before interpreting timing.
Use paired draw markers only where retained; counts cover the worker,
not a particular ordinal. Keep codegen fixed across the pair. A separate
guest experiment can vary the LLVM optimization level.

#### Compare cold MCJIT code generation

Build one `--trace-codegen` ICD for both two-worker `pico-trace`
first-image boots. Use identical inputs without `vrreq`, the one-worker
marker or a transfer disk. In each private input copy put a guest-readable
`board/run/frame-codegen` file containing `default` or `nopt` followed by
one newline. Each boot creates an empty shader directory in its fresh
home. Only `nopt` sets `GALLIVM_PERF=nopt` on the startup process tree.

In Mesa 26.3.3, Gallivm reads this option at initialization. Fragment,
setup and vertex callbacks share the MCJIT path. With LLVM 21 both arms
run `default<O0>` on uncached modules. `nopt` reduces the second pass
list to `mem2reg` and changes the engine level from Default (2) to None
(0). It changes the cache namespace and can slow subsequent execution.

Kind 59 reports the first successful uncached engine creation inside a
selected draw. The result packs the shader phase (12–14) above the low
four bits of the actual engine level. This proves the observed setting
for that stage only. It does not establish LLVM return, elapsed compilation
time, command completion or presentation. Missing or mismatched evidence
leaves the comparison unverified. Score each boot independently.

#### First-image slot reference

Read the physical slot numbers in the original 128-record log. Kinds 1–9
alone establish creation, acquisition and presentation results. The
additional records use the same clock and commit protocol:

- 10 reports the actual DISPLAY callback assignment, software flag and
  blit type. 11 samples each device queue's last worker serial and stage
  after the first successful acquisition. An idle queue can retain its
  last completed serial.
- 12–19 and 29 follow the first matching image through present, submission,
  binary pending waits, enqueue, software fence and display callback return.
  A push (17) pairs a present with a queue and submit serial. An earlier
  submit on that queue establishes order only. Other queues are context.
- 20–28 follow DISPLAY entry, CPU copy, mutex acquisition, queueing,
  real atomic submission and return, flip and subsequent retirement of
  that same image. Test and cleanup commits have no present token.
  30 records an explicit release before presentation, anchored to acquire.
- 40–49 describe actual worker phases and software raster progress.
  Queue IDs are process-local ordinals; submit serials are queue-local.
  A scene inherits the submitting worker's identity at dispatch. Bin
  milestones are per raster task and scene, not frame totals. A task
  reaching its fence signal does not establish whole-fence completion.
  Unattributed scenes are omitted.

Allow 21 path records plus one path cutoff (31), and 17 worker records
plus one worker cutoff (50). Cutoffs report the first omitted kind and
invalidate diagnostic completeness independently of recorder overflow.
With six initialization slots and all 40 extras, 16 full five-record
cycles fit. No missing event after a cutoff establishes a blocked call.
The driver can abort mid-write, and terminal gaps remain failures.
Neither queue success nor a software flip callback proves visible scanout.

### Interpret the bootstrapper logs

`pico-trace` also records the launcher and conditional `-shutdown` command
boundaries. After the existing four-second drain, it reads only the current
`vrclient_vrstartup`, `vrstartup`, `vrserver` and `vrcompositor` text logs.
Use a fresh guest home. Require `BOOT-END`; missing output is unknown.
`BOOT-UNKNOWN` marks missing or ambiguous evidence, including rotation,
unusable clock samples, incomplete files, more than 1 MiB or more than 96
classified records per file. Unrecognized text contributes no event.

Each `BOOT-CLOCK` gives monotonic, realtime and monotonic nanoseconds.
`BOOT-EVENT` ends with the estimated monotonic interval for the runtime
timestamp, allowing one timestamp unit and the observed clock offset
range. The classifier rejects offset spreads above 5 ms. These samples
cannot rule out transient clock changes or delays before logging.
`BOOT-REAP` marks when the parent observed an exited child, after the
kernel made its wait status available.

The startup and stop clients share log names. Require a distinct role
header inside the corresponding command window, with consistent process
identity across available headers. A quit attributed to `vrstartup`
has a known invocation only when the server's initiating process matches
that header. A connect attempt is not a demonstrated start of a wait.
Keep explicit response timeout, failed read, invalid response and success
separate. A generic socket error alone cannot identify the peer. Compare
the latest classified compositor progress, explicit failure and startup
completion separately; a gap does not establish a stall or a deadline.
