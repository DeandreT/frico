# Offline Steam setup under memory pressure

Use the [virtual seat](virtual-seat.md) with an empty, account-free home,
no network device and working loopback. Keep all changes in the disposable
VM. Never install this instrumentation on a headset or host. Preserve the
stock login, user manager, client launcher, health checks and board masks.

## Isolate the display and storage

Use the single SteamVR attempt and software CEF settings from the virtual
seat comparison. In a **guest-only copy** of `/usr/lib/steamos/gamescope-session`,
replace `--backend openvr` with `--backend headless` and set both nested
and output sizes to 1280 × 800. Override the guest Gamescope service's
`ExecStart` with that copy, retaining the two X servers, readiness
notification and session target. This tests a real user session with a
virtual output. It cannot qualify an HMD or the production OpenVR backend.

Use 8192 MiB of guest RAM and a fresh 6 GiB ext4 home disk following the
checkpoint procedure. Allow 540 seconds for the guest Steam start job.
Confirm provisioning by the health check and verify the actual mount
before reusing the disk in snapshot mode. Keep the two login observations
30 seconds apart before inspecting the user manager.

This configuration streams the Btrfs image into a read-only zram device.
The board uses another zram device. The root overlay, including `/var`,
uses a 3 GiB tmpfs upper. Only `/home` has moved to disk. A diskless home
would consume additional memory. The [storage-backed profile](STORAGE.md)
instead keeps the root image and writable state on storage. Report which
profile was measured, even when both guests have the same RAM limit.

## Verify effective client flags

Once the existing user manager reports a running Steam MainPID, confirm
the actual arguments. In the disposable guest, print only selected flags:

```bash
for pid in $(pgrep -u 1000 -x 'steam|steamwebhelper'); do
    echo "$pid"
    tr '\0' '\n' <"/proc/$pid/cmdline" |
        grep -xE -- '-(deckard|gamepadui|vrgamepadui|steamdeck|steamos3|skipinitialbootstrap|cef-enable-debugging|cef-use-vulkan|cef-disable-gpu(-compositing)?)|--disable-gpu(-compositing)?'
done
```

Check the main client and the browser helper separately. A configured
environment value alone does not establish which switches took effect.
Compare only new entries in the helper's graphics report on a reused home.
Record whether `vrserver` and `vrcompositor` are alive during allocation.
An earlier attempt can leave a headset error in the logs. Likewise, a
previous `FirstPaint` says nothing about the current helper. Record the
initial file sizes and handle truncation or replacement at startup.

## Measure the failure

Record guest uptime, service MainPID, helper PIDs, CPU time and these
counters together at regular intervals, on a fault, and before reboot:

```bash
cat /proc/uptime /proc/swaps
grep -E '^(MemFree|MemAvailable|Shmem|SwapTotal|SwapFree|SwapCached|AnonPages|Dirty):' /proc/meminfo
for z in /sys/block/zram*; do
    echo "$z"
    cat "$z/disksize" "$z/mm_stat"
done
for path in / /home /var /tmp /run /run/user/1000 /dev/shm; do
    findmnt -n -T "$path" -o TARGET,FSTYPE,MAJ:MIN
    stat -fc '%b %a %S %d' "$path"
done
```

`stat` reports total blocks, available blocks, bytes per block and free
inodes. For zram compare the first three `mm_stat` fields: logical data,
compressed data and actual memory used. Identify swap through `/proc/swaps`.
Free swap slots do not extend a tmpfs quota. Swapping into zram still costs
RAM, and `swapoff` needs space to bring pages back.

For a private fault probe, use a guest-only `kernel.core_pattern` pipe
with the initial-namespace PID (`%P`) and signal (`%s`). Set a small
positive `kernel.core_pipe_limit` so `/proc/PID` remains available during
inspection. Read only the ELF header, program headers and notes through
`NT_SIGINFO`, then close the pipe. Never save a core, mapped contents,
addresses, command lines or raw pathnames. On little-endian ARM64 the
signal number and `si_code` are signed 32-bit fields at offsets 0 and 8
of the note descriptor; the fault address is at offset 16 for `SIGBUS`.

Match the address to the half-open interval in `/proc/PID/maps`. Compute
the file offset as `mapping_offset + address - mapping_start`. Match the
device and inode through `/proc/PID/map_files` or an open descriptor;
record only the process role, mapping type, file length, allocated blocks
and backing filesystem capacity. Distinguish named `/dev/shm` objects
from `memfd`, System V IPC, anonymous memory and files on other mounts.
Check whether the page extends beyond the file's last valid page. A
shared write fault inside the file with no free tmpfs blocks can raise
`SIGBUS` even while RAM and swap remain available. Check subsequent
signals in the parent independently.

## Identify the allocating thread

In a disposable guest with syscall tracepoints, create a private tracefs
instance before launch. Set a small per-CPU buffer and install each filter
**before** enabling its event. Skip an event if its filter fails. Use
`events/syscalls/sys_enter_ftruncate` with `length == 26214416` and
`sys_enter_mmap` with `len == 26214416 || len == 26218496` for a 4 KiB
page guest. Count events by thread ID, joining against `/proc/PID/task`
while the processes are alive. The main thread has the process ID.
Count failed calls separately using `sys_exit_ftruncate`, `sys_exit_sendmsg`
and `sys_exit_sendto` with `ret < 0`. Check trace overruns and avoid
counting the same snapshot twice. Disable the instance after sampling.
Keep only aggregate counts, intervals and roles. Never export trace lines.

Check for the Valve `u<uid>-Shm_<hex>` class in the descriptor inventory.
Compare live descriptors and mappings with creation counts: repeated calls
alone cannot distinguish reuse from growth. A 25 MiB payload plus 16 bytes
does not equal one tightly packed four-byte frame at either 1280 × 800
or 1920 × 1200. The name and size cannot identify the message contents,
recipient or reason for allocation. Do not inspect the payload.

For a timing comparison, keep the same provisioned snapshot, launcher,
display, four vCPUs and memory budget. Replace `-accel tcg,thread=multi`
with `-accel tcg,thread=single -icount shift=1,sleep=off`. This changes
both scheduling and guest time. Keep a host deadline independent of guest
uptime. Check that the second login observation precedes inspection even
if the guest clock advances quickly.

Compare two cases directly: does the helper keep creating objects while
only it holds them, or do both main threads map the same bounded set before
browser creation? Match the device and inode for **each** object in both
processes. Count new `BrowserCreated` and `FirstPaint` events separately.
Shared mappings establish access, not an application acknowledgement.
Keep sampling after the first visual match: display loss can occur while
the same processes and shared objects remain alive.

## Account for retained blocks

Sample before the client starts, during growth, while stopping the unit,
after the main process and helpers exit, and again before shutdown. Use
the same mount namespace as the client, or verify the mount device matches.
Keep only aggregate counts and KiB by process role and object class.

- Enumerate regular files on the `/dev/shm` device and count allocated
  bytes as `st_blocks * 512`. A file can be much larger than its allocated
  pages. Group the recurring 25 MiB plus 16 byte objects separately.
- Join file descriptors and mappings from live processes to those objects
  by device and inode. Count each inode once, even when multiple processes
  map it. Include unlinked objects reachable through descriptors or
  `map_files`. Record unresolved mappings and the difference from filesystem
  usage. Enumeration races with allocation and exit.
- Compare the client, browser helper, Gamescope, both X servers, observer
  and remaining processes. A named object can retain blocks after the last
  mapping disappears. Do not delete shared files to force reclamation.
- Separate `ExecMainStatus`, the final unit result, helper drainage,
  filesystem reclamation and the guest reboot marker. An exit of zero
  does not establish that the guest has room to turn off swap.

### Follow one replacement in the same login without reading pixels

Use one fresh 7680 MiB temporary seat with compressed home, software CEF
and the 1280 × 800 headless profile above. Use four vCPUs, single-thread
TCG and `-icount shift=1,sleep=off`. Use the virtual seat's guest-only
single-attempt settings and normal provisioning, allowing 540 seconds
for Gamescope startup and 760 for Steam. Keep the packaged control-group
stop and 20-second timeout. Leave IPC and login policy unchanged.
Do not send input, trigger
logout, delete objects or create pressure. Skip all image capture.

The compressed home covers a tmpfs mount. Open `/home` as a directory,
read `mnt_id` from `/proc/self/fdinfo/<fd>` and match that ID to the
first field of exactly one `/proc/self/mountinfo` row. Require `/home`
as its mountpoint and `btrfs /dev/zramN` after the ` - ` separator.
Check Btrfs magic `0x9123683e` with `fstatfs` on the same descriptor.
Mount listing order and the directory's `st_dev` cannot identify the
backing block device. Close the descriptor before observation.

1. After the serial login gate, inventory the shared mount. Record the
   active session and the PID and start time of the user manager,
   notify-ready Gamescope and both Xwaylands. Check both displays with
   `xdpyinfo`. Let `start-pre` finish. Verify the UID 1000 `steam.service`
   MainPID against `$HOME/.local/share/Steam/steamrtarm64/steam`. Match
   its direct `steamwebhelper` by executable, parent, `-steampid` argument
   and service cgroup. Track the unit invocation and both process start
   times as the generation.
2. Require a fresh `FirstPaint` entry and two jointly mapped 25 MiB + 16
   byte files. Keep the full inventory, including any helper-only files.
   Sample for at least 90 guest seconds after both conditions hold.
   Require the same live generation and shared pair throughout. This
   measures process and mapping continuity only.
3. Continue sampling during
   `systemctl --user stop steam.service` and again after it returns. Record
   the command status, `MainPID`, `ExecMainCode`, `ExecMainStatus`, `Result`
   and surviving helpers separately. Require normal client and direct
   helper exits, an inactive unit, empty cgroup and no surviving client
   or helpers. Sample the direct helper's `/proc/PID/stat` during the
   stop. Check field 22 against its start time and read field 52 (wait
   status) in state `Z`. Missing exit evidence blocks the start. Stop
   on any failed prerequisite. Never overlap generations.
4. Recheck the seat, inventory the gap and record log offsets by inode.
   Exclude earlier paint lines even if logs rotate, truncate or copy.
   Request one `systemctl --user start steam.service`. Require a new
   invocation, client and helper. Repeat the first-paint and 90-second
   checks. Measure the final drain and check the seat again before
   ordinary serial reboot.

Report how many originals remain named, disappear or survive unlinked
with holders. Count which originals and new files the replacement client
and helper actually map together. New mappings of surviving originals
show reuse; a new pair alongside retained originals shows accumulation
over one restart. Distinct identities after removal indicate replacement.
Track device and inode together, checking birth time where available.
Treat interrupted tracking or possible inode recycling as ambiguous.
Report previously helper-only files separately from the original pair.
Compare peak allocated blocks and minimum free blocks and inodes for
each generation. Use [seat_memory.py](seat_memory.py) for the shared
pair, identity classification and drain checks.
Never hold an extra descriptor to preserve identity or publish object
names, contents or identifiers.

On a failed prerequisite or incomplete measurement, return nonzero after
final sampling. Always signal the serial coordinator to request ordinary
reboot. Check measurement status independently of serial completion.

Keep the shared mount for qualification. A service-private tmpfs can have
a different default quota and hide names from SteamVR, audio services and
other clients. Its disappearance on exit cannot demonstrate that the
running helper releases objects.

## Verify the setup window

Require a viewable Steam window and a live client and helper. On both X
servers, compare only account-free reference regions from a matching
1280 × 800 setup screen. Use `XGetImage` on the window and, when available,
its `XCompositeNameWindowPixmap` pixmap. For the controller use
`(x=277, y=177, width=218, height=384)` and for the arrow use
`(574, 715, 132, 55)`. Require nonuniform pixels and mean absolute
green-channel error below 6 on a 0–255 scale for **both** regions in the
same drawable. Keep just scores and process lifetimes. Do not read the
account or QR area, save screenshots, or infer display output from
pre-login JavaScript alone.

Start pixel reads only after the initial allocation measurements. Use
ordinary `XGetImage`, without an MIT-SHM capture buffer. Require consecutive
matches over time with unchanged main and helper PIDs, stable shared-memory
usage and no restart. Score recovery after a crash separately from a
successful first launch.

## Separate compositor readiness, client exit and logout

Track each Gamescope start by PID and monotonic start time. Compare both
X servers with bounded `xdpyinfo` queries from the existing session.
Record the unit state, pending jobs, cgroup CPU time and wait states.
An X server can answer before Gamescope launches `gamescope-onready`.
Compare execution of that script, `xhost`, `xrdb` and `systemd-notify`
with the unit's active timestamp. A missing event before tracing began
is inconclusive. Keep the shipped notification path intact.

For the headless guest, compare the same two regions on the
[typed full composition](seat-capture.md) as well as the window and
pixmap. The former CLI procedure selected base capture even with a
trailing `3`. Use the private memory capture and decode in guest memory. Keep only
the region scores. Require at least 90 guest seconds of consecutive
matching samples with unchanged client and primary helper.

Compare `systemctl --user stop steam.service` with a separate native
`-shutdown` request on matched snapshots. For the latter, disable client
restart in the disposable guest, verify the live executable against
`$HOME/.local/share/Steam/steamrtarm64/steam`, and invoke that binary
from the Steam directory as the session user with its runtime library
path. Bound the sender and client drainage independently. Record any
service-stop fallback. Keep allocation tracing active through drainage.

Only in the isolated guest, after verifying the QEMU machine, checkpoint
mount identity and inactive client, stop SDDM to prevent immediate
autologin. Count remaining objects before logout, just after display
manager exit, and after the last session, user manager and runtime
directory disappear. A zero block count at that last boundary establishes
guest lifecycle reclamation. It cannot establish client cleanup on exit.
