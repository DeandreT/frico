# Cold-boot preferences through stock Proton

Use the [offline guest](README.md#private-staging) with the same verified
ARM64 tool and runtime, [software graphics libraries](OPENTTD.md) and
authenticated desktop as [the wrapper check](D3D12.md#stock-wrapper-and-passive-shutdown).
Skip the game, OpenVR inputs and other clients. Only use a new private
test home. Never attach an existing user profile.

In private scratch, with `R` set to the checkout, build once:

```bash
umask 077
x86_64-w64-mingw32-gcc -Os -Wall -Werror -nostdlib -mwindows \
  -Wl,--entry,preference_entry,--no-insert-timestamp -o preference.exe \
  "$R/bringup/steam-play/proton/preference.c" -ladvapi32 -lkernel32
python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_hex(16))' >challenge
```

Stage `preference.exe` and `challenge` as regular UID 1000 readable
files in guest `/run` alongside the guard and executable `check`. Keep
these inputs identical across both starts. Use one dedicated 8 GiB
raw ext4 `home.ext4` on virtio-blk, writable **without** `snapshot=on`,
mounted `rw,nosuid,nodev` on `/home/steamos`. Keep recovery read-only
and use a fresh RAM overlay on each boot.

1. Run `dbus-run-session -- /run/check pref-write` as `steamos`.
   The GUI-subsystem PE exclusively creates `C:\frico-preference.txt`
   and `HKCU\Software\Frico\ColdBoot`, writes the same string to the
   file and `Preference` value, closes both and allows 40 seconds for
   periodic flushing. It does not call `RegFlushKey`.
2. After the session returns, PID 1 must `sync`, unmount `/home/steamos`
   successfully from outside that directory, then power off. With QEMU
   stopped, require clean `dumpe2fs -h home.ext4` status and a passing
   `e2fsck -fn home.ext4`. Use read-only `debugfs -R` to check the
   challenge in `/compat/pfx/drive_c/frico-preference.txt` and the quoted
   `Preference` in `/compat/pfx/user.reg`. Record the filesystem UUID
   and `stat /compat/pfx` inode and generation.
3. Cold boot the same disk and run `dbus-run-session -- /run/check pref-read`.
   This skips prefix bootstrap. The PE opens the existing file and reads
   the value through `RegGetValueW` without writing either. Repeat the
   shutdown and disk checks; require unchanged prefix identity.

For each boot require zero client and helper exit traces, `WRAPPER-EXIT 0`,
`PREFIX-DRAINED`, `PREFERENCE-PASS` and `RUNTIME-EXIT=0`. Review bootstrap
and application logs separately for registry errors. Retire all private
inputs and outputs after the last check.

Wine's [mount manager](https://github.com/ValveSoftware/wine/blob/e60892cc2398b0a83c332a2078c7b85e47bdb42b/dlls/mountmgr.sys/mountmgr.c#L569-L584)
reports a nonzero root `NtFlushKey` every time a periodic attempt fails.
The message omits the failing hive and status. The [periodic writer](https://github.com/ValveSoftware/wine/blob/e60892cc2398b0a83c332a2078c7b85e47bdb42b/dlls/ntdll/unix/registry.c#L949-L1079)
normally replaces a single-link registry file via `savereg.tmp`.
At [server shutdown](https://github.com/ValveSoftware/wine/blob/e60892cc2398b0a83c332a2078c7b85e47bdb42b/server/request.c#L933-L938)
Wine separately saves dirty branches. Check actual retained data even
when the process exits successfully. This checks clean shutdown only.

## Installed Phoenix variant

Start from the [ordinary installed shutdown check](../../full/STORAGE.md#ordinary-startup-and-shutdown-regression)
with a fresh 16 GiB pair, Phoenix `Image`, the normal graphical target,
`-nic none` and no device passthrough. Keep the measured root, OverlayFS
upper and existing `/run/frico-home` bind to `/home`. Do not attach the
Debian fixture's virtio home or another copy of the same state UUID.

Put the verified extracted tool, runtime, `sw` libraries, preference
inputs, `check.sh`, `openttd.py` and [verified title directory](OPENTTD.md)
on a separate read-only NVMe probe disk. Mount it `ro,noload,nodev,nosuid`
under `/run` in the VM. Keep the observer and all test changes out of
the production archive. In the guest-only observer after graphical
startup, verify `/home/steamos` belongs to UID 1000. Stage the usual
`/run` inputs, including the guest guard. Give the diagnostic a fresh
private runtime directory owned by that UID with mode 0700.

Phoenix can expose a down virtual `teql0` without a NIC. In the guest
copy of `check.sh` only, replace the exact `ls /sys/class/net` comparison
with the following checks. Keep the separate Steam directory exclusion.
Run the same checks before mounting the probe disk.

```bash
set -eu
for dev in /sys/class/net/*; do
    [[ ${dev##*/} != lo ]] || continue
    [[ ! -e $dev/device && $(readlink -f "$dev") == /sys/devices/virtual/net/* ]]
    (( ! ($(cat "$dev/flags") & 1) ))
done
awk 'NR>1 && $1!="lo" {exit 1}' /proc/net/route
if [[ -f /proc/net/ipv6_route ]]; then
    awk '$NF!="lo" {exit 1}' /proc/net/ipv6_route
fi
```

Use the installed `steamos` UID and GID, a clean environment and a
private D-Bus session. Scope `XDG_RUNTIME_DIR`, `LD_LIBRARY_PATH=$HOME/sw`,
`LIBGL_DRIVERS_PATH=$HOME/sw` and `LP_NUM_THREADS=2` to the diagnostic.
Keep the Xvfb desktop separate from the seat. On `seed`, copy the tool,
runtime and software libraries to the fresh home preserving modes and
symlinks, then run `pref-write`. On `readback`, copy only the title
directory and run [title-reuse](OPENTTD.md#stock-wrapper-on-a-reused-prefix)
instead of `pref-read`. Leave the survey untouched and request only
normal window close.

After each passive drain and runtime exit, unmount the probe disk,
request the ordinary serial reboot and apply the linked detached
filesystem checks, including absence of `needs_recovery`. Use
`/home/steamos/compat/pfx` on the detached partition for both preference
checks and the directory inode and generation. Inspect
`/home/steamos/title.xwd` privately after the second exit. This variant
checks retention on disk across title startup; only the separate
`pref-read` client checks both values through WinAPI after reboot.
