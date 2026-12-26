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
