# Windows OpenTTD title on ARM64 Proton

This opt-in check stops at the automatic title viewport. Use the
[private Proton guest](README.md#private-staging) with the same verified
ARM64 UMU-Proton and SteamRT 4 archives. Skip the OpenVR DLL, compiler
and diagnostic PE. Before creating `home.ext4`, stage the official
[Windows x64 ZIP](https://www.openttd.org/downloads/openttd-releases/16.0)
([license](https://github.com/OpenTTD/OpenTTD/blob/16.0/COPYING.md))
and [OpenGFX](https://www.openttd.org/downloads/opengfx-releases/8.0)
in the fresh home:

```bash
set -eu
umask 077
cdn=https://cdn.openttd.org
curl -fSLo game.zip "$cdn/openttd-releases/16.0/openttd-16.0-windows-win64.zip"
curl -fSLo gfx.zip "$cdn/opengfx-releases/8.0/opengfx-8.0-all.zip"
sha256sum -c - <<'EOF'
db4a41bb5f5c4fa331a4fa0fd3a35222d3c61465351955c67001d701b435038a  game.zip
43a0c1dabf39cb865394f3a6cc36d4da5c10ecfaaf55652043104806810903be  gfx.zip
EOF
python3 -m zipfile -e game.zip home
mv home/openttd-16.0-windows-win64 home/title
python3 -m zipfile -e gfx.zip home/title/baseset
file home/title/openttd.exe | grep 'PE32+.*x86-64'
```

Keep `opengfx-8.0.tar` intact. Add no music, sound, saves or profiles.
In `home/sw` put regular ARM64 copies of the [Frame guest software
graphics inputs](../../../xr/driver/FRAME_KMS.md#inputs) listed under
`extra`, the matching `lvp_icd.aarch64.json`, Noble `libbsd.so.0` and
`libmd.so.0`, and Frame's dereferenced `libtinfo.so.6`. Also provide
`libGLX_mesa.so.0` from `libGLX_mesa.so.0.0.0`. Keep these private and
readable by UID 1000. The guest X server also needs the software GL
libraries under `/usr/lib` and `swrast_dri.so` in `/usr/lib/dri`.
Do not add all of `/run/host/usr/lib` to the container search path:
mixing loaders and libc breaks startup.

Stage `check.sh` as `/run/check` and `openttd.py` as `/run/openttd.py`
alongside the guest guard. In place of the default session command run
`dbus-run-session -- /run/check openttd` as `steamos` in the offline
guest. Keep the external guest deadline. The check starts authenticated
Xvfb and Openbox, disables optional Xalia, bootstraps a new prefix and
uses `proton runinprefix` with Win32 GDI, `-m null -s null -I OpenGFX
-r 800x600 -x -c C:\openttd.cfg`. It sends only `WM_DELETE_WINDOW`.

Require all of the following:

* `LIVE` shows the Windows executable, ARM64EC FEX and ARM64 Wine
  `ntdll.so` together in the container mount namespace.
* Inspect `$HOME/title.xwd` privately before discarding the snapshot.
  For example, copy it after the session to a dedicated empty guest
  output disk before poweroff and convert locally with
  `magick xwd:title.xwd title.png`. Verify the logo, landscape, menu
  and 16.0 footer. Leave the survey untouched. A caption alone cannot
  establish successful drawing.
* Require `OPENTTD-EXIT 0`, `TITLE-DRAINED`, `RUNTIME-EXIT=0` and
  clean guest poweroff. A timeout fails even if the image looks right.

Wine can warn about window hints and activation. This checks software
rendering only. It does not exercise Steam-managed selection, accelerated
rendering, audio or gameplay. Retire all private inputs, logs and images.

## Stock wrapper on a reused prefix

After both [cold-boot preference checks](PERSISTENCE.md), keep the
unmounted home disk for one more boot. Extract the two verified archives
above into separate private staging. At guest startup copy only the
resulting `title` directory into the test home, owned by UID 1000.
Keep `/run/preference.exe` and `/run/challenge` identical to the two
controls. Add `/run/openttd.py` and use the same guard and launcher.

Run `dbus-run-session -- /run/check title-reuse` as `steamos`. This
mode skips prefix bootstrap, uses `waitforexitandrun` with the Windows
path and leaves both DLL preferences and OpenTTD's video driver selection
at their defaults. Sound and music remain disabled. Do not infer a
particular graphics backend from the image.

Require the same private title image and normal close checks above.
`OPENTTD-EXIT` now reports the wrapper status; check the game and helper
exit traces individually. Require `TITLE-PREFERENCES-RETAINED`, repeat
the clean unmount and offline filesystem checks, and compare the prefix
identity and both values again before removing all staging.
