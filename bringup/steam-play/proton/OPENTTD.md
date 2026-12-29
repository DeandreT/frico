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

## Check the title on an existing Gamescope seat

Use a disposable, offline copy of the [installed seat](../../full/virtual-seat.md)
and an independent prefix. The Xvfb launcher above creates a separate
desktop. For a standalone seat check, run the stock wrapper as the session
user on the existing game Xwayland. Keep the login gate and genuine
Gamescope notification. Leave Steam, window focus and the survey untouched.
Check the translated process and match the viewable title XID and client
geometry inside SteamRT and on the seat.

[`title_score.c`](title_score.c) checks the first two letters of the
800×600 automatic title. Build it for the observer's architecture. From
the verified OpenGFX tar above, read `opengfx-8.0/ogfxi_logos.grf` in
memory (SHA-256 `20644db32d97b2e1d7d7d9b73b0484b904a86f9e91752d9fc5f86bebb7706e5a`).
Do not commit the GRF or retain frames.

```c
int title_score(const uint8_t *grf, size_t length, const uint8_t *pixels,
                size_t bytes, size_t stride);
```

Validate an 800×600 **client** drawable before reading its top 98 rows
with `XGetImage` in `ZPixmap` format. Pass little-endian BGRX, byte
length and `bytes_per_line`. Check `depth` and `bits_per_pixel`
separately. Score the window and `XCompositeNameWindowPixmap` separately.
Report unavailable reads separately from zero matches. Reject `-1`
(invalid input); require `hits * 10 >= 347 * 9` for a match.

At 800×600, [automatic scale](https://github.com/OpenTTD/OpenTTD/blob/16.0/src/gfx.cpp#L1810-L1826)
is 125% with normal sprite zoom. The [title painter](https://github.com/OpenTTD/OpenTTD/blob/16.0/src/main_gui.cpp#L252-L270)
scales the 10-pixel gap to 12 and the baseline to 62. The O stays
29 pixels wide. The P starts 41 pixels later and 7 pixels lower.
Sample every third raster position in each sprite, skipping transparent
pixels and retaining all four static DOS palette colours, including shading.

Observe focus and [full composition](../../full/seat-memory.md) from
the first mapped sample, even on a low score. Compare account-free
title regions in memory at the actual output scale. Filtering can
change exact colours. Report scaled comparisons and changes over time
separately from the native score. Never infer presentation from mapping
or a matching pixmap. Reserve host time for `WM_DELETE_WINDOW`, passive
drain, user service stop and detached checks even if sampling stalls.

### Check native-size presentation

For a separate 1:1 control, change only the active `gamescope-session.target`
branch of the disposable headless wrapper. Set `--nested-width 800`,
`--nested-height 600`, `--output-width 800` and `--output-height 600`.
Keep `PerAppId`, both Xwaylands, the automatic title and the existing
filter and colour settings. Check the running Gamescope arguments and
the X dimensions. Check each delivered PNG's `IHDR` independently:
only an 800×600 output can use the native score directly.

As the session user, obtain only `GAMESCOPE_WAYLAND_DISPLAY` from the
user manager. Run a separate worker with one request outstanding:

1. Stage the [typed client and reader](../../full/seat-capture.md).
   Use `seat_capture.capture(Path(os.environ["XDG_RUNTIME_DIR"]), 38)`
   for a fresh private anonymous memory capture.
   Prior CLI samples used base capture despite the trailing `3`.
2. Bound request dispatch and roundtrip to 8 guest
   seconds and allow 30 guest seconds for delivery on a monotonic clock.
   The 38-second total alone cannot establish the 30-second interval
   after dispatch. If the entire request through delivery fits within
   30 seconds, that bounds the interval too. Otherwise require a separate
   dispatch timestamp or report the interval as unverified.
   Require client success after the matching completion event.
   Read through the PNG `IEND` trailer with a 6,000,000-byte cap.
   Distinguish no bytes, partial delivery and decode failure. Leave
   path retirement and descriptor cleanup to the reader on every path.
3. Decode the title strip in memory, convert RGB or RGBA to BGRX without
   resizing and apply the same 347-point check. Keep only aggregate
   results. Record request and delivery times separately; neither gives
   the exact capture time.

Keep sampling both drawables while the worker waits. Allow for initial
drawing after mapping and continue through subsequent natural updates.
Compare the same landscape region between independently delivered,
matching compositions to distinguish changing scenery from a static
logo. Report the native result separately from scaled output, physical
display and Steam-managed launch checks.

### Calibrate 1280×800 aspect fit

Use a fresh copy of the installed offline seat. Leave both nested and
output dimensions at 1280×800. Keep the Steam client running, the normal
login gate, headless Gamescope, two Xwaylands and `PerAppId`. Record the
running arguments, X dimensions, compositor identity and natural focus.
Do not set an app ID or request focus. Use the private type-3 memory procedure
above. With libpng's simplified API, keep the input buffer alive through
`png_image_finish_read`. Check every PNG's dimensions. Keep all pixel data
in memory and report every failed, stale or unavailable observation.

#### Predict the samples before capture

For [Gamescope ea3579ed](https://github.com/ValveSoftware/gamescope/tree/ea3579ed612151eaa005d526a2533e8932854f58),
check `src/main.cpp` (AUTO and LINEAR defaults), `calc_scale_factor`,
`paint_window_commit` and the full-composition screenshot branch in
`src/steamcompmgr.cpp`. The window's committed buffer must be 800×600,
with no zoom or overlay offset. At `--max-scale 2`, the smaller ratio is
4/3. Gamescope assigns the centered offset to an integer, truncating
106⅔ to **106**. `Layer_t::offsetPixelCenter` in `src/rendervulkan.hpp`
adds half a source pixel expressed in output units. The layer shader
multiplies by the reciprocal scale. Subtract half a texel to index pixel
centres. For integer output coordinates `(x, y)` the resulting indices are:

```text
u = (x - 106) * 3/4
v = y * 3/4
```

Check columns 0–105 and 1172–1279 for black. Compare the entire active
rectangle, x=106–1171 and y=0–799 inclusive. Clamp the last tap to the
source edge. In the SDR prediction, decode each channel from sRGB, mix
the four neighbours using the fractional parts of `u` and `v`, then encode
to sRGB and round to 8 bits. See `bind_all_layers` and `BlitPushData_t` in
`src/rendervulkan.cpp` and `src/shaders/{composite,colorimetry}.h`. The
view or shader can supply linear interpolation. The output alone does not
identify which executed. A runtime selection can differ from the defaults.

#### Independent control

Draw an opaque, static X11 chart on the game Xwayland. First use a
1280×800 drawable at 1:1, then an 800×600 drawable. Use zero-based
coordinates, BGR channel indices `c = 0, 1, 2` and unsigned 32-bit wrapping
arithmetic. The following defines the chart without a reference image:

```text
t = (x + 8191*y + 31) * 2654435761
t = (t XOR (t >> 16)) * 2246822519
t = t XOR (t >> 13)
channel = (t >> (8*c)) AND 255
if y < 100:        channel = ((x >> (c+1)) AND 1) * 255
else if y < 200:   channel = (x + 67*c) mod 256
else if y < 300:   channel = ((x + y + c) AND 1) * 255
```

Make the outer four pixels white on each side. For the second scaled
phase invert each channel (`255 - channel`) only in `[320,480) × [400,500)`.
Require both the window and named pixmap to match the entire source
exactly at each phase. Allow up to three independent deliveries per phase
for compositor latency. Require a focused matching composition for each.
Between the two matching scaled images require changed pixels confined
to x=532–746 and y=533–666 inclusive, including the filter footprint.

Require ≥99% of compared pixels within 3 levels on **every** RGB channel
and mean absolute channel error ≤1 on the 0–255 scale. Require the scaled
chart to reject each alternative by the same criteria: horizontal stretch
(`u = x * 5/8`), shifting the prediction one output pixel in either
horizontal direction, nearest sampling and bilinear mixing of encoded
values. Include the margins in the geometry check. Keep the criteria
fixed if a control fails.

Keep all three phases in one run. Discard every comparison from an invalid
decoder, even when individual decodes appeared to succeed. A static match
alone leaves freshness unqualified. Do not combine phases from different
boots or use a moving title to stand in for the chart transition.

To investigate a stale delivery, record guest monotonic times at
`XPutImage`, `XSync` return, each drawable read, screenshot request,
command return and PNG completion. Keep the four-second interval after
each sync; redraw the same phase for each attempt. Compare every patch
delivery directly to the previous phase in memory. Record X input focus
separately from compositor selection. None of these clocks identifies
the exact frame sampled by the screenshot worker.

In the isolated guest only, Gamescope's GPUVis `damage_win` and
`pushing wait for commit` markers carry XIDs. Check for a matching XID
on the other Xwayland before attributing either. Join `commit … done`
to a queued ID. Use the monotonic trace clock, check each CPU for losses
and establish marker coverage before interpreting any gaps. Completion
indicates availability; the marker does not identify the pixels actually
composed. Keep only the reduced timing evidence.

#### Separate title comparison

Only after calibration, use a fresh independent copy of the same installed
fixture and the automatic standalone title. Keep the original 347-point
score and 90% cutoff for both source drawables. For a separate exact
projection, read output `(106 + round(4x/3), round(4y/3))` for source
point `(x, y)`. Also predict the RGB at those output coordinates using
the request-time source and the fixed interpolation above. Apply the
same 347-point exact check to each. A one-level channel difference can
change this count. Keep both counts separate from the filtered comparison
and from any earlier projection using a different sampling rule.

For each delivered composition, compare against the request-time window.
Report the full rectangle `272 ≤ u < 335`, `62 ≤ v < 98`, then compare
all pixels in that rectangle whose **every nonzero-weight tap** lands
on an opaque O or P sprite pixel. Derive this mask from all decoded
sprite indices before the every-third-position sampling step, without
consulting the output. This excludes moving scenery behind transparent
pixels. Require the chart's error limits on the entire opaque support,
black margins and two matching compositions with changing landscape
in output `[220,1060) × [620,760)`. Verify translation, focus, normal
close, passive drain, Steam stop and detached state as for the native
control. A filtered match qualifies only this separate presentation check.
