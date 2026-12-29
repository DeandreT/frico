# First-light cancellation

From the repository root, run `sh bringup/kernel/first-light/test.sh`.
It needs a GNU C11 host compiler (`cc`), GNU coreutils, sed and curl. Pass the
root of an extracted [pinned Linux tree](https://github.com/overpressure/linux/tree/dc26a086d9744a3fbc6f0adedd0927ea4422a67f)
as the sole argument to run offline. The runner checks each full file's SHA-256
before extracting the listed ranges with their notices into temporary storage.
It builds and runs a host executable only.

## Licensing

Frico's original host code, test runner and documentation use the
[MIT License](../../../LICENSE). The Linux excerpts in the temporary
`pinned.h` and any portions derived from them retain their upstream licenses
and notices. The Sharp driver is GPL-2.0-only, so distribution of the combined
translation unit or executable must comply with GPL-2.0-only and preserve
the applicable notices.

## Boundary

Start with one selected encoder undergoing a full modeset. The test runs
`disable_outputs` and `drm_atomic_helper_commit_modeset_enables` from
[the atomic helpers](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/drm_atomic_helper.c#L1390-L1397).
The host maps each selected encoder phase directly to the corresponding
`drm_atomic_bridge_chain_*` function. The chain walks, panel bridge callbacks,
DRM panel guards, Sharp callbacks, command loop and backlight helpers run from
the pinned files. Trace wrappers delegate to the driver's callback table.

The two-entry chain models the [MSM host's pre-enable and post-disable hooks](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/msm/dsi/dsi_manager.c#L471-L478)
and one panel bridge for both links. As in [Sharp probe](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/panel/panel-pico4-ls026b3sa.c#L407-L448)
and [bridge construction](https://github.com/overpressure/linux/blob/dc26a086d9744a3fbc6f0adedd0927ea4422a67f/drivers/gpu/drm/bridge/panel.c#L307-L314),
the host comes up before prepare and goes down after unprepare. Sharp owns a
separate backlight; `drm_panel.backlight` stays null.

The fixture supplies ordinary non-self-refresh CRTC state, empty follower
lists, single-threaded locks, synthetic on/off markers, successful link reads,
GPIO and supply requests. Time is logical, measured from scheduling. It covers
pending and completed work, excluding a racing worker. It does not run probe,
KMS selection, MSM hardware, a compositor, or real panel payloads.

## Reading the trace

- Uninterrupted: prepare sends `on0 on1` and reads power. Enable holds the
  line low. At 300 simulated ms the worker sends `on0 on1` again while low,
  then raises the line.
- Disable at 299 ms: `cancel-pending` precedes unprepare and `off0 off1`.
  `lit` survives power-down. Reprepare sends normal power commands and reads
  power again. Enable raises the line immediately; the next deadline is quiet.
- Disable after completion: `cancel-idle` replaces `cancel-pending`. The
  re-enable trace is identical. Only this arm had the initial worker resend.
- After early cancellation, blank lowers the line. Unblank invokes the
  separate wake path: resend, five synthetic reads per link, then line high.

The trace establishes a skipped delayed resend. Whether reprepare alone
restores the picture needs a physical comparison with the same scanout,
timed enable/disable and worker evidence, any intervening backlight updates,
and both lenses observed. A change of DRM owner alone establishes no modeset.
