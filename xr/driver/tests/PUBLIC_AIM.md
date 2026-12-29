# Public two-hand first-use aim

This opt-in arm adds real `IVRInput_010` requests to the **same** ARM64
background client as [the fixed-clock raw fixture](RAW_HANDS.md). It tests
the public action delivery path for the first-use pointer binding. It does
not activate a dashboard app key, submit frames or call a compositor API.

## Inputs and isolation

Use the no-daemon, early-background, verified-recovery recipe in
`RAW_HANDS.md`. Keep the #472 driver, inert motor, original transport,
stopped QMP checks, no NIC, private RAM home, original timeouts and guest
clock checks. For an authorized guest only, use the exact #741 generator
on approved read-only copies of the restored runtime config and board
resources. `$add` is the staged overlay root and `$run` is `$add/run`.

```bash
git show cd8a16ce97e488fdc44c6b94541302a3775ce519:xr/driver/tests/first_use.py > "$work/first_use.py"
test "$(git hash-object "$work/first_use.py")" = 84e08e128ed63c268245d7a8f2d0a435862f6a8c || exit 1
python3 -IB "$work/first_use.py" "$frame" "$add" "$run"
install -m644 "$tests/aim_score.py" "$run/"
chmod 644 "$run"/first_{use,hmd,controller}.json
"${cc[@]}" -DFRICO_PUBLIC_AIM "$tests/raw_hands.c" -ldl -o "$run/raw_hands"
```

Use the pinned public `openvr_capi.h` and ARM64 `cc` array. Include the
new client in place of the raw executable, plus `aim_score.py`,
`first_use.json`, `first_hmd.json` and `first_controller.json` in the
strict manifest. Require all 17 entries. Never start a second observer.
The generator checks the shipped first-use action types, hand `/pose/aim`
routes and defaults, then creates the client's own `/actions/point/in/aim`.
No private JSON or raw trace leaves the fixture.

## Measurement

Register the manifest and resolve the set, action and distinct hand paths
before the healthy HMD/200 check. Keep the entire 250 ms lead and 18 s
raw schedule. Use raw tracking space and zero prediction throughout.
The ordinary raw loop and the action requests share one thread. Every
extra raw bracket goes into `aim.txt`, never into `hands.txt`. Blocking
therefore costs real raw coverage. Preserve the raw scorer independently;
also reject any raw timeline gap over 100 ms including the endpoints.

- The first genuine left and right requests count in the stationary
  4.5–5.8 s window. No warm-up pose call. Repeat in the independent
  6.5–7.8 s and 8.5–9.8 s turns. Require 16 complete pairs per window.
- Starting at 10.020 s, require five consecutive healthy updates and raw
  checks before 10.8 s. Require another 16 complete opposed-motion pairs
  before 12 s. Leave at least 40 ms after each observation before the
  next update. Do not retry failed calls or substitute another source.
  Stop action attempts on lost prerequisites. Continue the raw timeline
  through selective expiry and disconnect unless Quit interrupts it.
- Each pair has one successful `UpdateActionState`. Each restricted
  `GetPoseActionDataRelativeToNow` has its own before/after raw checks.
  Require distinct locked indices and matching role/class, valid/200,
  connected finite HMD and hands, raw call ≤10 ms, fresh visible dual
  SSC event ≤50 ms and clock agreement within 2 ms. Validate event
  membership and generation bounds against the original decoded transport.
  Require active, connected, finite, valid/200 action poses and an
  `activeOrigin` resolving through `GetOriginTrackedDeviceInfo` to the
  requested path and locked index. Both calls and origin lookups must
  finish within 50 ms of update entry. The final origin may return at
  exactly 50 ms; phase ends are exclusive. A late pose still gets a
  diagnostic raw post-check. Stop further lookups, requests and updates
  when the budget runs out, leaving the ordinary raw loop running.
  Sequential reads share an update;
  this is not an assertion of identical physical pose timestamps.
- Require ≥600 ms of action coverage per hand per window, gaps ≤100 ms.
  Compare the world rotation change `R(t) R(0)ᵀ` against signed yaw
  (±31.25°/s, ≤5° error), checking direction and median Y rate within
  0.10 rad/s. Stationary hands must remain within 3° and 0.08 rad/s.
  The world delta cancels a fixed local aim offset. Compare motion, not
  the absolute position of an inferred hand. The raw scorer independently
  checks the integrated packet reference, including the 25 ms age gate.

## Interpretation

Report setup and caller, update, request, return, origin and raw bracket
intervals separately. A complete SSC line proves visibility; its row clock
precedes construction. Neither establishes callback return, ingestion or
the pose's internal sample time. The public pose structure carries no such
timestamp. Expiry and disconnect here are raw controls; action calls stop
before left silence.

The first-pair log observations bracket update, pose plus post-check and
origin lookup. Compare ordinary server request PIDs with the mapped caller.
Visibility cannot identify the exact triggering API. The guest observer
also watches for an adopted compositor exit, loss, Quit and startup logs.
Require no request or launch, no Quit or forced stop, natural matched
client/server exits, idle drain, original cleanup and no survivors.
Any missing action record, failed score or interrupted window prevents
qualification. Require explicit `AIM action score True`, normal raw and
lifecycle PASS, `FINISH 0`, poweroff and QEMU success. Recovery after
timeout can only diagnose closed raw traces. It cannot certify action
delivery or lifetime.
