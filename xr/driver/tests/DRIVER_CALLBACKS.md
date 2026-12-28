# Standalone PICO controller callbacks

Use the [diskless Frame host](../OPENVR_LIFECYCLE.md#headset-key-fixture)
inputs in empty private scratch. The last argument supplies the public
`hand_transport.c` (including the inert station motor) and `hand_score.py`
from #745 (`824812caa1412901c7e0a05cbb4292859b8fdf38`). The script checks
their Git blobs before building. The motor count at close is diagnostic
only (65535 means at least that many, absent or ambiguous is unknown). No key or
haptic events are sent. The registered devices, pose threads and callbacks
come from the pinned Frame PICO plugin. The SDK host, SSC and station are
test fixtures. Neither SteamVR nor a client runs.

```bash
bash "$tests/driver_callbacks.sh" "$IMAGE" "$FRAME_ROOT" "$PROVIDERS" \
    "$FRAME_SO" "$SDK" "$shared"
```

Preflight the scorer with independent asynchronous positive and negative
traces before boot. A healthy HMD starts a 250 ms lead-in using the same
19.2 MHz counter as the transport. The nine two-second phases are:
disconnected, bare connection, level, left turn, right turn, opposing
reversals, left silent, both silent, disconnected. No optical input.

Each callback records monotonic receipt and the complete `DriverPose_t`
before the generic host projection. Record each index separately; match
the property container's role to the registration. The parent reads the
prefaulted shared buffers after child exit. Reject bad sizes, overflow,
missing writes, non-increasing times, late callbacks and truncated data.
Keep samples and transport traces in guest memory. Report counts including
lead-in and teardown separately from the 18 s window.

Score each role independently, with no pairing, interpolation or client
prediction. Within 0.5–1.8 s inclusive in every phase require at least
40 callbacks spanning at least 1 s. Require gaps at most 100 ms throughout
the window, including its boundaries. Check finite offsets, finite valid
poses and unit quaternion norm within 0.001. Require a healthy HMD and
fresh controllers connected, valid and Running_OK (200); bare or expired
controllers connected, invalid and 201; disconnected controllers offline
and invalid. Compare signed yaw against the decoded gyro integral within
5° and median Y angular velocity within 0.10 rad/s. Stationary HMD and
hands must stay within 3° and 0.08 rad/s peak.

Keep sensor sample time, SSC delivery age, callback receipt and the
driver's pose offset separate. The 2 ms origin, bracket and skew limits,
25 ms delivery age and 50 ms station and HMD transport gaps apply even
when motion looks correct. Expiry brackets describe the last valid and
first expired callbacks relative to each hand's last input. They do not
locate the internal state change. There is no public query duration.

Require all three activations, event polls through `RunFrame`, all three
deactivations, no later callbacks, provider cleanup, station and SSC close,
successful `dlclose`, disappearance of the mapping and normal child exit.
Check the script exit status as well as the independent scorer and lifecycle
results. Incomplete coverage is inconclusive. No optical, translation,
application input, Valve shutdown or physical tracking claim follows.

## Separate unload control

Append `unload` to the command above in fresh scratch. This selects a
different guest entry. Two fresh unprivileged children compare loading
alone with activation, a healthy HMD, 60 frames, deactivation and cleanup.
There is no motion schedule. Both use the same linked transport and Frame
loader. Loader diagnostics (`LD_DEBUG=files,bindings`) stay in guest RAM;
only aggregate decisions leave the guest.

Require a complete maps read and stable device/inode against an open
descriptor. Compare exact pathname and executable mappings with
`dl_iterate_phdr` before loading, while loaded, before closing, immediately
after `dlclose` and 250 ms later. An incomplete read is inconclusive.
Require absence at both post-close observations, even when `dlclose`
returns zero. A retained mapping alone establishes neither running code
nor a leaked thread. Compare task counts and post-deactivation callback
counts independently. `pinned_sources` counts direct reverse relocation
dependencies whose referring objects also received an explicit loader
NODELETE activation. `reverse_bindings` only counts binding text with
the literal `/lib/` prefix; zero does not rule out relocation dependencies.
The diagnostic does not reopen or force-unload the
plugin. Check the script result separately from child exit.
