# Frame file sender

`frame_sender.prepare` accepts the [offline planner inputs](FRAME-WIRE.md#host-operation)
and the exact independently reviewed `FRICOF01` bytes. It runs the complete
planner again before any connection is needed. Allow time for both files
and the paired evidence to be checked before starting a waiting peer.

```python
send = frame_sender.prepare(
    selection, candidate, reviewed=reviewed_plan,
    images=images, media=media, frame=installed_root, pins=pins,
)
outcome = send(fd, session_key, before_write=claim_attempt)
```

The caller owns the nonblocking stream socket or raw terminal descriptor
and supplies a matching private 32-byte key. Keep the descriptor exclusive
and the inputs stable on private storage. The sender never selects, opens,
configures or closes the connection. It sends no plan, filename or key.
The receiver must independently hold and admit the same plan.

The first call consumes the sender, including on failure. After checking
the peer's plan and authenticated greeting, the sender checks its inputs,
calls `claim_attempt()` once and checks again before authorizing delivery.
The callback must durably claim the one-use attempt or raise on refusal.
It must be quick enough for the existing peer timeout. The in-memory
single-use guard cannot enforce custody across processes.

The ordinary chunk sender rechecks each transmitted chunk, including a
short final chunk. Zero entries consume no payload. File stamps cover
the omitted ranges and the paired inputs, including while waiting for
the receipt. They detect changes under the stable-file contract; they
cannot freeze files or roll back bytes already sent.

- `AckWritten.plan_sha256` identifies the plan whose authenticated
  readback was verified and whose ACK write completed locally. Peer
  consumption, persistence and activation require separate evidence.
- `AckUnconfirmed` means the receipt verified but a final input check
  or the ACK write failed. Its cause describes the failure.
- Other sender errors do not establish a verified receipt. A disconnect or
  failure after authorization leaves receiver state uncertain. Never
  automatically retry or switch roles.

## Deferred maintenance feed

Use `frame_feed.feed` with the independently approved `frame_assembly.Identity`
and the same reviewed bytes, candidate and predecessor pins used for packing.
Keep the original private package parent under exclusive custody. Retain the
approval separately; never reconstruct it from the package.

```python
outcome = frame_feed.feed(
    selection, candidate, reviewed=reviewed_plan, images=images, media=media,
    frame=installed_root, pins=pins, package=receiver, approved=identity,
    init=release_init, board=board,
)
```

The feed verifies the assembly and prepares the sender offline, then prompts
for one newline-terminated absolute ACM path. An embedding caller may pass
`endpoint=choose_new_acm` instead; that zero-argument callback returns a
`Path` only after readiness. The operator identifies the newly connected
device. The feed checks the terminal and authenticates the peer against
the reviewed operation. It does not boot, discover or reconnect a device.

`records/claimed` is the existing packing claim. After peer authentication
and before authorizing a write, the feed exclusively creates
`frame-delivery-<archive_sha256>.claimed` **beside** the receiver directory,
syncs the file and parent, and checks the verified package on both sides of
the claim. Preserve the marker even after a failure. Moving or copying the
package to a different parent loses that custody history.

- Preflight, endpoint and authentication failures before creation do not
  consume a new delivery attempt. An existing marker refuses delivery.
- `DeliveryUnconfirmed` means the attempt was claimed without a verified
  readback. The underlying cause includes claim sync failure, input drift
  or an invalid receipt. An interrupted process may leave only the marker.
- `frame_sender.AckUnconfirmed` preserves verified readback with an
  unconfirmed ACK. A normal return is `frame_sender.AckWritten`.
- `CleanupFailed.outcome` retains `AckWritten` if terminal cleanup fails
  after the ACK write. On earlier failures a cleanup error adds a note to
  the primary exception.

The receiver's `Frame receipt acknowledged` confirms it consumed the ACK.
No sender result proves activation. If the receipt was lost, publication
may still have succeeded. Follow the
[interruption guidance](FRAME-WIRE.md#receiving-into-guarded-state)
before [boot selection](../README.md#select-a-published-frame-generation-or-return-to-the-original).
Reconcile uncertain outcomes independently; never clear the claim or move
the package to retry.

## Generated checks

In the paired Python environment, `python3 -B -m unittest -v test_frame_feed`
uses generated assembly inputs, the Android packing tools and a private
PTY. It substitutes the paired evidence, release pins and ELF check as in
`test_frame_assembly` and exercises the authenticated sender with a synthetic
peer. It does not require USB or a running guest.

Use the [native example and paired host environment](FRAME-WIRE.md#local-socket-pair):

```bash
FRAME_WIRE_EXAMPLE="$WORK/target/release/examples/frame_wire" \
  python3 -B -m unittest -v test_frame_sender test_delivery
```

Preflight tests supply generated paired verifier outputs. The unchanged
Rust socket example pins its own synthetic predecessor labels, so its
tests substitute that binding at the planner boundary. They exercise
the real candidate scan, plan encoding, authentication, sparse transfer,
readback and ACK, including a 4 KiB final chunk and a sparse 10 GiB file.
They do not exercise physical storage admission or a live installer.
