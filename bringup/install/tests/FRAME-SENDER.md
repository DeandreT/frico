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
- Other errors do not establish a verified receipt. A disconnect or
  failure after authorization leaves receiver state uncertain. Never
  automatically retry or switch roles.

## Generated checks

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
