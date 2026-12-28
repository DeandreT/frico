# Preservation delivery over guest ACM

`src/preservation_transport.rs` borrows one raw duplex descriptor, switches
it to nonblocking I/O and accepts `FRICO_PRESERVE_1\n` once. The caller
supplies the sender and timing bounds. The sender uses ordinary paced
records, including the existing `complete` record. The host sends `.` only
on the successful exit from `receive_preservation`'s stream context. It
never grants an extra window for the receipt.

The host result reports local receipt queuing separately from the verified
manifest pin. A failed receipt write still allows sync and full readback.
Only the sender reading `.` confirms peer receipt. This relies on a
cooperating receiver and establishes neither identity nor durable storage.
Treat timeouts and disconnects after emission as unconfirmed delivery.
The watchdog can terminate a stalled session independently of the sender.
An emergency can interrupt any phase, even the final wait.

## Diskless control

Use the matching Debian ARM64 kernel, modules and static BusyBox described
in [the ACM fixture](../full/ACM.md). Build only `preservation_acm` from
the UFS crate using its [static ARM64 build settings](README.md). With a
private scratch directory and the usual host Python capture dependencies,
run from the checkout root:

```sh
PYTHONPATH=vm:bringup/ufs python3 -B bringup/full/preservation_acm_guest.py \
  --kernel "$KERNEL" --work "$WORK" --helper "$RELEASE/examples/preservation_acm"
```

Guest PID 1 owns the gadget and a guest-only relay on `ttyACM0`. The
relay waits for local emission before reading the last 28 bytes from ACM.
The external verifier receives generated records via a private virtio
socket. Its credit and terminal bytes traverse the relay in reverse.
Relay activity alone cannot confirm delivery. In the disconnect control
`x` stays on the fixture socket and triggers dummy UDC removal.

The fixture waits for guest shutdown before local sync. This extra barrier
checks independence of host verification; the reusable receiver does not
require a shutdown signal. The fixture scales only the expected capacity.
Its timeouts apply to these controls only. No physical port, block source,
quiet six-LUN environment or hardware power behavior is exercised.
