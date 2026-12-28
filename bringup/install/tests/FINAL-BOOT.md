# Final boot after complete userdata return

`final_boot.prepare` and `Operation::transfer` implement a separate
operation. Only the generated `return_order` adapter links it. There is
no device route, package builder or automatic follow-up to a userdata
transfer. The existing [boot-only operation](../RESTORE.md) still requires
its own installed state.

## Evidence and selection

The host verifies the complete saved five images against independently
retained geometry and manifest digests. It reconstructs the guarded
`FRICOR02` plan with the original paired media, measured root, specification
pin and authenticated final installation record. The expected installed
boot includes the unchanged original padding. Keep the records under
independent custody: a calculated plan digest cannot prove installation.

The approved operation is `FRICO_FINAL_BOOT_V1\n`, six expected LUN
numbers in canonical disk order, little-endian u64 userdata size, SHA-256
of original userdata, SHA-256 of original boot, SHA-256 of the concatenated
binary geometry, installed, manifest, specification and final installation
pins, then the complete return plan. The receiver requires a locally
trusted digest of this entire operation and a separately expected capacity.
Use a fresh private session key. The ordinary installer cannot parse this
envelope. Its enclosed boot plan alone does not select this transition.

`Operation::classify` opens inputs read-only. It requires the approved
geometry, placement, full original userdata and all original companions.
It reads through the former guard page and the last byte of the tail.
With those checks satisfied, exact padded paired boot is eligible, exact
original boot is already returned, and any other boot is unknown. Failed
checks stop the operation. No mixed state authorizes a repair.

## Contact and completion

The existing authenticated session binds the operation ID. The receiver
buffers and verifies the entire original boot using the existing chunk
table. It then opens the live inputs afresh and checks eligibility. After
that scan it sends a fresh nonce and a keyed `ready` response. The host
checks its evidence again before answering `commit`. Both messages bind
the operation ID and nonce. The receiver checks the same claim again
before allowing a boot write. A disconnect before that response prevents
the write. Contact cannot guarantee continued connectivity after commit.

The adapter syncs and closes boot. The receiver reopens and checks the
whole set before the verified reply. The host returns an operation ID
only after verifying that reply and sending its acknowledgment. A failed
exchange can leave partial or complete bytes. Use a new read-only
classification; equality cannot recreate a missing receipt. A successful
send alone cannot establish that the receiver saw the acknowledgment.

Userdata hashes stream in bounded buffers at the standard
113,885,650,944-byte length. Boot buffering is bounded by the existing
128 MiB plan limit. The file adapter checks inode and change times under
exclusive fixture ownership. These checks cannot provide exclusive block
claims, cache invalidation, physical identity or power-loss guarantees.
The fixture does not establish device timing, Android acceptance or key
availability.

## Generated check

Use the absolute Python import roots in [RETURN-READER.md](RETURN-READER.md),
Python with `cryptography`, Android boot tools, cpio, e2fsprogs and private
scratch. No guest kernel is needed.

```bash
TMPDIR="$WORK" cargo +nightly nextest run --locked --offline --release \
  --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
  --test return_order --run-ignored ignored-only -E 'test(=final_transition::verified_transition)'
```

The fixture uses the capture writers, installs the generated paired boot
through the authenticated installer, then supplies a closed copy of the
original userdata as the completed input from a separate operation. Only
the fixture scales capacity and reads entire small files for comparisons.
It changes individual evidence pins, placement, geometry, the former
guard, tail, companions, boot padding, purpose, payload and contact. It
replaces files after the scan, interrupts a boot write, damages readback
and drops either end of the receipt exchange. Each case starts from
generated inputs; a new classifier inspects the result without writing.
