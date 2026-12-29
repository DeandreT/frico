# Final boot after complete userdata return

`final_boot.prepare` and `Operation::transfer` implement a separate
operation. This fixture uses the generated `return_order` adapter.
The [paired RAM adapter](../../ufs/PAIRED-RECOVERY.md) also requires
separate selection. The existing [boot-only operation](../RESTORE.md) still requires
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

## Same-media generated check

Use the absolute Python import roots in [RETURN-READER.md](RETURN-READER.md),
Python with `cryptography`, Android boot tools, cpio, e2fsprogs and private
scratch. Build `RETURN_OBSERVER` as described in the
[whole-return check](WHOLE-RETURN.md). No guest kernel is needed.

```bash
TMPDIR="$WORK" cargo +nightly nextest run --locked --offline --release \
  --manifest-path bringup/install/Cargo.toml --target-dir "$WORK/target" \
  --test return_order --run-ignored ignored-only -E 'test(=final_transition::same_media)'
```

Each case starts with the capture writers, authenticated guarded staging
and boot installation, an offline ext4 write and the protected MSR1
exchange. Both operations use the same five saved images, placement,
guarded plan and installation receipt. The fixture compares the final
operation's five-pin binding and boot context with the retained request
and first-return context. MSR1 describes the used baseline. Final boot
requires a new observation of the original bytes.

The data receiver restores a 64 MiB prefix and the entire 69,017,600-byte
tail. The final receiver sees that same file. Each host verifies its
inputs before listening on a private Unix socket. The test signals
readiness through a local pipe, then opens a fresh connection with a
separate key and the existing short socket deadlines. This coordination
does not add a message to either authenticated exchange.

The test reopens the files after each operation. It checks refusal with
the exclusion page still present and after a change to the last tail
byte. A lost data reply ends that case with read-only classification
and no boot session. A lost boot reply can leave original boot bytes
without a receipt. Neither observation authorizes a retry.

The failed-ACK case raises an error before the host sends the dot, so
the host API returns no receipt. A separate case accepts the host send
and discards the dot before the receiver protocol sees it. The host then
has a verified receipt while the receiver reports an incomplete exchange.
These are specific socket faults, not a model of arbitrary transport loss.

`final_transition::verified_transition` retains the independent boot
fault matrix. Its setup also uses real first-return delivery. The sequence
does not run that matrix or the standalone userdata fault matrix.
