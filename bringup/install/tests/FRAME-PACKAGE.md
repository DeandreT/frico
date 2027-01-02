# File-only Frame receiver packing inputs

**Before preparing the first Frame file delivery, save a working internet
connection on the current installation.** Steam may need internet access
before it can show Wi-Fi setup. Migrated profiles cannot guarantee connectivity.

Use `frame_package.prepare` in the [paired planner environment](FRAME-WIRE.md#host-operation).
The calling application authenticates the candidate provenance and associated
expectations, retained installation pins, placement, acknowledged delivery
mode and exact reviewed plan independently. Never construct them by decoding
the outgoing plan. There is no CLI for loading an arbitrary trust record.

```python
claim = frame_package.prepare(
    selection, candidate, reviewed=reviewed_plan,
    images=images, media=media, frame=installed_root, pins=pins,
    output=fresh_directory,
)
claim(pack_receiver)
```

Keep all inputs stable in private physical directories. Use an absent output
under a separate owner-only directory outside the checkout and evidence trees.
The paired verifier reconstructs the full installed boot and companion hashes
and checks the embedded root record, guarded state and acknowledged plan.
The planner checks the retained root SHA-256 and scans the separate selection
before comparing every plan byte. The existing aligned limits remain 6 GiB
for the installed root and 10 GiB for the candidate.

The host syncs three mode `0400` files and publishes their directory with
no replacement. `claim` consumes this preparation once, syncs an exclusive
host-only `claimed` marker, rechecks the files and evidence, and calls
`pack_receiver(entries)` with just these three regular `CpioEntry` values.
`encode_cpio_newc` assigns UID/GID 0 and one link.

- `/frame.plan`: exact reviewed `FRICOF01` bytes (at most 83,000 bytes).
- `/frame.key`: fresh 32-byte session key. Keep the entries, host copies
  and any assembled package private. Never print their contents or repr.
- `/frame.trust`: `FRICOT01`, installed and candidate lengths (little-endian
  u64), then raw SHA-256 of the reviewed plan, candidate SHA-256, candidate
  fs-verity measurement and canonical geometry SHA-256. At byte 152 append
  provenance, installed root SHA-256, acknowledged plan pin and full boot,
  recovery, dtbo and vbmeta SHA-256 values (32 bytes each), userdata capacity
  (little-endian u64), six LUN bytes in geometry order, suffix flag (0 or 1)
  and the guarded `state.spec` through EOF. The complete record fits 1,024 bytes.

Assembly requires the [dedicated receiver](https://github.com/DeandreT/frico/pull/1572)
as `/init`: `--features frame-maintenance --bin phoenix-frame-receive`
without `guest-fixture`. Verify the approved release digest, static ARM64
executable, `FRICO_FRAME_RECEIVE_V1` marker and matching board inputs before
claiming. Reject the `FRICO_FRAME_FIXTURE_V1` variant. A marker alone cannot
authenticate a binary.
Start with `pack.entries(None, [])` for `/dev`, `/sys`, `/proc` and the
console. Leave `/state` absent for the receiver. Add only the verified
`/init` and the three claimed members, without overlays or `install.*` files.
Keep the claim marker out of the archive. Treat a failed or uncertain handoff
as consumed; preserve custody and never reconstruct a claim from disk.

Packing does not authorize delivery. A separate owner must verify the assembled
package and matching private key, revalidate the [sender](FRAME-SENDER.md)
before connecting and durably claim the delivery attempt before writing.
Neither preparation nor packing opens a connection, builds a boot image,
replaces userdata or activates a root.

`python3 -B -m unittest test_frame_package` uses generated files and substitutes
the capture and restore verifier results. It checks the paired verifier join,
planner, record bytes, newc metadata, refusal paths and one-use custody.
It does not qualify a release binary, live installation or device.
