# Guarded return after a boot repack

Keep the exact boot image, ramdisk, independent specification pin and
authenticated result for the **last** installed pair. Preserve the original
capture, including boot padding and the companion images, and its independent
manifest pin. The [boot-only return](../RESTORE.md) leaves userdata in place.

An install verifies the bytes in its plan. The receiver writes from offset
zero and leaves the rest of the boot partition alone. For an image of length
`N`, guarded return expects the whole current partition to equal
`installed_image + original_stock_boot[N:]`. It also checks recovery, dtbo
and vbmeta against the original capture.

If a longer predecessor left different bytes beyond `N`, a shorter install
can pass authenticated readback while guarded return refuses the resulting
partition. Length alone does not decide eligibility: the remaining bytes
must match the stock suffix. Even a longer successor can leave older changes
beyond its own extent. An intact userdata guard cannot establish boot equality.

The host records the plan digest after validating the authenticated receipt
and writing the ACK. The same digest can be calculated before sending.
`restore_plan` checks the supplied value against the reconstructed plan;
it cannot establish how that value was obtained. Never substitute a computed
digest for the observed result. Reinstalling identical bytes under the same
plan also produces the same digest; retain the result from that exchange.

## Generated comparison

The regular-file harness uses a socket pair, the Python installer and return
planner, and the Rust session and guarded admission code. It substitutes
regular-file identity and size checks for block-device opens. A generated
ext4 filesystem gains a file after staging. Both repacks use the same root,
UUID, extent, guard and geometry. Only the ramdisk contents and corresponding
boot image change.

The fixture checks a longer successor, missing and predecessor receipts,
damage inside the payload and in its padding, and each changed companion.
It then installs the shorter pair again and checks refusal before a return
write. From the saved eligible longer case it restores every stock boot byte
and compares the companions and used userdata, including its original tail.
Dummy kernel and DT bytes are never booted. This cannot establish physical
write durability, loader acceptance or startup.

With the [generated pair tools](GUARD.md), run only this case from the
repository root:

```sh
cargo +nightly nextest run --manifest-path bringup/install/Cargo.toml \
  --locked --offline --target-dir "$WORK/native" --test return_order \
  --run-ignored only -E 'test(=prefix::versioned::successor::boot_successor)'
```

## Direct maintenance with a captured suffix

The separate [update path](../README.md#guarded-boot-updates) keeps the
short canonical image intact and delivers the complete partition. The
fixture installs the longer image first, then uses private PTYs for the
shorter update and exact return without an intervening stock write. It
uses generated kernel, DT and installer bytes in the host packaging step;
the Rust session runs on regular files. The test checks the nonzero stock
suffix, host input and kit changes, missing, stale and wrong installation
records, live suffix and companion drift, and the complete used userdata.

```sh
cargo +nightly nextest run --manifest-path bringup/install/Cargo.toml \
  --locked --offline --target-dir "$WORK/native" --test return_order \
  --run-ignored only -E 'test(=prefix::versioned::update::direct_update)'
```
