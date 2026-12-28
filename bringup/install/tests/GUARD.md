# Generated return exclusion

The guest experiment uses a 64 MiB ext4 filesystem followed by one
deliberately reserved 4 KiB unit and the rest of a nonzero MiB. The saved
unit contains `T` bytes. Only a complete page of `G` bytes admits the
generated installed pair. A page of `X` bytes models exclusion. These are
fixture constants, not a storage format. No real padding is available by
assumption. Never apply the patch in a checkout or package it for a device.

Use a fresh private `WORK` and the [installed guest](../GUEST.md) Debian
ARM64 `KERNEL` tree with matching modules and static BusyBox. The host
needs `sfdisk` with 4096-byte sectors and e2fsprogs with `journal_write`.
From the repository root:

```bash
set -eu
mkdir "$WORK/variant"
cp -r bringup/full/{Cargo.toml,Cargo.lock,src} "$WORK/variant/"
patch -d "$WORK/variant" -p1 --fuzz=0 < bringup/install/tests/guarded-init.patch
build() {
  RUSTFLAGS='-Zthreads=4 -Clinker=rust-lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
    cargo +nightly build --release --locked --offline --target aarch64-unknown-linux-musl \
    --manifest-path "$1/Cargo.toml" --target-dir "$WORK/$2"
}
build bringup/full base
build "$WORK/variant" modified
p=aarch64-unknown-linux-musl/release/phoenix-root
PYTHONPATH=bringup/full:vm python3 -B bringup/install/guard_guest.py \
  --work "$WORK" --kernel "$KERNEL" --original "$WORK/base/$p" \
  --variant "$WORK/modified/$p"
cargo +nightly nextest run --manifest-path bringup/install/Cargo.toml \
  --locked --offline --target-dir "$WORK/native" --test return_order --test-threads 1
```

The last archive member substitutes only the test `/init`. A committed
transaction targets one known allocated block of the short generated file.
Recovery must change that block to its exact journal payload before the
length rejection. A torn header changes only the first 512 bytes, retaining
the Linux identity. The same partition contents go through both init paths.
Compare all detached bytes; unchanged bytes cannot exclude writes.

The separate regular-file model reserves one unit after its smaller Linux
prefix. The original capture includes it. Entry binds the layout and both
guard values to the independent operation. Every restart rechecks custody,
context, barriers and bytes. Only the exact displaced first unit and an
armed guard allow body replacement. Restore the saved guard last, then
verify all userdata again before simulated boot replacement.

An entirely lost arm can leave ordinary startup available before any
header change. This experiment assumes exclusive access and an independently
reachable restart environment. It cannot demonstrate those, physical
persistence, Android startup or recovery from mixed boot bytes.
