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
mkdir -p "$WORK/variant" "$WORK/power/ram"
cp -r bringup/full/{Cargo.toml,Cargo.lock,src} "$WORK/variant/"
cp -r bringup/power/ram/{Cargo.toml,src} "$WORK/power/ram/"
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

## Installed guard without a patch

Build only `base` above. Replace `--variant "$WORK/modified/$p"` with
`--candidate` to run the same compiled init with both legacy and guarded
specifications. The two patched experiments remain separate controls.
Compare journal replay against excluded boots and check the last guard
byte and ext4 extent independently. One more boot uses a correctly sized
generated file to exercise first-use fs-verity. The synthetic archive
omits `/system`, so startup stops after the measurement. The failure
path powers off without syncing the filesystem and can leave the next
boot rebuilding the tree. Use the full installed guest with an orderly
shutdown to verify persistence and remeasurement without rebuilding.

To exercise packing with that init, set the [paired host verifier](../../../README.md)
`FRICO_RS_BIN`, add `FRICO_GUARD_TEST_INIT="$WORK/base/$p"`
to the Python unit test command below and include `test_guarded_state`.
It uses the smallest whole-GiB prefix the packer accepts for a nonempty
root (2 GiB sparse), generated board inputs and the actual boot wrapper.

## Reservation inside the generated prefix

For a separate experiment use a **fresh** `WORK` and the same public
kernel inputs. Follow the staging and build steps above with
`prefix-init.patch` instead of `guarded-init.patch`. Add `--prefix` to
the guest command. The generated prefix is still 64 MiB: 16,383 ext4
blocks followed by one nonzero 4 KiB unit. The following MiB stays outside
the prefix. Only the fixture variant consumes a mandatory third line in
`state.spec`: `generated-prefix-v1 67108864 67104768 4096` (prefix length,
guard offset and length in bytes). The unchanged init uses its legacy
specification on the same torn volume.

The host controls also need `mkbootimg`, `unpack_bootimg`, `cpio` and
`img2simg`. Use the repository root:

```bash
PYTHONPATH=bringup/install:bringup/full:vm:native/src:board:system/src:src \
  python3 -B -m unittest test_prefix test_interrupted_guest
cargo +nightly nextest run --manifest-path bringup/install/Cargo.toml \
  --locked --offline --target-dir "$WORK/native" --test return_order \
  --run-ignored all --test-threads 1
```

The host package uses dummy kernel and DT bytes. Pin the original
specification independently in the model. Reject a stripped layout even
if the remaining lines look valid. Production inspection and reuse reject
this historical third-line format. The fixture validates its own layout
before exercising the ordinary chunk planner and receiver. Sparse decoding
uses the existing peer on regular files without a transport or device.

The return comparison invokes the existing paired planner and target
preflight, then adds a complete ordinary-unit check for the versioned
fixture only. No return payload is sent in that comparison. This extra
condition cannot constrain older boot-only binaries or prove that an
independent environment will be reachable after interruption.

### Versioned boot return

The same `--run-ignored all` command includes `prefix::versioned`. It
uses two private directories, one per format. Both use the production
plan parser, feeder and authenticated session. The guarded case stages
the complete generated prefix before installing and returning boot.
`FRICOI02` appends the exact `FRICO_STATE_V2` specification after the
state or boot chunk entries. `FRICOR02` appends it after the complete
context. The original V1 parser rejected both new versions in the
[historical comparison](https://github.com/DeandreT/frico/issues/911#issuecomment-8148126272).
Keep the legacy-shaped negative controls and the independent one-chunk
boot encoding check. The synthetic installed init carries only a marker;
the host measures the actual generated root.

The parent retains the capture manifest and specification digests in
memory. It accepts a final plan digest only after verified readback and
acknowledgment. This models independent custody; the digest alone cannot
prove completion. The host reconstructs the installation evidence from
the paired media before planning return. Test changes to the embedded
specification, external file, boot, original images and geometry separately.

The target buffers into memory, repeats admission and counts bytes written
to the disposable boot file. Inject late changes between buffering and
admission. The counter excludes fixture edits. The shortened file case
holds synthetic inventory fixed. These checks assume exclusive access;
they cannot establish physical persistence, atomic writes, independent
entry or protection against a deliberately substituted legacy toolchain.
