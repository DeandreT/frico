# Generated Frame file transport

`frame_wire` connects a Python host and a Rust example over an unnamed Unix
socket pair. Both construct the plan locally. The example accepts only
generated profiles; it has no installer entry point, path argument, device
selector or persistent destination. The test key is public. The operation
does not authorize storage access or authenticate a release.

## Operation

`FRICOF01` and role byte `0x46` distinguish the file from all raw install
and return roles. Reuse the 65-byte installer header layout so the existing
chunk sender can index the table. In order:

1. Eight-byte magic, role, little-endian `u64` file length, geometry
   SHA-256 and the 16-byte guarded filesystem identity.
2. One 32-byte SHA-256 per 4 MiB chunk, including a possible short final
   chunk. An all-zero entry means reconstruct zeros without a wire read.
3. File SHA-256 and Linux fs-verity v1 measurement (SHA-256, 4096-byte
   blocks, no salt). The aligned length and these two distinct digests are
   the staging expectations. There is no filename field.
4. Seven SHA-256 pins: source provenance, existing root, acknowledged
   installation plan, complete installed boot, recovery, dtbo and vbmeta.
5. Little-endian `u64` userdata capacity, six one-byte LUNs in geometry
   disk order, one receipt-mode byte (0 prefix, 1 stock suffix), and the
   exact canonical guarded `FRICO_STATE_V2` specification, at most 256 bytes.

The maximum is 2,560 chunks for 10 GiB. The receiver checks its local
binding and the session authenticates the digest of the entire plan,
including the table. Fixture labels stand in for custody pins. Neither
endpoint obtains context from a live installation.

`installer.authenticate` and `protocol::session` use the normal challenge
and write authorization. The reader validates a complete nonzero chunk
before returning any of it. A failed read poisons the reader. At the
logical extent it returns EOF without touching the next control byte.
The sink rewinds its own sparse temporary file and checks the complete
length and SHA-256 before the session can issue a verified receipt.
`installer.finish` validates that receipt before sending `.`. The example
reports success only after receiving the ACK.

## Run offline

Use a private, empty, sparse-capable work directory outside the checkout
with the cached nightly toolchain, mold and locked dependencies. From the
checkout root with an absolute `WORK`:

```bash
umask 077
export TMPDIR="$WORK"
export RUSTFLAGS='-Zthreads=4 -C link-arg=-fuse-ld=mold'
args=(--locked --offline --manifest-path bringup/install/Cargo.toml
      --target-dir "$WORK/target" --features guest-fixture --example frame_wire)
cargo +nightly nextest run "${args[@]}"
cargo +nightly build --release "${args[@]}"
FRAME_WIRE_EXAMPLE="$WORK/target/release/examples/frame_wire" \
  PYTHONPATH=bringup/install:bringup/full python3 -B -m unittest -v test_frame_wire
```

The short profile ends in a 4096-byte chunk. The large profile sends four
nonzero chunks (16 MiB) and exercises the entire 10 GiB logical file,
including data beyond 4 GiB. The temporary files use holes for zeros.
Without `FRAME_WIRE_EXAMPLE` the Python session tests skip.

This proves framing and generated file readback only. It does not exercise
kernel fs-verity, offline mount admission, publication, cold persistence,
loader selection, a full-size guest wire or physical delivery.
