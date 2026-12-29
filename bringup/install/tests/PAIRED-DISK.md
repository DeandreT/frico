# Paired recovery on six generated ARM64 UFS LUNs

`paired_disk_guest.py` creates six private GPT disks and records their
whole-file hashes. It accepts no disk or backup paths. Each step starts
a new QEMU process and checks a fresh Linux boot ID. Only the selected
write target gets a writable backend. After each exit the host closes the
backends and checks the protected disks, GPTs and sixth witness.

The first two boots deliver a guarded 64 MiB state and a full boot update
with the captured stock suffix through authenticated installer sessions.
The host edits a detached copy of the installed ext4 prefix with `debugfs`,
checks it with `e2fsck`, reads the witness back and places the prefix over
the original tail. A read-only boot measures the used pair. The host checks
the protected MSR1 report against detached bytes, including changes on both
sides of the 8 MiB cut, the guard page and the 69,017,600-byte tail.

For each subsequent boot the host packages a fresh [paired recovery
image](../../ufs/PAIRED-RECOVERY.md) with the release ELF and generated
kernel and DT inputs. It extracts the embedded geometry, plan and key for
the scaled guest. The guest runs `paired_recovery::Request`; the host runs
the corresponding feed with virtio serial in place of physical USB.

1. Classification before userdata return must refuse with `userdata differs`.
   The host must disconnect without a classification and all disks must match.
2. Whole return makes three exclusive userdata claims. After each sync and
   `BLKFLSBUF`, the guest checks the exclusion page: armed through the body,
   released after final commit. The host checks original userdata and the
   unchanged full paired boot against detached references.
3. Fresh read-only classification must authenticate `Paired`.
4. A separate final boot action claims only boot and restores it. Both writes
   require verified host receipts and guest acceptance of the ACK.
5. Fresh read-only classification must authenticate `Original`. All six
   detached disk hashes must equal their pre-install values.

The [scaled guest](RETURN-DISK.md) checks raw sysfs placement and disk
sequences within each boot, then maps names by LUN for generated geometry.
It retains the actual kernel nodes and device numbers. Test hooks check
`EBUSY` on a competing exclusive open and use Linux block ioctls. QEMU
substitutes guest startup, simulated cooling and scaled capacity. This
does not boot the packaged PID 1 or qualify Phoenix discovery, physical
access, power loss, hardware persistence or full-capacity behavior.

Use the [absolute Python paths](RETURN-READER.md), [Debian inputs](STOCK-DISK.md),
the checkout's release `frico-rs` as `FRICO_RS_BIN`, and private scratch.
From the checkout root:

```sh
umask 077
export TMPDIR="$WORK"
RUSTFLAGS='-Zthreads=2 -Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static' \
  cargo +nightly build --manifest-path bringup/ufs/Cargo.toml --locked --offline \
  --target-dir "$WORK/target" --target aarch64-unknown-linux-musl --release \
  --features paired-recovery --example return_disk --bin paired-recovery-init
arm="$WORK/target/aarch64-unknown-linux-musl/release"
python3 -B bringup/install/paired_disk_guest.py --kernel "$KERNEL" \
  --helper "$arm/examples/return_disk" --init "$arm/paired-recovery-init"
```
