# Held shared object on the generated overlay

Use the [generated ARM64 guest](OVERLAY.md) with one extra argument:
the extracted Debian `libc6_2.41-12+deb13u5_arm64.deb` directory containing
`libc.so.6` and `ld-linux-aarch64.so.1` (`usr/lib/aarch64-linux-gnu`).
Package SHA-256: `0966fc3da1a26cc57647c68b5736f791b6e7eb498173a7993f63b6c89b4ed4f5`.
The builder also needs GNU `readelf`. From the repository root with the
same private scratch and prepared kernel:

```sh
dir=bringup/install/tests/frame_loader_origin
python3.15 -B "$dir/test_linked_records.py"
PYTHONPATH="$PWD/vm:$PWD/bringup/install:$PWD/bringup/full" \
  python3.15 -B "$dir/overlay_guest.py" "$kernel" "$libc"
```

The `BEFORE` fields still describe the original one-byte sentinel.
In this mode a UID 1000 program replaces the mapping probe. It opens
`/run/host/usr/lib/demo.so` through a relative symlink on the read-only
bind. This is an explicit fixture path, without runtime search policy.
Two builds of `demo.c` return 17 (A) and 29 (B). The builder packs
independent reference copies in the initramfs before launch.

* `owner` checks `dlsym` against `dladdr` and the handle's glibc link
  map. The first spelling can survive a second open through an alias.
* `visible` compares the entire reopened file to A and B.
* `rx` compares the loaded object's single readable executable `PT_LOAD`
  against the reference file ranges, using `RTLD_DI_PHDR`, load bias,
  symbol containment and matching program headers. `return` is the
  result of calling that same symbol.

The seeded upper contains A. The fresh trial starts with A in Btrfs
and a separately built B under `next`. Only the generated merged test
directory and leaf permit the planned changes. A write-open through
the writable mount triggers copy-up without writing bytes. Save that
copy by rename, then move B into place while the original handle stays
open. These are separate operations. A fresh exec tests selection again
without relying on unloading or linker cache behavior. Detached ext4
readback compares the seeded shadow, saved copy and replacement in full.

This covers only the two relocation-free fixture DSOs. Reject other
program header layouts, ambiguous matches and incomplete evidence.
No comparison covers writable data after relocation, the entire mapped
ELF, physical storage identity, Vulkan discovery, WSI or FEX. An identical
upper copy can agree on every program observation.
