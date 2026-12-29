# Generated ARM64 OverlayFS control

This optional companion to the [path controls](README.md) runs only a
small initramfs in QEMU. The guest mounts generated filesystems. The host
uses regular files, never a loop device or host mount. The one-byte files
have loader names to exercise pathname resolution. No mapped code runs.

From the repository root, supply a private absolute `TMPDIR` and the
extracted public [Debian ARM64 kernel](../../../../xr/driver/FRAME_KMS.md)
(`6.12.117+deb13-arm64`, package SHA-256
`73805585385c78e048e63fdfba66da36bab724c2cdebd96a3055a8a4f1ae287a`).
The kernel directory must contain `boot/vmlinuz-6.12.117+deb13-arm64`
and matching `usr/lib/modules`. Use a disposable copy for `depmod`.
The runner needs Zig, QEMU, kmod, btrfs-progs and e2fsprogs.

```sh
depmod -b "$kernel" -m /usr/lib/modules 6.12.117+deb13-arm64
PYTHONPATH="$PWD/vm:$PWD/bringup/install:$PWD/bringup/full" \
  python3.15 -B bringup/install/tests/frame_loader_origin/overlay_guest.py "$kernel"
```

The guest verifies a generated fs-verity image against the builder's
digest, attaches its read-only descriptor to a loop and mounts Btrfs
subvolume 5 with `rescue=nologreplay`. It uses a read-only ext4 board
loop and the installed `lowerdir=/private:/board/overlay:/system`,
`upperdir=/ram/upper,workdir=/ram/work,index=off,metacopy=off`.
Leave xino at the kernel default. `VERIFIED` reports the module default;
`OVERLAY` shows what the mount exports. Neither alone identifies a layer.

First mount with an identical upper file, observe it, then unmount and
retain that upper separately. Mount again with fresh upper and work
directories. Before detaching the system and state staging mounts, compare
the lower, merged file and SONAME through a read-only bind of merged
`usr`. The guest closes the lower descriptor. The UID 1000 observer holds
an executable mapping through the bind and reopens the resolved name
read-only for each non-executable reference mapping. An intentional
write-open through the writable merged tree triggers copy-up. A subsequent
one-byte write distinguishes the two backing files. After guest exit the
runner checks both actual upper files with read-only `debugfs`.

`lower-merged`, `legacy` (held mapping versus reopened stat) and `pair`
(held versus reference mapping) print device then inode equality. `stat`
compares pre-detach merged identity with the reopened descriptor. `bytes`
reads the held and reference views in that order. A mismatch is evidence
against continued identity. Matching fields alone cannot exclude a copy.

Differences from the installed diagnostic: one vCPU, virtio block instead
of NVMe, smaller generated filesystems, an initramfs board image instead
of zram, empty higher-layer library directories, no root switch, home,
systemd, pressure-vessel or ELF. Only the fresh trial detaches staging.
The generated leaf is deliberately writable by the guest test user.
This exercises a controlled mutation; it says nothing about whether a
writer existed on the installed system.
