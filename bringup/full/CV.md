# Verified PICO selection for graphical Frame images

Phoenix's [package rule](https://github.com/overpressure/packages/blob/2026.12.6/headsets/phoenix/steamos/pacman.conf#L28)
is `NoExtract = opt/steamvr/drivers/cv/*`. Frico starts from an installed
owner-supplied filesystem. This offline procedure reproduces that one payload
choice on a fresh private copy. It leaves the empty `cv` directory, installed
database and other packages intact. It does not install a package, change
pacman policy, scrub free space or hide files at runtime. Keep all inputs
and outputs private.

## Prepare

Use the [full builder environment](README.md#prepare) on Arch Linux x86-64
with KVM, `qemu-system-x86_64`, `btrfs-progs`, util-linux, `ldd` and system
Python. Supply a trusted x86-64 maintenance kernel with built-in virtio PCI,
virtio block, devtmpfs, Btrfs with Zstd, initramfs and serial console support
(e.g. Arch linux-zen). This is separate from the ARM64 kernel in the bundle.
The tool builds a temporary initramfs from host tools and its own Python
helper. Only the filesystem image is attached. No network, host shares,
Steam or target executables are used.

The default profile is **0.3.0**. Start with the genuine `ROOT` from
[assembly](ASSEMBLY.md#base-and-driver).
Use a fresh private directory with space for a 5 GiB file. Keep inputs
stationary through verification and packaging.

```bash
CV_KERNEL=/boot/vmlinuz-linux-zen
PARENT="$ROOT"
ROOT="$WORK/frame-cv-excluded.btrfs"
python3 bringup/full/cv_root.py --kernel "$CV_KERNEL" --parent "$PARENT" "$ROOT"
```

Creation checks the independent copy against the pinned original
`668da2b1d32e9b779a1ee27ed570961ceaaf83a5dfeadd8129b62603223c319d`.
Only that disposable disk is writable in the maintenance guest. It checks
the `desc`, `files` and `mtree` records under
`/usr/lib/holo/pacmandb/local/deckard-steamvr-rel-r25358740+28b72a4f-1/`
and verifies file hashes, directories and symlink targets before unlinking
the listed 52 files and removing 15 empty directories, children first.
It restores read-only subvolume 5 and remounts for verification. A failed
operation never publishes the copy.

To verify an existing private selection independently, omit `--parent`:

```bash
python3 bringup/full/cv_root.py --kernel "$CV_KERNEL" "$ROOT"
```

The guest checks the retained 2,769 files, 209 directories and 50 links
and measures the entire retained filesystem against a reference derived
from the pinned parent. The sorted tree includes names, inode numbers and
link counts, owners, modes, file hashes or link targets, xattrs (including
capabilities), sizes and modification/change times except for the changed
`cv` directory's size and times. Btrfs allocation and transaction metadata
can differ. Record the actual SHA-256 printed for each resulting image.

## SteamOS 0.5.11 (offline selection only)

For the 10 GiB stable `vr/aarch64` build `20261201.6121205`, specify
`--profile 0.5.11` for both creation and verification. Supply the original
signed Btrfs image as `PARENT` and a new path in a private directory as
`SELECTED`. Allow space for a 10 GiB copy.

```bash
python3 bringup/full/cv_root.py --profile 0.5.11 --kernel "$CV_KERNEL" --parent "$PARENT" "$SELECTED"
python3 bringup/full/cv_root.py --profile 0.5.11 --kernel "$CV_KERNEL" "$SELECTED"
```

The [profile](cv_guest.py) pins the parent SHA-256
`89a5256b132aa070fd1c75ee2230a7b462481f7364b4d76303bc4a348cb754db`,
Btrfs identity, installed `deckard-steamvr-rel-r26931722+6968e2a5-1`
records and retained tree. The same rule removes 52 files and 15 directories
under `cv`, leaving the empty directory, 2,878 package files, 209 directories
and 50 links. Verification covers the installed database and all other
retained paths. The selected copy is a **private derivative**. The vendor
signature applies only to the original. Record the derivative's own SHA-256
and calculate any storage measurement from that exact copy.

Select the matching [offline repair layer](../steam-repair/README.md#offline-staging-for-steamos-0511)
separately. The packer CLI still requests the default CV profile, and the
10 GiB volume exceeds the ordinary loader's 6 GiB limit.

For persistent 0.5.11, `pack.verified_cv_masks` checks the selected image
against this profile before returning additional system masks. Both
`swapfile.service` (creates 1 GiB on a fresh home) and `home-swapfile.swap`
are wanted by `swap.target`. `hibernate.target` separately pulls in
`hibernate-prepare.service` for temporary swap. The fourth mask blocks
`iio-sensor-proxy.service`: FastRPC device rules can request it even without
a boot target link. Keep `swap.target`, zram and the PICO sensor services
available. These masks neither remove existing files nor change firmware.

## Pack and seal (0.3.0)

Define [common](ASSEMBLY.md#shared-pack-arguments) using the selected `ROOT`
and append `common+=(--cv-kernel "$CV_KERNEL")` once. Each pack independently
checks that root read-only, rejects overlay reintroduction and adds only
the `dsp_service.service` mask to the normal Frame job policy. Keep #472,
the controller remapping, PICO settings, firmware and radio programmer mask.
Do not combine this with the manual RAM mask or an isolated display test.

- [RAM](README.md#streamed-media): generate a new unpadded gzip stream
  from the same `ROOT`. Check its decompressed size and SHA-256 against
  `root.spec` and `root.sha256`; keep the boot image and stream together.
- [Fresh storage](PROVISION.md#create-and-inspect-the-pair): omit compressed
  home. Inspect the actual stored `frame.btrfs` against `ROOT`, the UUID
  and fs-verity measurement. Keep the independent spec pin for guarded state.
- [Matching repack](STORAGE.md#build-a-pair): pass the very same selected
  image and `--state-spec`, plus `--state-spec-sha256` when guarded. Even a
  logically identical rebuild can have a different measurement. Repacking
  neither opens nor migrates populated state.

Check boot readback and effective layers before sealing. A persistent upper
can shadow system files; an existing home can select another runtime.
First-boot verity and [Steam client repair](../steam-repair/README.md) do
not install the omitted driver. Recheck selection after a system replacement
or package reinstall. Passing these checks makes no display or tracking claim.
