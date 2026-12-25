<!-- SPDX-License-Identifier: MIT -->
# Selected Btrfs Volume with Separate Board-Layer Ext4

`frico_vm.guest_compose_btrfs_launcher` composes an unchanged ARM64 Btrfs system volume (`/dev/nvme0n1`) with a verified read-only PICO 4 board-layer ext4 volume (`/dev/nvme0n2`) inside the isolated `noexec` QEMU guest (`vm/compose-init`).

## Command

Supply `--board-layer`, `--board-bundle`, and `--board-manifest-sha256` together instead of `--target-stage` and `--target-manifest-sha256`:

```bash
PYTHONPATH=vm python3 -B -m frico_vm.guest_compose_btrfs_launcher \
  --selector "$SYSTEM_VOLUME" --selector-sha256 "$SELECTOR_SHA256" \
  --image "$IMAGE" --image-sha256 "$ORIGINAL_SHA256" \
  --partition-name "$PARTITION_NAME" --partition-offset-bytes "$OFFSET" \
  --volume-bytes "$VOLUME_BYTES" --volume-sha256 "$VOLUME_SHA256" \
  --subvolid "$SUBVOLID" \
  --kernel "$PHOENIX_IMAGE_GZ" --init "$STATIC_COMPOSE_INIT" \
  --init-sha256 "$INIT_SHA256" \
  --board-layer "$BOARD_EXPORT" --board-bundle "$NATIVE_BUNDLE" \
  --board-manifest-sha256 "$BOARD_MANIFEST_SHA256" \
  --work-dir "$WORK"
```

The CLI refuses partial `--board-*` options, mixed `--target-*` and `--board-*` options, and any combination of `--board-*` with `--system-observation-*` or `--session-binding-*`. It exits `0` when all checks pass and `2` on any refusal, writing redacted JSON without private paths or raw stderr text. Existing `--target-stage` options stay unchanged.

## Host Checks and Byte Binding

Before launching `system-volume` or QEMU, the host inspects the export directory (`0700` or `0500`, owned by the caller, holding only `board-layer.ext4`, `board-layer.index`, and `board-layer.manifest.json`) without following symlinks:

1. Pins `board-layer.manifest.json` against `--board-manifest-sha256` through the paired Rust manifest pin check and parses strict JSON without duplicate keys or non-finite constants.
2. Calls `frico_native.board_layer.verify_board_layer(export_dir, bundle=bundle, expected_manifest_sha256=...)` instead of trusting raw export JSON. Enforces the exact deterministic `frico.board_layer.v1` schema, allows `"/overlay"` only on `overlay_root`, rejects raw host paths and path-dependent manifest hashes (`source_bundle_manifest_sha256`, `target_manifest_sha256`), and requires `boot_ready=false`, `flashable_image=false`, `services_activated=false`, and `metadata_is_not_authentication=true`.
3. Parses `board-layer.index` through `frico_native.board_layer.parse_board_layer_index` and matches `features`, `audio_units`, `entry_counts`, byte sizes, and SHA-256 digests against the verified manifest.
4. Copies `board-layer.ext4` (`<= 128 MiB`, 4 KiB-aligned) into an immutable `O_RDONLY` `memfd` (`WRITE|GROW|SHRINK|SEAL`), verifies its SHA-256 and unchanged source stamp, validates the clean journal-free ext4 superblock (`frico-pico4-lyr` label and manifest UUID), and runs read-only `e2fsck -fn` against `/proc/self/fd/<fd>`.
5. Fingerprints both sealed read-only memfds (Btrfs system and board-layer ext4) before and after QEMU.

## Guest Wire Contract

- **Initramfs:** Carries only `/dev`, `/proc`, `/sys`, `/work`, `/dev/console`, the pinned static ARM64 `/init`, `/compose-options` (`<nonce> btrfs-board <subvolid> <fixture>\n`), `/board-layer-context` (7 ASCII lines, `<= 512 B`), and `/board-index` (`0400`). It omits `/target`, `/target-index`, and all board payload bytes.
- **NVMe namespaces:** Attaches the sealed Btrfs system volume at `fdset=1, nsid=1` and the sealed board-layer ext4 at `fdset=2, nsid=2` on `nvme0`, both with `"read-only": true` file and raw nodes.
- **Console receipt:** Requires exact fresh-nonce `FRICO_COMPOSE_BTRFS_BOARD <nonce> pass <subvolid> <leaves> <shared> <fixture> <receipt_sha256>` (matching SHA-256 over the 11 LF-terminated fields including the final LF) followed by `FRICO_COMPOSE_BTRFS_BOARD <nonce> shutdown` and `reboot: Power down`, or one allowlisted `fail <code>` token.

## Scope and Limits

This command verifies only offline read-only OverlayFS composition gates inside QEMU `virt`: unchanged sealed disks, additive-only layout (no leaf overlaps or symlink ancestors), lower metadata preservation (including modes, hardlinks, symlinks, POSIX ACLs, and `security.capability` when `--metadata-fixture` runs), `EROFS` write refusal, PipeWire `1:1.6.8` ABI/config/unit/pristine-lower gates when `audio` is exported, absence of `steamos-manager` `pico,phoenix` shadowing when `manager` is exported, and disabled non-installable `frico-pico4-monado.service` rules when `standalone` is exported.

The `"license": "MIT"` field in `board-layer.manifest.json` follows Frico's metadata format and applies to Frico's own metadata and integration files. Staged third-party components keep their own upstream licenses, whose notices and terms live in the accompanying production native bundle.

It does not replace `frico_native compare-base` checks for Wi-Fi stack dependencies, firmware presence, or full runtime dependency closure. Neither the system volume nor the board layer executes (`noexec`), no services activate, no flashable or boot-ready image results, and physical PICO 4 hardware compatibility remains unverified offline.
