# Standard Consumer PICO 4: Pre-Port Data Preservation Guide

Backups reduce the cost of a failed experiment. The useful scope depends on what the operation can change and what you can afford to lose.

## 1. Loss-prevention checklist

1. **Identify irreplaceable data.** If an app has no working export or cloud save, a reset or failed installation may permanently erase local progress.
2. **Copy—never move—visible personal files to private local storage outside this repository:** Connect the headset over USB and use standard [Android USB File Transfer (MTP)](https://support.google.com/android/answer/9064445). Generic USB file transfer requires **no** Developer Mode and **no** USB debugging.
3. **Confirm save or export support per title:** Verify each important game or app individually for cloud sync, publisher accounts, or manual export to shared storage. Never assume universal automatic backup.
4. **Verify a private second copy and test restore offline:** Keep a second private local copy (for example, on another local drive), then verify and test-export into a **different new private host folder** to confirm readability. Never upload personal data or backups to shared or public storage.
5. **Preserve installed boot separately.** The [installed capture](../bringup/ufs/README.md) saves `boot`, `recovery`, `dtbo` and `vbmeta`. Keep the original `images/` directory and record the `installed.json` digest independently as described in [boot restoration](../bringup/install/RESTORE.md). That procedure restores only `boot`.
6. **Before replacing `userdata`, review the [raw backup limits](../bringup/ufs/BACKUP.md#what-the-five-images-cover).** The dedicated backup adds the full `userdata` partition to those four images. Shared-storage exports cover selected files only. Even all five images leave out the separate `/metadata` mount and `persist`. If you need a proven way to recover Android data, stop before installation. See [boot and recovery choices](pico4-stock-restore.md).

## 2. Verified Offline Backup & Export Usage (Recommended First Path)

Offline `plan --from-export` and `create --from-export`, verification, and export
(including the `-snapshot` variants) require a matching, trusted, prebuilt
`frico-rs`, paired as described in [offline recovery evidence](pico4-recovery-evidence.md).
Set `FRICO_RS_BIN` to its trusted absolute path, or use the paired executable
installed under the Python environment's `bin/` directory. Offline plan and
create fail closed if pairing is absent or incompatible. They do not build
the binary or fall back to Python authoring. The public report and private v1
archive formats are unchanged.

Plan is read-only and checks the destination only when `--dest` is supplied.
Create checks and exclusively creates the destination in Python, copies the
one inventoried source set in Rust, and independently verifies the private
archive in Python before reporting success. Keep the source idle during create.
Verification is read-only; export writes only to a fresh host directory. None contacts
the headset. The allowlist commands expect `frico.backup.manifest.v1`; the snapshot
commands expect `frico.owner_shared_snapshot.v1`. Both reject duplicate keys and
require nonnegative integers for counts, sizes, and byte totals.

Frico's backup commands preserve **partial coverage only** (`partial_owner_shared_files_only`) from a fixed allowlist of eight top-level shared folders: `DCIM`, `Pictures` (including `Pictures/Screenshots`), `Movies`, `Recordings`, `Documents`, `Download`, `download`, and `Music`. They never create a complete device backup (no OS partitions, private app saves, settings, keys, or calibration), and file verification cannot demonstrate stock rollback.

Lead with **offline `--from-export`** against a folder you already copied over USB/MTP containing allowed top-level directories, using a user-owned private (`0700`) parent directory outside this repository, a **brand-new non-existent** backup directory, and a **different brand-new non-existent** export directory. For a practice run, you can use a small synthetic folder:

```bash
# Set PRIVATE_PARENT to an existing user-owned private directory outside this repository,
# MTP_EXPORT_DIR to your already-copied USB/MTP folder containing allowed directories,
# and FRICO_RS_BIN to the trusted absolute path to your matching prebuilt frico-rs.
(
  set -euo pipefail
  umask 077
  export FRICO_RS_BIN
  mkdir -m 0700 -p "$PRIVATE_PARENT"
  BACKUP_DIR="$PRIVATE_PARENT/pico4-backup-1"
  EXPORT_DIR="$PRIVATE_PARENT/pico4-restore-test-1"

  # 1. Read-only dry-run inventory and destination preflight (creates nothing)
  PYTHONPATH=src python3 -m frico backup plan --from-export "$MTP_EXPORT_DIR" --dest "$BACKUP_DIR"

  # 2. Create private backup (0700 dirs, 0600 manifest) with SHA-256 readback verification
  PYTHONPATH=src python3 -m frico backup create --from-export "$MTP_EXPORT_DIR" --dest "$BACKUP_DIR"

  # 3. Independently verify the private backup offline against backup-manifest.json
  PYTHONPATH=src python3 -m frico backup verify "$BACKUP_DIR"

  # 4. Offline restore-test export to a different fresh private host folder (never writes to device)
  PYTHONPATH=src python3 -m frico backup export "$BACKUP_DIR" --dest "$EXPORT_DIR"
)
```

- **Integrity vs. encryption:** SHA-256 digests verify file integrity only; `0700`/`0600` filesystem permissions restrict local OS access and do **not** encrypt files (use encrypted local storage if encryption at rest is required).
- **Keep manifests private:** `backup-manifest.json` lists your personal filenames and relative paths—never include it or raw file paths in public reports.

### Physical USB alternative

With [USB debugging authorized](first-device-procedure.md), you can inspect a plan and pull the same folders into a fresh private `$BACKUP_DIR` outside the repository. Verify and export offline as above.

```bash
PYTHONPATH=src python3 -m frico backup plan --usb --dest "$BACKUP_DIR"
PYTHONPATH=src python3 -m frico backup create --usb --dest "$BACKUP_DIR"
```

### Offline Shared-Storage Snapshot Verification & Export

For an existing private owner shared-storage snapshot (`$SNAPSHOT_DIR` outside this repository), Frico supports strictly offline verification and host-only export (zero ADB/USB contact, no snapshot capture, never writes to a headset):

```bash
# 1. Verify local snapshot integrity read-only (add --format json for JSON output)
PYTHONPATH=src python3 -m frico backup verify-snapshot "$SNAPSHOT_DIR"

# 2. Verify and export files to a different brand-new private host folder with readback
PYTHONPATH=src python3 -m frico backup export-snapshot "$SNAPSHOT_DIR" --dest "$EXPORT_DIR"
```

- **Layout & format (`frico.owner_shared_snapshot.v1`):** Private owner-only directory (`0700` dirs, `0600` files) containing only `snapshot-manifest.json` and `files/`. The manifest pins `schema_version`, `payload_root="files"`, `source_root="/storage/emulated/0"`, exact `file_count` / `total_bytes`, false boundary flags (`full_os_or_internal_data_backup`, `is_frico_allowlist_backup`, `implies_install_readiness`), and `files[]` records (`relpath`, `size`, `sha256`, `source_digest_status` + `source_sha256_verified`, optional `transient_size_changed`). Snapshots may contain top-level files, hidden files, and `Android/data` or `Android/obb` where present; unrelated metadata is ignored and never echoed.
- **Limits:** Reports show local file integrity separately from capture-time source digest status using safe aggregate counts only (no paths, filenames, or folder names). Snapshot reports are not accepted as standard `frico backup verify` reports for `frico assess --backup-verify-json`, do not cover private internal app data (`/data/data`) or OS recovery, and cannot predict whether an installation will succeed.

## 3. Platform Limits & Critical Distinctions

- **Shared storage vs. private app saves:** Standard [Android shared media storage](https://developer.android.com/training/data-storage/shared/media) holds visible user media/documents, whereas [Android app-specific storage](https://developer.android.com/training/data-storage/app-specific) isolates private internal app data from USB transfer and Android 11+ scoped storage also restricts `Android/data/` and `Android/obb/`.
- **Cloud backup caveats:** [Android Auto Backup](https://developer.android.com/identity/data/backup) requires Google Drive / Google Mobile Services (absent on consumer PICO OS), and [Android 12 behavior changes](https://developer.android.com/about/versions/12/behavior-changes-12) exclude non-debuggable apps targeting Android 12+ from legacy `adb backup`. PICO's opt-in Cloud Storage SDK service is title-dependent; PICO's official [PlatformSample-Unreal](https://github.com/Pico-Developer/PlatformSample-Unreal) demo lists `PICO OS ≥ 5.8.0` and `PICO Integration SDK ≥ 2.4.0` for that sample, but individual titles vary and many keep saves strictly on-device.
- **Purchase entitlements vs. game progress:** PICO Store purchases stay linked to your regional PICO Account under **Library → Not Installed** ([PICO 4 purchased games FAQ](https://www.picoxr.com/global/support/faq/view-or-install-games)), separate from local game progress. Consumer PICO 4 (Global vs. Mainland China) is distinct from Enterprise/Ultra models; regional accounts and packages are not interchangeable.
- **Factory reset vs. OS reinstall & forward-only updates:** Factory reset only erases user data on the currently installed OS (never reinstalling or downgrading a replaced OS), and official online/offline [PICO 4 system upgrades](https://www.picoxr.com/global/support/faq/system-upgrade) run inside a working stock PICO OS and check for a **newer** version only.
- **No verified consumer image/rollback path:** No documented consumer full-image backup or stock OS rollback path for standard PICO 4 has been verified by Frico (public-source review cannot establish universal absence across all regions, firmware revisions, or vendor service channels). Replacing recovery itself can remove a fallback even if Android still starts.
