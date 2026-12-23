# Standard Consumer PICO 4: Pre-Port Data Preservation Guide

This guide helps a **standard consumer PICO 4** (`A8110`) owner preserve personal data **before** considering any OS port. The goal is non-destructive preservation—never to reset, update, unlink, or alter the headset.

## 1. Loss-Prevention Checklist (Do This First)

1. **Pause if an important save cannot be preserved:** Do not proceed with any device change until every app or game save you care about has a confirmed preservation path, or you accept losing that local progress.
2. **Copy—never move—visible personal files to private local storage outside this repository:** Connect the headset over USB and use standard [Android USB File Transfer (MTP)](https://support.google.com/android/answer/9064445). Generic USB file transfer requires **no** Developer Mode and **no** USB debugging.
3. **Confirm save or export support per title:** Verify each important game or app individually for cloud sync, publisher accounts, or manual export to shared storage. Never assume universal automatic backup.
4. **Verify a private second copy and test restore offline:** Keep a second private local copy (for example, on another local drive), then verify and test-export into a **different new private host folder** to confirm readability. Never upload personal data or backups to shared or public storage.
5. **Keep OS rollback separate from file exports:** Preserving visible personal files never substitutes for an independently confirmed OS recovery and rollback path.

## 2. Verified Offline Backup & Export Usage (Recommended First Path)

Frico's backup commands preserve **partial coverage only** (`partial_owner_shared_files_only`) from a fixed allowlist of eight top-level shared folders: `DCIM`, `Pictures` (including `Pictures/Screenshots`), `Movies`, `Recordings`, `Documents`, `Download`, `download`, and `Music`. They never create a complete device backup (no OS partitions, private app saves, settings, keys, or calibration), and verifying files never unlocks device installation or provides stock OS rollback.

Lead with **offline `--from-export`** against a folder you already copied over USB/MTP containing allowed top-level directories, using a user-owned private (`0700`) parent directory outside this repository, a **brand-new non-existent** backup directory, and a **different brand-new non-existent** export directory. Test the workflow on a small synthetic private folder before running against real copied files:

```bash
# Set PRIVATE_PARENT to an existing user-owned private directory outside this repository,
# and MTP_EXPORT_DIR to your already-copied USB/MTP folder containing allowed directories.
(
  set -euo pipefail
  umask 077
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

### Separate Already-Authorized Physical USB Alternative (Never Auto-Run)

Only if your headset is already authorized for physical USB debugging per [first-device-procedure.md](first-device-procedure.md), you may inspect a dry-run plan and pull the same eight allowlisted shared folders directly over USB into a brand-new private `$BACKUP_DIR` outside the repository, then run `backup verify` and `backup export` offline as above:

```bash
PYTHONPATH=src python3 -m frico backup plan --usb --dest "$BACKUP_DIR"
PYTHONPATH=src python3 -m frico backup create --usb --dest "$BACKUP_DIR"
```

## 3. Platform Limits & Critical Distinctions

- **Shared storage vs. private app saves:** Standard [Android shared media storage](https://developer.android.com/training/data-storage/shared/media) holds visible user media/documents, whereas [Android app-specific storage](https://developer.android.com/training/data-storage/app-specific) isolates private internal app data from USB transfer and Android 11+ scoped storage also restricts `Android/data/` and `Android/obb/`.
- **Cloud backup caveats:** [Android Auto Backup](https://developer.android.com/identity/data/backup) requires Google Drive / Google Mobile Services (absent on consumer PICO OS), and [Android 12 behavior changes](https://developer.android.com/about/versions/12/behavior-changes-12) exclude non-debuggable apps targeting Android 12+ from legacy `adb backup`. PICO's opt-in Cloud Storage SDK service is title-dependent; PICO's official [PlatformSample-Unreal](https://github.com/Pico-Developer/PlatformSample-Unreal) demo lists `PICO OS ≥ 5.8.0` and `PICO Integration SDK ≥ 2.4.0` for that sample, but individual titles vary and many keep saves strictly on-device.
- **Purchase entitlements vs. game progress:** PICO Store purchases stay linked to your regional PICO Account under **Library → Not Installed** ([PICO 4 purchased games FAQ](https://www.picoxr.com/global/support/faq/view-or-install-games)), separate from local game progress. Consumer PICO 4 (Global vs. Mainland China) is distinct from Enterprise/Ultra models; regional accounts and packages are not interchangeable.
- **Factory reset vs. OS reinstall & forward-only updates:** Factory reset only erases user data on the currently installed OS (never reinstalling or downgrading a replaced OS), and official online/offline [PICO 4 system upgrades](https://www.picoxr.com/global/support/faq/system-upgrade) run inside a working stock PICO OS and check for a **newer** version only.
- **No verified consumer image/rollback path:** No documented consumer full-image backup or stock OS rollback path for standard PICO 4 has been verified by Frico (public-source review cannot establish universal absence across all regions, firmware revisions, or vendor service channels). Do not modify the OS without a separately confirmed recovery and rollback path.
