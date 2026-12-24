# Safe First-Device Procedure: Standard PICO 4 Read-Only Probe

This guide covers Frico's **read-only first-device probe** (`frico probe`), a least-privilege, local-only ADB query run against an owner-authorized **standard PICO 4** connected directly over physical USB.

Running `frico probe` is strictly observational. It grants **no** authorization to unlock the bootloader, reboot, enter fastboot/EDL, escalate to root, push files, install packages, reset, update, or modify any partition or setting.

Any subsequent **owner-authorized personal-file export** is a separate step with different scope and prerequisites (generic USB File Transfer needs no debugging; see [pico4-backup.md](pico4-backup.md) and `PYTHONPATH=src python3 -m frico backup --help`). Complete personal data preservation before considering any later port work.

---

## 1. Prerequisites (Owner-Authorized)

1. Confirm physically that the headset is a **standard consumer PICO 4** (not PICO 4 Ultra, PICO 4 Enterprise, or PICO 4 Pro), charged above 50%.
2. Preserve important personal files first ([pico4-backup.md](pico4-backup.md)); generic USB File Transfer does not require Developer Mode or USB debugging.
3. For `frico probe` specifically, enable **Developer Mode** and **USB Debugging** through PICO's documented settings ([PICO Developer Platform](https://developer.picoxr.com/)).
4. Connect the PICO 4 directly over a reliable USB data cable (disconnect other Android USB devices so `--usb` selects the headset unambiguously) and accept the USB debugging prompt inside the headset.

---

## 2. Safety Guarantees Enforced by `frico probe`

- **Explicit USB selector:** Requires exactly one of `--usb` (single verified physical USB device) or `--serial` (when multiple USB devices must remain connected).
- **Local ADB server only:** Refuses non-loopback `ADB_SERVER_SOCKET` / `ANDROID_ADB_SERVER_*` / `ADB_HOST` overrides (`REMOTE_ADB_SERVER_OVERRIDE`) and strips `ANDROID_SERIAL` from child `adb` calls.
- **Bounded finite timeouts:** `--timeout` must be finite and in `(0, 30]` seconds (`INVALID_TIMEOUT`).
- **Physical USB transport & authorized `device` state:** Rejects TCP/IP, wireless mDNS, emulators, `unauthorized`, `offline`, `recovery`, `sideload`, `bootloader`, `fastboot`, missing, or duplicate entries. When `adb devices -l` omits `usb:` (e.g., under `ADB_LIBUSB=1`), Frico requires matching local USB verification (`get-devpath`, or `host-features` `libusb` + in-memory `adb -d get-serialno`).
- **Fixed read-only allowlist:** Only fixed non-mutating queries run (Section 4); mutating ADB/shell operations cannot be constructed.
- **Conservative PICO 4 identity gate:** Requires independent PICO/ByteDance manufacturer/brand evidence plus matching standard PICO 4 identifiers (`PICO 4`, `A8110`, `PICOA8110`, `Phoenix*`), refusing sibling variants (`Ultra`, `Enterprise`, `4E`, `Pro`, `Neo`, `G2/G3`), conflicting models, or SoC/ABI mismatches.
- **Sanitized output:** Never reads serial `getprop` properties (`ro.serialno`, `ro.boot.serialno`), MACs, credentials, accounts, or full `getprop` dumps, and never prints the USB selector or arbitrary ADB error strings; local ADB verification may need the selector strictly in memory (including the `libusb` `adb -d get-serialno` fallback).

---

## 3. Running `frico probe` and `frico assess`

Write probe reports into a **fresh, private host directory outside this repository**, failing cleanly without creating a report if directory creation or probing fails and never overwriting earlier reports:

```bash
# Single connected USB headset (recommended — keeps the USB selector out of shell history)
(
  set -euo pipefail
  set -o noclobber
  umask 077
  OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frico-probe-XXXXXX")"
  REPORT="$OUT_DIR/probe.sanitized.json"
  PROBE_JSON="$(PYTHONPATH=src python3 -m frico probe --usb --format json)"
  printf '%s\n' "$PROBE_JSON" > "$REPORT"
  PYTHONPATH=src python3 -m frico assess "$REPORT"
  printf 'Sanitized report saved to: %s\n' "$REPORT"
)
```

For terminal-only text output without writing a file:

```bash
PYTHONPATH=src python3 -m frico probe --usb
```

**If multiple USB Android devices are connected:** `--usb` stops safely with `AMBIGUOUS_USB_TARGETS`. The preferred approach is to disconnect other Android USB devices and run `--usb`. If another USB device must stay connected, inspect `adb devices -l` locally and replace `--usb` with `--serial` followed by your local USB serial (keep that selector private—never save it in shared scripts or share it with anyone).

Visually review any sanitized report before sharing it; do not commit or copy reports into the repository.

Offline assessment recognizes an already-unlocked PICO 4 candidate only when all three lock properties agree. The OEM unlock flag is a separate observation. `--recovery-manifest` can verify [local stock recovery evidence](pico4-recovery-evidence.md) without reconnecting the headset. A consistent unlocked report and matching reference bytes leave RAM boot, native installation, and stock restore capability unverified.

---

## 4. What `frico probe` Reads (Complete Inventory)

### Host-Side Local ADB Queries (Non-Mutating)
- `adb devices -l` (Gate 1; selector and USB path kept in memory only, never emitted).
- `adb -s` with the in-memory selector for `get-devpath` (only if `usb:` prefix is absent) and, if unavailable, `adb host-features` + `adb -d get-serialno` (in-memory USB confirmation only).
- `adb -s` with the in-memory selector for `get-state` (confirms exact `device` state).

### On-Device Unprivileged Read-Only Queries
1. **Identity `getprop` allowlist (Gate 2 — 10 keys, checked first):** `ro.product.manufacturer`, `ro.product.brand`, `ro.product.model`, `ro.product.device`, `ro.product.name`, `ro.hardware`, `ro.board.platform`, `ro.boot.hardware`, `ro.product.cpu.abi`, `ro.product.cpu.abilist`.
2. **Boot & OS `getprop` allowlist (Gate 3 — 13 keys, only after Gate 2 passes):** `ro.build.version.release`, `ro.build.version.sdk`, `ro.build.type`, `ro.build.tags`, `ro.build.display.id`, `ro.boot.verifiedbootstate`, `ro.boot.flash.locked`, `ro.boot.vbmeta.device_state`, `ro.boot.slot_suffix`, `ro.boot.dynamic_partitions`, `ro.build.ab_update`, `ro.crypto.state`, `sys.oem_unlock_allowed`.
3. **Runtime `/proc` reads (Gate 3 only):** `uname -r`, `uname -m`, integer `MemTotal` MiB from `/proc/meminfo`, and `/proc/device-tree/{compatible,model}` (skipped cleanly on `permission_denied` or `not_found`).

---

## 5. What the Read-Only Probe Cannot Learn or Do

An unprivileged read-only probe is intentionally limited and **cannot**:

- **Inspect full partitions or storage layouts:** It cannot read the GPT partition table, partition sizes, raw boot/system/vendor images, or vendor persist partition contents.
- **Identify exact hardware sub-revisions:** It cannot confirm exact display panel model, DDR vendor/revision, camera/sensor hardware variants, or factory calibration contents.
- **Distinguish `A8110` physical editions alone:** Stock `A8110` / `PICOA8110` / `Phoenix` properties do not separate standard consumer PICO 4 from PICO 4 Enterprise or PICO 4 Pro—physical owner verification is still required.
- **Verify kernel build options:** It observes running `uname -r` only; it cannot verify kernel `.config` flags such as `CONFIG_RUST` (required only for newly written Frico kernel modules; see [kernel-rust-policy.md](kernel-rust-policy.md)).
- **Back up personal data, read private app saves, or roll back the OS:** It never exports files, never accesses private app data, and cannot establish or perform a stock OS recovery or rollback path.

---

## 6. Exit Codes and Next Offline Steps

- `0`: Read-only probe completed and matched standard PICO 4 candidate criteria (individual compatibility gates inside `frico assess`, such as a locked bootloader or missing verified rollback path, may still report `BLOCKED`).
- `2`: Safety stop triggered (invalid flags/timeout, non-local ADB server, ambiguous/non-USB/unauthorized target, non-target device, or `adb` failure). Stop immediately, inspect `stop_code` and `remediation`, and do **not** retry with elevated privileges or unofficial tools.

For offline inspection of locally obtained artifacts without touching the headset, see `PYTHONPATH=src python3 -m frico inspect-image --help`, [`board/README.md`](../board/README.md), [`steamframe/README.md`](../steamframe/README.md), and [`xr/README.md`](../xr/README.md).
