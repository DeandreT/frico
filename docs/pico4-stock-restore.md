# Standard consumer PICO 4: boot experiments and recovery choices

**Data loss:** Starting Android over Linux `userdata` may reformat it. If stock `boot` is in place and `userdata` has changed or its contents are uncertain, **do not select START, reboot or force a restart**. See [Returning to stock](#returning-to-stock).

## What has worked

### Normal start from installed boot

On a standard consumer PICO 4 with an **engineering bootloader**, the [temporary installer](../bringup/install/README.md) kept the existing [guarded Linux `userdata` (#1226)](https://github.com/DeandreT/frico/issues/1226) in place. [Authenticated target readback](https://github.com/DeandreT/frico/issues/1493) matched the 66,756,608-byte `boot` prefix written during installation. The installer left the suffix unwritten. There was no whole-partition readback or confirmation that the receiver consumed the host’s acknowledgment.

The wearer confirmed that the first normal start reached Steam setup. The [required update failed with error (2)](https://github.com/DeandreT/frico/issues/1504). Setup completion, stable operation and gameplay remain unverified.

The [earlier paired startup checks](https://github.com/DeandreT/frico/issues/1241#issuecomment-8174394524) used virtual disks. The physical installation does not establish support for the [stock retail bootloader](#earlier-observations-and-refusals). [Exact boot restoration](../bringup/install/RESTORE.md) has guest coverage only. Restoring saved Android `userdata` remains unproven on a headset.

### Graphical login from RAM

On a standard PICO 4 with an engineering bootloader, Fastboot accepted the #672 temporary image. A single production client delivered the full 5 GiB Valve root filesystem, which verified in RAM. Systemd responded and reported an active graphical login session. Gamescope reported ready, failed with a core dump and later reported ready again. Both lens checks showed a dark display, including one while Gamescope reported ready.

The [V2 readback](../bringup/ufs/README.md) verified the installed `boot`, `recovery`, `dtbo` and `vbmeta` images. The manifest digest was recorded independently. The entire installed `boot` image matched the boot image from the signed b10102 OTA by digest. This covers four partitions only. It does not establish the original pre-trial bytes, a whole-device backup or a working restore.

After capture, systemd reported `degraded`. A requested reboot returned the headset to Fastboot, confirmed independently. This trial did not flash or restore a partition, install Linux, pair controllers or reboot into Android. It does not establish retail loader support or recovery from a hang. [Issue #7](https://github.com/DeandreT/frico/issues/7) records the measurements and separate attempts.

On a [second full RAM boot](https://github.com/DeandreT/frico/issues/688#issuecomment-8129493024), Linux detected the panel but the DSI display was disabled at every check. Gamescope and Steam crashed repeatedly. The headset returned to Fastboot without another capture. Neither a reported graphical session nor panel detection establishes visible scanout or gameplay. [#688](https://github.com/DeandreT/frico/issues/688) tracks the unresolved failures.

### Visible Steam setup from RAM

On the engineering bootloader, an [isolated RAM display check](https://github.com/DeandreT/frico/issues/688#issuecomment-8171507259) passed active KMS presentation and showed a cross without Gamescope or SteamVR. This checks the panel path independently of the Steam session.

A [later graphical RAM boot](https://github.com/DeandreT/frico/issues/688#issuecomment-8172004770) with the SteamVR CV files excluded showed the Steam logo, then controls, Wi-Fi and language setup. Gamescope and SteamVR were active in later samples. CV exclusion coincided with visibility; this single comparison cannot establish why. Seeing setup does not confirm controller input, connectivity, frame timing or gameplay.

Tracking felt laggy. A position hold and tracker reset occurred while the headset was worn. Hand tracking results are unknown. An early presentation wait failed and the compositor reported a SIGXCPU fault; whether they came from the same attempt is unknown. Samples can miss exits, and missing Sharp panel journal history left the host check incomplete.

Both trials returned to stable Fastboot without installing Frame. See the [RAM comparison and installed profiles](../bringup/README.md#frame-and-steam). Neither trial establishes a supported retail boot path or exact stock rollback.

### RAM startup and interrupted root transfer

On a standard PICO 4 with the engineering bootloader already installed, the first full-system RAM request timed out on the host after 75 seconds. The last completed stage is unknown. The same USB device remained present. A product query also timed out, then succeeded after a USB reset limited to that device.

On a fresh request, ordinary Fastboot acknowledged both the download and `boot` of the 65,777,664-byte [#672 temporary image](https://github.com/DeandreT/frico/pull/672). The client exited successfully. **Frico Phoenix root** appeared about 11 seconds later. The production client opened the serial connection and began sending the root filesystem.

A separate host monitor waited for the older diagnostic and mistakenly stopped the active transfer. The headset disconnected and returned to Fastboot automatically. An ordinary reboot then returned to Android 10 on PICO OS 5.13.8 (b10102). Independent checks confirmed boot completion and matching `vbmeta`. No partition was flashed.

This earlier attempt confirmed RAM startup and one automatic return after an interrupted transfer. It ended before root acknowledgment, login, probes or capture. See [root transfer](../bringup/full/README.md#transfer).

**Later #672 attempt:** In a fresh Fastboot session after Android, the loader accepted the same image download but returned `unknown command` at `boot` (exit 1). Linux did not start and no partition was flashed. The cause remains unknown. Download acceptance alone cannot predict boot acceptance.

### Flashed diagnostic and Android return

On a standard PICO 4 with the engineering bootloader already installed, the loader accepted both the 81,383,424-byte #531 download and the write to `boot` in an authorized session. Linux enumerated over USB as **Frico / Frico Phoenix bootloader trial** and emitted the exact expected PID 1 beacon. This separate trial confirms that the flashed diagnostic reached Linux userspace.

The first #620 return attempt reported `sent`, but the trial USB gadget remained present for more than 30 seconds. After a second send of the same line with DTR and RTS asserted and output drained, the gadget disappeared within 0.2 seconds. Fastboot appeared about five seconds later. The cause of the different outcomes is unknown. A sender status alone cannot confirm a return.

The loader accepted the 100,663,296-byte `boot` image from the matching signed b10102 OTA. An independent check confirmed Android 10 completed startup on PICO OS 5.13.8. The build, kernel and `vbmeta` readings matched the pre-trial values. The engineering bootloader remains installed. The later RAM trial verified the replacement `boot` image against the OTA. No independent capture of the original pre-flash bytes exists for comparison.

### Earlier observations and refusals

**The retail bootloader accepted the diagnostic download and refused to boot it.** On a standard PICO 4 (`A8110`, PICO OS `5.13.8` b10102), Android reported an unlocked bootloader. After a restart to the stock Fastboot menu, `getvar is-userspace` returned `no` and `getvar max-download-size` reported 1,717,986,918 bytes. The bootloader acknowledged the 81,379,328-byte raw #408 image transfer, then rejected `boot` with **“not allowed”**. There was no evidence of Frico kernel or PID1 startup. No partition was flashed.

Ordinary `fastboot reboot` received `OKAY`. An independent USB check confirmed that Android 10 finished booting on the same build. Selecting **START** on the headset also returned to Android on earlier visits. [Issue #7](https://github.com/DeandreT/frico/issues/7) records the separate visits, including intermittent USB enumeration. These returns used intact stock partitions. Entering Fastboot from power-off without Android and recovering after a failed installation remain untested.

The stock Android shell exposed unsuffixed `boot`, `recovery`, `dtbo` and `vbmeta` partitions. It reported DTB index 3 and DTBO index 6. No A/B slot suffix appeared. Names such as `bootbak` do not establish a usable second slot. The shell could not read partition starts, sizes or image contents. Neither the Fastboot download limit nor an OTA file length measures installed partition capacity.

On a separate visit, Fastboot reported `boot` at 96 MiB, `recovery` at 100 MiB, `dtbo` at 24 MiB and `vbmeta` at 64 KiB. These capacities apply to the tested headset. Start offsets remain unknown. The slot queries were inconclusive. Standard `fastboot fetch boot` failed at `max-fetch-size`, so no installed image was saved. The loader reported both `unlocked: yes` and `secure: yes`.

**First #531 attempt: failure stage unknown.** The standard `fastboot flash boot` request returned a remote `FAILED`. The controller discarded the stage and reason. The other attempts cannot establish where this one failed.

**Instrumented #531 attempt: retail write authorization refused.** The retail bootloader accepted the full 81,383,424-byte transfer, then explicitly denied authorization to write `boot`. The client exited with status 1. Neither a successful transfer nor an unlocked state establishes flash authority. Stop on this refusal.

**Subsequent #531 attempt: `unknown command` at write.** In a changed bootloader environment, the loader acknowledged the full diagnostic download, then returned `unknown command` at the write stage. There was no write acknowledgment, retry or restoration flash. This response differs from the retail authorization refusal. Its cause remains unknown.

**Separate #531 RAM boot: `unknown command` at boot.** The changed environment reported a 768 MiB download limit. Fastboot acknowledged the full 81,383,424-byte transfer, then rejected `boot` with `unknown command`. The client exited with status 1. There was no boot acknowledgment, retry or flash request. The earlier #531 write attempt tested a different command. Neither response explains the cause.

After each #531 failure, the operator confirmed that Fastboot responded and issued one ordinary reboot. No restoration image was sent. Authorized ADB confirmed `sys.boot_completed=1` on Android 10, PICO OS 5.13.8 (b10102). The build fields and AVB digest, algorithm and size matched the pre-trial readings. The device still reported unlocked and orange. This verifies an operational Android return. Without partition readback, whether any `boot` bytes changed remains unknown.

If a write fails, preserve the Fastboot connection while assessing recovery. Keep a [private Fastboot receipt](../bringup/image/README.md#private-fastboot-receipts) with the last acknowledged step, failure stage, sanitized reason, device `INFO` and client exit status. If ADB times out after reboot, check whether an existing authorized ADB server already owns the USB interface. A timeout alone does not establish an `unauthorized` response.

The [community boot notes](https://docs.overpressure.org/phoenix/docs/internals/recovery/#booting) describe a RAM boot refusal with an engineering loader. A different loader or build may behave differently. An unlocked Android report says nothing about which Fastboot commands the current endpoint implements.

## Choose a test

- **Check the protocol without requesting a write.** With the intended target selected, try a read-only Fastboot query such as `fastboot getvar is-userspace`. A `yes` response identifies userspace fastbootd; `no` identifies bootloader Fastboot. Record a timeout, unsupported variable or transport error separately. None by itself proves that temporary boot is unavailable. Keep device identifiers and raw logs private. Before leaving Fastboot, see [Returning to stock](#returning-to-stock).
- **Try a temporary boot.** A standard `fastboot boot` request sends a boot image without asking to flash a partition. Use an image intended for the board and loader. The [diagnostic image](../bringup/README.md#ram-only-diagnostic) tests a kernel and initramfs; a [native bundle](../native/README.md) is not a partition image. A transfer, a successful command response, kernel output and an identifiable message from init are different observations. Record the furthest one reached. A refusal is useful evidence; respect verification and signing checks. Even a RAM-loaded payload can write storage or hang.
- **Check authorization before planning a write.** The tested retail loader refused the #531 write. [Issue #7](https://github.com/DeandreT/frico/issues/7) tracks the need for a supported, authorized startup path. An Android return alone does not show that stock recovery works.
- **Plan a persistent installation.** Decide which boot image, device tree, root filesystem and boot selection mechanism the installation will use. Check the actual target layout and slot names rather than inferring them from filenames. A separate slot, if present, may still share data or boot components. Overwriting the only bootable copy, partition metadata or calibration can leave the device unusable. If you cannot tolerate that outcome, choose a smaller experiment or keep the existing system.

## Returning to stock

**START** selects normal boot. On a working permanent Frico installation, it starts Frico. **If stock `boot` is in place and `userdata` has changed, contains staged Linux data, is partially restored or is uncertain, do not select START, reboot or force a restart.** Keep any available Fastboot connection and assess both partitions. Android may reformat Linux `userdata`.

If you want to restore saved Android data, keep the installed Frico `boot` in place while you assess `userdata` recovery. Replacing `boot` first breaks the pairing needed for that recovery. This paired recovery has not been demonstrated on a physical headset. If you want to restore **only `boot`**, save Linux files first and use the [boot return procedure](../bringup/install/RESTORE.md) only if its prerequisites hold. It leaves Linux `userdata` in place and cannot recover erased Android data or guarantee Android startup or decryption.

**Only when both stock `boot` and Android `userdata` are known intact** should you select **START** or use an ordinary reboot to return to Android. Under the same condition, if the headset freezes, the [user manual, p. 17](https://www.manualslib.com/manual/2873251/Pico-4.html?page=17) describes holding Power for more than ten seconds to force a restart. This can lose unsaved changes. Recovery from a Linux hang remains unverified. Verify the build and Android boot completion, then check important files and apps separately.

**Factory reset erases user data.** [PICO's reset procedure](https://www.picoxr.com/global/support/faq/recovery-restore-factory-settings) may help with damaged user settings if recovery still works. It does not reinstall overwritten boot partitions or guarantee a downgrade. A [stock upgrade](https://www.picoxr.com/global/support/faq/system-upgrade) depends on working stock software. Neither demonstrates independent recovery when stock and its rescue environment both fail.

If a write is under consideration, [back up what matters](pico4-backup.md) and compare available restore material with the exact edition, region, build, role and slot. Capture the original `boot` before replacing it. A later readback captures the replacement, and an ordinary reboot can select it again. If you restore a partition, compare readback in the same byte format where available. Recovery availability and personal data require separate checks.

## Optional offline checks

Keep originals untouched. Make any working copies on private host storage outside the repository; copy, never move or overwrite. Use neutral names and owner-only files and directories. For a useful comparison, record the partition role, slot, source, edition, region, build and byte length where known. A capture-time sum can detect later changes; identical copies alone do not authenticate the source or verify restore.

Set `REFERENCE` and `COPY` to the exact paths of two already-selected local files for the same role and slot. A mismatch means the two files cannot be treated as interchangeable. Keep the output private.

```sh
REFERENCE=/absolute/path/to/reference
COPY=/absolute/path/to/copy
cmp -s -- "$REFERENCE" "$COPY" &&
  stat -c '%s' -- "$COPY" &&
  sha256sum < "$COPY"
```

If you already have a saved, sanitized Frico report, replace the paths below with your trusted, already-built executable, your saved `frico.probe.v1` JSON, and (if you have recovery references) your private [v2 recovery manifest](pico4-recovery-evidence.md#requested-partition-scope-v2). Declare the exact roles and slots in `requested_partition_roles`. An unsuffixed role is distinct from either slot. Leave unavailable copies out of `files` so their roles show as missing. Without a manifest, leave off `--recovery-manifest "$MANIFEST"` to check the saved report alone.

```sh
FRICO_RS=/absolute/path/to/frico-rs
PROBE=/absolute/path/to/probe.sanitized.json
MANIFEST=/absolute/path/to/recovery.json
"$FRICO_RS" --format json device assess "$PROBE" --recovery-manifest "$MANIFEST"
```

The command reads local files only. As a synthetic dry run, request `recovery` and `boot` and list only a fictitious `recovery` file using the example bytes and digest in the [manifest guide](pico4-recovery-evidence.md#requested-partition-scope-v2). Expect `matched_partition_roles: ["recovery"]`, `missing_partition_roles: ["boot"]`, and `scope_complete: false`. A listed file that is invalid or mismatches fails the check. A missing role identifies a gap in the selected references. Even `scope_complete: true` only shows the declared bytes match the supplied records. `observed_boot_state` describes the saved report, and `ram_boot_ready` and `device_installation_allowed` stay false. Keep the inputs and output local.

An `abl`/`devinfo` pair supplies references for those two roles only. Even with matching sums, it cannot replace missing `boot`, `recovery`, `dtbo`, or `vbmeta` bytes or restore `super`, app saves, or protected data. A GPT listing describes layout and may contain identifiers; keep it private. OTA component digests identify package contents. They cannot prove a full per-device partition readback or that the package can restore stock. If sizes differ, keep the OTA component as a package reference only. Never trim or pad either file to force a match.

## Interpreting a diagnostic

Use the [image and handoff comparison](../bringup/image/README.md#compare-separately-supplied-handoff-ranges) to identify inconsistent ranges. Synthetic maps can exercise the verifier. Neither a passing comparison nor a QEMU boot measures the physical loader's placement. If the screen stays dark or USB disappears, report the last identifiable signal and the outcome of any restart. Silence alone cannot distinguish a loader refusal, early kernel failure, poweroff or missing output.
