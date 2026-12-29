# Dedicated RAM backup target

`backup-init` is a separate Rust binary behind the `backup-target` feature.
Use the full pinned [Phoenix kernel](../full/README.md), its matching DTB
and the static little-endian AArch64 musl release profile. The exact
`FRICO_PHOENIX_BACKUP_INIT_V1\n` marker identifies the profile only.
The ordinary exporter remains the default. No default image includes this
init. This source does not authorize a physical boot or capture.

The default archive files are `/init`, `/usr/lib/frico/ufs-recipient.der`,
`/geometry.txt` and `/backup.plan`, plus required directories and an empty
`/dev/console` character node (5:1, mode 0600). The optional
[paired Linux mode](BACKUP.md#preserve-installed-paired-linux-separately)
adds only the host-checked `/paired.binding` digest. The recipient is public.
Keep the private recipient on the host. The independent canonical geometry
must describe exactly 222,432,912 userdata sectors (113,885,650,944 bytes).
The plan holds a fresh nonzero 16-byte tag followed by four little-endian
u64 byte lengths and 32-byte SHA-256 pairs for complete boot, recovery,
dtbo and vbmeta partitions in that order.

## One attempt

Root ARM64 PID 1 requires a RAM filesystem. It mounts sysfs, starts the
existing battery monitor with an immediate check, and refuses capture if
the polling thread cannot start. It mounts proc and devtmpfs, checks the
quiet environment and admits only the Phoenix board and UFS controller.
It checks the fan UART's platform ancestry (`984000.serial`) and the live
`ttyHS1` character device before starting the [cooling worker](../power/ram/README.md)
on `/sys/class/thermal`. The existing F1-only wake can send **SetBrightness
63** and change panel brightness. Battery and cooling emergencies go
directly to poweroff independently of sender progress. There is no extra
ADC test, rate gate or new fan policy.

Discovery has a separate 60-second budget. The single `Frico Phoenix root`
ACM function accepts only `FRICO_CAPTURE_V1\n`. The one-shot watchdog allows
16 hours total including a 60-second greeting and up to 15 seconds for the
terminal dot. Stream idle is 300 seconds to allow reference measurements.
The original 64 KiB wire windows still require credit within 15 seconds.
These are upper limits, not speed measurements. Host sync and readback
are independent of the terminal deadline.

After greeting the target repeats the quiet check. A disappearing descriptor
can trigger one full reinspection; no entry is skipped. It holds all five
checked read-only partitions, verifies all four references before emission
and again after the single userdata read, and checks controller, rows,
holders, descriptor identities, lengths and concrete links. Placement is
observed on this boot. The six distinct LUNs must be 0 through 5 in some
permutation and remain stable. The claim does not prevent every writer or
prove snapshot consistency.

Existing protected records carry exact geometry, `userdata`, chunks, digest,
one 226-byte observation and `complete`. The observation is `CAP1`, the
16-byte tag, SHA-256 of the exact geometry, six LUN bytes in canonical
disk order, the four measured length/digest pairs and the little-endian
u64 userdata byte count. It includes no board or storage identifier.
The terminal dot confirms delivery only. It cannot prove file durability,
historical placement, sender identity or continuity. PID 1 powers off on
success, refusal, timeout or emergency; there is no install or root dispatch.

## Generated checks

Use the [six-LUN launcher](../install/GUEST.md#paced-preservation-on-synthetic-luns)
with `--backup-target` for component checks or `--backup-interop` for the
merged host receiver. `--backup-thermal` adds a second synthetic CPU zone
at 96 °C during the first credit wait. It checks acknowledged boost before
resuming delivery, battery shutdown during F1 retries with credit withheld,
and sustained hot stall shutdown while credits advance every six seconds.
Allow the full two-minute hot interval. Each emergency requires its own
guest callback marker and poweroff; a watchdog reset fails the check.
Only the separate
`preservation_guest` example substitutes QEMU admission, generated 2 MiB
userdata, a private fan peer and virtio serial. The host harness scales its
capacity check only for that fixture. Dummy ACM remains a separate test.
Neither path boots the production ELF or exercises real Phoenix hardware.
