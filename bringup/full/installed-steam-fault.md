# Locate a Steam startup fault on installed Phoenix

Use this comparison to distinguish a shared-memory allocation failure from
a fault beyond the end of a file. The browser helper and Steam can fault
in different objects. Collect each signal independently, even when the
manager still reports a running client after the first fault.

## Keep the launch comparable

Use a fresh disposable [installed pair](PROVISION.md) with 16 GiB of ext4
state, [ordinary assembly layers](ASSEMBLY.md) and the packaged
[Steam preparation and launcher](../steam-repair/README.md). Add observation
only to a guest repack using the same state specification. Never install a
core handler on the host, physical device or a guest with account data.

- Use the [NVMe guest layout](STORAGE.md), four multi-thread TCG vCPUs,
  ordinary guest time, 7680 MiB, no NIC and no physical devices. Leave the
  graphical target selected. Mask the display manager, SteamVR and network
  services in the disposable guest.
- After the persistent home mount and user sessions are ready, start the
  `steamos` user manager. Use authenticated Xvfb at 1280×800×24 without a
  TCP listener, Openbox and the guest software Mesa and Lavapipe libraries.
  Use two llvmpipe threads. Leave Steam and CEF arguments unchanged.
- Verify a fresh home without the client, completion marker, root link,
  pending request or prior client logs. In the guest only, suppress client
  retries and allow 420 seconds for service startup. Keep the packaged
  20-second stop. Start `steam.service` as the session user with
  `systemctl --user start --job-mode=ignore-dependencies steam.service`.
  Let the packaged preparation extract the client and the launcher create
  its links. No extra tool, sign-in, repair request or input is needed.

## Match the fault to its backing

Preflight the [minimal core pipe reader](seat-memory.md) with generated
ARM64 ELF notes, including short reads and truncated input. Check nonzero
mapping offsets, the exclusive upper boundary, overlapping candidates,
missing descriptors and a descriptor reused for a different inode.
Exercise several page sizes. Consume only metadata through `NT_SIGINFO`.
Keep only aggregate results. Discard the pipe contents, raw logs, addresses,
paths and process and object identifiers.

1. Before launch, during extraction and through exit, sample the shared
   memory mount type and flags, `f_frsize`, total, free and available
   blocks and inodes, `MemAvailable`, `Shmem`, `SwapTotal` and `SwapFree`.
   Record the monotonic interval between complete samples and any gaps.
2. Count distinct regular files by device and inode. For named Valve
   objects of length 26,214,416 bytes, sum `st_blocks × 512` allocated
   bytes. Account for other lengths and other regular files separately.
   Compare the sum with `(f_blocks - f_bfree) × f_frsize` on the mount.
   Leave differences unattributed unless independently resolved.
3. Match the service main executable to the archived native client.
   Identify its direct browser helper by parent, client argument, UID and
   cgroup. Track process start times and invocation changes. Count the
   identities mapped by each process and their intersection separately
   from the directory inventory. Check actual launch and graphics switch
   categories and fresh `FirstPaint` events.
4. At each core handler entry, sample capacity and memory immediately.
   Record handler time separately from manager exit time. For an address
   supplied by the kernel, require exactly one containing mapping. Verify
   the backing device and inode via the live mapping or an open descriptor.
   Sample that backing filesystem independently and recheck identity,
   length and capacity before releasing the pipe.
5. Calculate the byte offset within the file. Below the logical length
   is in range. At or beyond that length, distinguish the unused tail of
   the last page from a page beginning at or beyond EOF. Use the guest
   page size for this test. Missing or ambiguous evidence stays unknown.

An in-range `BUS_ADRERR` on a writable shared tmpfs mapping with no free
blocks supports block exhaustion even when memory, swap and inodes remain
available. A large mapped length alone cannot establish allocation. Check
small objects too: a second process can fail to populate even one page.

## Preserve the service outcome

Allow 900 guest seconds after managed startup for fresh paint and the same
two objects shared by the same client and direct helper for 90 consecutive
seconds. Track extra objects separately. Only after readiness request one
ordinary packaged stop. Never clear IPC objects or use a fallback sender.

On loss of the helper or main, capture subsequent signals and manager
transitions separately. Allow 30 seconds to observe exit and drainage.
Keep the service result, main exit code and status, control-process state,
stop-hook receipt, helper count and cgroup population. An empty cgroup
does not establish successful exit or release of named objects.

Query the graphical target directly. Reserve time for ordinary reboot,
home unmounts, final loop detach and [detached integrity checks](STORAGE.md).
Report those outcomes independently of client readiness and exit.
