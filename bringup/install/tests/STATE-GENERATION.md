# Offline writable-state fixture

Use only generated data. The `guest-fixture` example exercises a single
migration from the original `home`, `upper` and `work` layout. It has no
installer or boot entry point. It copies home contents and selected profiles
verbatim; it cannot identify or redact personal data.

## Contract

The caller must exclusively hold a verified offline Linux volume mounted
`noatime`, with no nested mounts, concurrent writers or inherited default
ACLs. Run with root privileges and mapped owners. Supply the **fs-verity
measurement** of the already verified staged root. The example reads a
guarded state specification on stdin and uses the current directory as the
volume. It checks that `frame-<measurement>.btrfs` is a nonempty regular file
on that volume. Volume admission, root contents, guard and measurement
verification belong to the caller.

`prepare` derives `state-<measurement>` from the same 32 bytes, encoded as
64 lowercase hex digits. There is no destination argument.

- `home/` is an independent copy, including the home recovery witness,
  Steam user files and controller pairing record. The copy preserves numeric
  ownership, permission bits, access and modification times and supported
  `user.*` attributes. Relative symlinks retain their exact text without
  dereferencing. Leading `..` components must stay within home. Absolute
  `/home/steamos/…` targets such as Steam's `sdkarm64` and `binarm64` links
  become relative to the copied home without looking up their targets.
  The only external target retained is the exact link
  `steamos/.config/openxr/1/active_runtime.json` →
  `/opt/steamvr/steamxr_linuxarm64.json`. Copy the link text only. The
  runtime must be validated later in the guest. Other external targets
  and `..` after a normal component are refused.
- Omit Chromium's `SingletonLock`, `SingletonCookie` and `SingletonSocket`
  symlinks only in `steamos/.local/share/Steam/config/htmlcache`. The socket
  must name `/tmp/<one directory>/SingletonSocket`. Keep the originals,
  regular files with those names and unrelated cache entries.
- Single-link named pipes in `home/` get independent FIFO inodes and the
  same metadata handling. Migration never opens either pipe. Queued data
  and live endpoints cannot transfer. Settings still require regular files.
- `upper/` starts fresh. Only root:root mode `0600` regular
  `etc/NetworkManager/system-connections/*.nmconnection` files and the
  optional root:root non-executable `var/lib/frico-recovery` witness transfer.
  The old units, masks, executables, whiteouts and service databases stay
  behind. `work/` starts empty.
- A `.frico-trial-persistence-v1` entry in either `home` or `upper/var`
  blocks migration before staging. These installed-trial records belong to
  the original guarded specification. Leave them for the original trial
  to resolve. They are separate from the two `frico-recovery` witnesses.
- The fixture refuses multiply linked files or FIFOs, sockets, devices, set-ID
  entries, ACLs, OverlayFS attributes and other unsupported xattrs on copied
  entries. The home depth limit is 128. It does not preserve inode flags,
  birth times or sparse allocation. Budget for a full independent copy.

Files and directories are synced before `renameat2(RENAME_NOREPLACE)`.
The parent directory is synced afterwards. A failure of that final sync
leaves publication durability uncertain; inspect the volume before retrying.
An interruption may leave `.state-<measurement>.partial`. Never select it
for boot. A retry refuses an existing partial or final directory. Resolve
ownership offline before removing any abandoned partial.

Integration would need to select the measured root **and** its matching
upper, work and home together. Legacy rollback uses the original three
directories and `frame.btrfs`. Changes made after migration stay with the
generation that made them. No automatic merge or second refresh is covered.

## Generated Linux check

From the repository root, use a private absolute `$T` for build and test
outputs. The host needs unprivileged user namespaces, subordinate UID/GID
maps and OverlayFS. The test mounts a private tmpfs and uses synthetic
lower directories and root-file markers.

```sh
cargo +nightly build --manifest-path bringup/install/Cargo.toml \
  --locked --offline --features guest-fixture --example state_generation \
  --target-dir "$T/target"
TMPDIR="$T" PYTHONPATH=bringup/full \
  unshare --user --map-auto --map-root-user --mount --propagation private \
  python3 -B bringup/install/tests/state_generation.py \
  "$T/target/debug/examples/state_generation"
```

The fixture mounts old → new → old, changes the new user and service
markers, and checks the old witnesses and original overrides. It also
exercises `ENOSPC`, child termination during a write, conflicting names,
invalid profiles, escaping links and unsupported file types. These are
mount and process tests, not power-loss or headset qualification.
