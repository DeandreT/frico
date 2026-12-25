# Curated FOSS composed boot

This separate PID 1 boots only the reviewed #177 `pico4-runtime` FOSS root
and exact default PICO target. The Btrfs bytes, canonical root inventory, and
target index must all match independently. Repacking the same curated tree
changes the volume pin; approving a different tree or target requires a
source review. No receipt from the `compose-init` inspection can allow boot.

## Build and boot inputs

Package: `vm/compose-boot-init` (Cargo package `compose-boot-init`, locked
`Cargo.lock`, no Cargo features, no `build.rs`).

1. Build `compose-boot-witness` first without `FRICO_COMPOSE_BOOT_PINS` set
   (no circular dependency):

```sh
RUSTFLAGS="-Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static" \
  cargo +nightly build --locked --offline --release \
  --target aarch64-unknown-linux-musl \
  --manifest-path vm/compose-boot-init/Cargo.toml \
  --bin compose-boot-witness
```

2. Compute `witness_sha256` from the built static `compose-boot-witness`
   binary and pair it with the verified 1 GiB selected-volume SHA-256. Write
   exactly four ASCII lines (205 bytes, LF-terminated, no spaces) to an
   absolute path outside the checkout:

```text
foss-compose-boot-v1
volume_length=1073741824
volume_sha256=<64 lowercase hex>
witness_sha256=<64 lowercase hex>
```

3. Build `compose-boot-init` with `FRICO_COMPOSE_BOOT_PINS` set to that
   absolute path (validated at compile time and runtime):

```sh
FRICO_COMPOSE_BOOT_PINS=/abs/path/to/pins \
RUSTFLAGS="-Clinker=rust-lld -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static" \
  cargo +nightly build --locked --offline --release \
  --target aarch64-unknown-linux-musl \
  --manifest-path vm/compose-boot-init/Cargo.toml \
  --bin compose-boot-init
```

There are no Cargo features or runtime options for changing the root,
catalog, or paths. The host independently checks the identity of the kernel,
init, witness, and finished initramfs before boot. Use QEMU ARM64 `virt`, no
NIC (`-nic none`), no host shares, and one NVMe namespace backed by the
read-only raw sealed descriptor selected using #106. Use subvolid `5` and
the exact kernel arguments:

```text
console=ttyAMA0,115200 rdinit=/init panic=-1 loglevel=4
```

The initramfs contains:

- `/init` (`0755`) and `/boot-witness` (`0400`/`0500`): the two pinned
  static binaries; only `/init` executes from the initramfs.
- `/dev`, `/proc`, `/sys`, `/work` (real directories), and `/dev/console`
  (character device `5:1`).
- `/boot-nonce`: a fresh 32-character lowercase hex challenge and LF.
- `/foss-root-index`: the byte stream hashed by
  `frico_system_base._base_contract._compute_base_tree_sha256`. The first two
  lines are `frico-system-base-v1` and `profile=pico4-runtime`. The 2,883 rows
  follow in `(path, kind)` order:
  `path<TAB>kind<TAB>mode<TAB>size<TAB>sha256<TAB>linkname<LF>`. Kinds are
  `dir`, `file`, and `symlink`. Modes are four octal digits; sizes are decimal
  (`0` for non-files); unused fields are empty. The guest checks root
  separately (`0755`, UID/GID 0), and requires UID/GID 0 and no xattrs for
  every node. The host generates these bytes from the verified base manifest,
  without using its local paths or JSON file hash as identity.
- `/target` (`0755`, UID/GID `0:0`), `/target/...`, and `/target-index`: the
  exact root-owned default #106 CPIO snapshot (190 nodes below `/target`: 137
  leaves, 53 subdirectories, 19 shared real directories including root, 0
  collisions) and index derived from the independently verified target stage.
  PID 1 independently recomputes Frico's path-independent canonical
  `overlay_tree_sha256` directly from the 137 live target leaves (sorted by
  relative path as `path<TAB>kind<TAB>mode<TAB>sha256_or_linkname<LF>`) and
  verifies it alongside `/target-index` and the merged view; local host
  `target/manifest.json` staging paths do not enter the guest context. No
  standalone-session additions or other overlay stage are consumed.

Before mounting the volume, PID 1 checks QEMU `virt`, exact kernel arguments,
and network isolation: only `lo` and the inert kernel-created virtual `teql0`
(from built-in `CONFIG_NET_SCH_TEQL=y` on pinned `phoenix-7.2-15`) are
permitted. `teql0` must resolve canonically to `/sys/devices/virtual/net/teql0`
with no `/device` entry (access errors are refused, not treated as absent),
`type=65535` (`ARPHRD_VOID`), `IFF_NOARP` set with `IFF_UP` and all
active/link/peer flags clear, `operstate=down`, `addr_len=0`,
`carrier_up_count=0`, and inactive `carrier` (`-EINVAL` while down, or `0`).
Any other interface or active, device-backed, non-virtual, or malformed state
fails closed with `guest_network`.

PID 1 hashes the read-only namespace before Btrfs mount, validates the two
lowers and system-first `noexec` merge, and verifies `/usr/lib/systemd/systemd`,
`/usr/lib/systemd/systemd-executor`, `/usr/lib/systemd/systemd-shutdown`,
`/lib/ld-linux-aarch64.so.1`, and each program's native ELF loader closure.
Loader cache, preload, alternate library locations, and shutdown hooks are
outside this fixture. Then it builds a separate `nosuid,nodev` executable
overlay with a fresh empty 128 MiB tmpfs upper/work pair (`noexec` backing).
It moves the mounts and switches root without deleting the old initramfs,
which still backs the target bind. It starts pinned systemd as PID 1 with
exact argv `/usr/lib/systemd/systemd --unit=frico-compose-boot.target`, using
only RAM-staged units (`SYSTEMD_UNIT_PATH=/run/systemd/system`) and empty
system and environment generator paths. The fixed witness delegates poweroff
to systemd (`SuccessAction=poweroff-force` / `FailureAction=poweroff-force`)
and checks PID 1 (including `/proc/1/exe` bytes), the preserved target
witness file (`usr/share/pico4/frame-controller-remapping.json`), and a write
visible in RAM upper but absent from both lowers and the inspection view.

## Serial and host verdict

Require exactly one `FRICO_COMPOSE_BOOT <nonce> handoff <digest>` followed by
exactly one `FRICO_COMPOSE_BOOT <nonce> pass <digest>`. The digest is SHA-256 of
these 9 ASCII lines in order (policy, nonce, volume length, subvolid, sealed
volume SHA-256, canonical root index SHA-256, canonical target
`overlay_tree_sha256`, target index SHA-256, static witness SHA-256), each
terminated with LF:

```text
foss-compose-boot-v1
<nonce>
1073741824
5
<sealed volume SHA-256>
8599d5a04e591ff532419e63bbeffc0a1909c4199a5145fd35a62aa38589b0e0
aa6cb2f533ec53ddc663ff2ccefefe5febefb81d1b0fb975b0f59da015a044d8
cf81db9930f3a95bec4eb4a1f22c685bb2b3119f59e80a64b33d97830ac64846
<static witness SHA-256>
```

Any `FRICO_COMPOSE_BOOT … fail <code>`, missing/duplicate/out-of-order
record, invalid nonce/context, timeout, nonzero QEMU exit, or missing kernel
poweroff evidence fails the run. A failing handoff must never be promoted
by a successful shutdown. Check the exact same sealed descriptor's size,
seals, and SHA-256 afterward. Treat this as FOSS composed-boot evidence only.

## Opt-in boot-services verification (`foss-compose-services-v1`)

To exercise the core upstream services on the identical curated `pico4-runtime`
+ default PICO target composition without changing minimal boot, add one
initramfs entry: a root-owned (`0:0`) regular file `/boot-services` with exact
mode `0400` containing exact ASCII `foss-compose-services-v1` followed by one
LF. Absence (`ENOENT`) selects minimal boot; any other metadata, error, or
content fails closed with `services_input`.

Before `switch_root`, PID 1 additionally validates the exact pinned digests and
native ELF closures (without widening loader search paths) of
`/usr/bin/systemd-sysusers`, `/usr/lib/systemd/systemd-journald`,
static-PIE `/usr/bin/ldconfig`,
`/usr/bin/dbus-broker-launch`, `/usr/bin/dbus-broker`,
`/usr/lib/systemd/systemd-logind`, `/usr/bin/busctl`, and `/usr/bin/systemctl`.
It stages only an explicit RAM unit set under `/run/systemd/system`
(`systemd-journald.socket`, `systemd-journald.service`,
`systemd-sysusers.service`, `frico-compose-ldconfig.service`, `dbus.socket`,
`dbus-broker.service` with alias symlink `dbus.service`,
`systemd-logind.service`, `frico-compose-witness.service`, and
`frico-compose-boot.target`) with empty generator paths. `ldconfig` runs as
`/usr/bin/ldconfig -i -X -C /run/frico-compose/cache/ld.so.cache` under
`ProtectSystem=strict` so `/etc/ld.so.cache` remains absent and live loader
resolution is unchanged.

After completing all original witness checks (PID 1, mounts, target witness,
RAM write isolation), the witness verifies:

1. `systemd-sysusers.service` succeeded and created `dbus` (`81:81`) in RAM
   upper `/etc/passwd` and `/etc/group` while leaving the lower untouched.
2. `frico-compose-ldconfig.service` succeeded, `/etc/ld.so.cache` is absent,
   and `/run/frico-compose/cache/ld.so.cache` is a valid glibc binary cache
   indexing `libc.so.6`, `libmonado.so.25`, and `libhexagonrpc.so.0.5`.
3. `systemd-journald.service`, `dbus.socket`, `dbus-broker.service`, and
   `systemd-logind.service` are active with zero failed units,
   `/run/dbus/system_bus_socket` is a socket, and live `/proc/<pid>/exe`
   identities match pinned `systemd-journald`, `dbus-broker-launch`, child
   `dbus-broker` (UID/GID `81`), and `systemd-logind`.
4. `busctl --system --auto-start=no` confirms `org.freedesktop.DBus`,
   `org.freedesktop.systemd1` (PID 1), and `org.freedesktop.login1` (live
   `logind` PID), `org.freedesktop.systemd1.Manager Architecture` returns
   `v s "arm64"`, and `org.freedesktop.login1.Manager IdleHint` returns `v b`.
5. `LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list` succeeds
   with empty stderr and resolved `/lib`/`/usr/lib` dependencies for pinned
   `/usr/bin/monado-service`, `/usr/lib/libopenxr_monado.so`,
   `/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so`, and
   `/usr/bin/hexagonrpcd` without executing any hardware daemon or XR runtime.

Only after every check succeeds does the witness emit one ordered marker
between `handoff` and `pass`:

```text
FRICO_COMPOSE_BOOT <nonce> services <services-digest>
```

where `<services-digest>` is the lowercase SHA-256 of these exact 9
LF-terminated ASCII lines:

```text
foss-compose-services-v1
<existing 64-char context SHA-256>
sysusers
ldconfig
dbus-broker
logind
systemd1-architecture
login1-idle-hint
target-loader
```

Minimal boot never emits a `services` marker. Any refusal emits only
`FRICO_COMPOSE_BOOT <nonce> fail <code>` and powers off cleanly. Raw bus, unit,
or loader replies are never printed.

## Opt-in user-services verification (`foss-compose-user-services-v1`)

This mode extends `foss-compose-services-v1` with one unprivileged user
manager. It needs both `/boot-services` and a second marker
`/boot-user-services`: a root-owned (`0:0`) regular file with mode `0400`
containing exact ASCII `foss-compose-user-services-v1` and one LF. It also
needs `/user-service-payload`: a root-owned mode-`0400` regular file holding the
1,781,734-byte concatenation of the 40 regular files fixed by
`rust/artifact-integrity/src/user_service_inputs_policy.rs` (compiled into this
crate through `#[path]`). Its SHA-256 is
`c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140` and the
policy spec identity is
`582f7de2d20f87ac747f84d70f2c3fc09cbdd070cd2124c6fbbdbc9ff4d9f1cb`. The user
marker without the services marker fails with `user_services_input`. A payload
in minimal or services mode fails with `user_payload_unexpected`. Bad payload
metadata fails with `user_payload_input`, and bad bytes fail with
`user_payload_pin`.

Before `switch_root`, PID 1 verifies the compiled policy and payload. After the
writable overlay is mounted, it creates the 40 files and 3 compiled symlinks
exclusively, so they land only in the RAM upper. Any existing lower path fails
with `user_payload_materialize`. Stock PAM, pambase, systemd and libtirpc/libnsl
files are used unchanged; no PAM or logind policy is edited. In the runtime
tmpfs it stages:

- In RAM upper `/etc/passwd` and `/etc/group` (leaving the sealed lower
  untouched, with no `/etc/shadow` record for `frico-user` and no
  `/usr/bin/unix_chkpwd` helper): the fixed locked non-shadowed non-login
  account `frico-user` (`!*`, UID/GID `1000`, home `/run/frico-user`, shell
  `/usr/bin/false`). Using a locked non-shadowed password field keeps stock
  Linux-PAM 1.7.1 `pam_unix(systemd-user:account)` unmodified without adding
  the SUID/SGID `unix_chkpwd` helper or static shadow data.
- The RAM home `/run/frico-user` (`1000:1000`, `0700`).
- Symlinks that link the stock `user@.service`, `user-runtime-dir@.service`,
  `user.slice`, `user-.slice.d/10-defaults.conf`, `sysinit.target` and
  `basic.target` into `/run/systemd/system` unchanged. The two stock targets
  satisfy the default dependencies of the stock user units.
- The fixed user unit `/run/systemd/user/frico-user-probe.service`
  (`ExecStart=/usr/bin/sleep infinity`), wanted by the user `default.target`.

The boot target also wants `user@1000.service`. The account has no password,
credentials, seat or interactive login. No privileged helper is staged.

After the services checks pass, the witness verifies, in order:

1. `usr_payload`: every payload entry has exact bytes, mode and root ownership
   in the merged root and the RAM upper. It is absent from both lowers and from
   the inspection view. The stock unit links are unchanged, and the linked
   sealed-base units and `systemd-user-runtime-dir` match their pins.
2. `usr_account`: the exact locked non-shadowed passwd and group lines exist
   once in `/` and the RAM upper; the lower passwd and group do not contain
   them; `frico-user` has no `/etc/shadow` entry; `/usr/bin/unix_chkpwd` and
   `/home/frico-user` are absent; `/run/frico-user` is a `0700` tmpfs directory
   owned by `1000:1000`.
3. `usr_manager`: `user@1000.service` and `user-runtime-dir@1000.service`
   succeed. The main PID runs the pinned `/usr/lib/systemd/systemd` with argv
   `--user`, all UIDs and GIDs `1000`, zero ambient capabilities and no
   capability outside upstream `CAP_WAKE_ALARM`, parent PID 1 and cgroup
   `/user.slice/user-1000.slice/user@1000.service/init.scope`.
4. `usr_pam_session`: loginuid is `1000`. logind reports one `manager`-class
   session for `frico-user`, with PAM service `systemd-user`, led by the
   manager PID. `/run/user/1000` is a `0700` tmpfs owned by `1000`.
5. `usr_cgroup_delegation`: the manager cgroup and its `cgroup.procs`,
   `cgroup.subtree_control` and `cgroup.threads` files are owned by `1000`,
   with `cpu`, `memory` and `pids` available.
6. `usr_bus`: `/run/user/1000/bus` is a socket owned by `1000` that differs
   from the system bus. Queried as UID 1000, the user bus exposes
   `org.freedesktop.DBus` and `org.freedesktop.systemd1` (never
   `org.freedesktop.login1`), names the manager PID and UID `1000` as the owner
   of `org.freedesktop.systemd1`, reports zero failed user units, and has a bus
   ID distinct from the system bus ID. The user `dbus-broker-launch` (`--scope
   user`) and its `dbus-broker` child run as `1000` with zero permitted,
   effective and ambient capabilities in `session.slice/dbus-broker.service`.
7. `usr_service`: the user manager reports `frico-user-probe.service` as
   active and running. Its main PID runs pinned `/usr/bin/sleep infinity` as
   `1000` with zero permitted, effective and ambient capabilities, as a child
   of the manager, in the probe's `app.slice` cgroup.

Only after every check succeeds does the witness emit, between `services` and
`pass`:

```text
FRICO_COMPOSE_BOOT <nonce> user-services <user-services-digest>
```

`<user-services-digest>` is the lowercase SHA-256 of these exact 12
LF-terminated ASCII lines:

```text
foss-compose-user-services-v1
<existing 64-char context SHA-256>
<services-digest>
c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140
582f7de2d20f87ac747f84d70f2c3fc09cbdd070cd2124c6fbbdbc9ff4d9f1cb
user-payload
user-account
user-pam-session
user-manager
user-cgroup-delegation
user-bus
user-service
```

The minimal and services modes never emit or accept a `user-services` marker.
