# Offline Steam session checks

## Packaged Steam Frame session check (`deckard-steamvr-session 1.6.1-8`)

To check the actual MIT-licensed `deckard-steamvr-session` `1.6.1-8` (`aarch64`)
session files directly inside an already-prepared, isolated offline OS root
without QEMU or synthetic assumptions, run the Rust CLI:

```bash
frico-rs --format json steam-packaged-session --root /absolute/isolated/root
```

The command reads only confined regular files inside the explicit absolute root
(using `openat2` without following symlinks or crossing mounts or nested Btrfs
subvolumes) and refuses the live system root (`/` and bind/link aliases),
relative paths, traversal or link components, `/home`, `/root`, `/var/home`,
and kernel virtual trees (`/proc`, `/sys`, `/dev`). It never executes files,
reads home directories, or scans unrelated paths, and emits only fixed redacted
status tokens with no raw paths, contents, commands, or usernames.

It verifies all seven pinned packaged session members (`packaged_files` plus
`members.{sddm_dropin,wayland_desktop,session_launcher,session_target,session_service,gamescope_session,gamescope_onready}`):

- `/etc/sddm.conf.d/steamos.conf` (`0644`, 105 B)
- `/usr/share/wayland-sessions/gamescope-wayland.desktop` (`0644`, 205 B)
- `/usr/bin/start-gamescope-session` (`0755`, 1607 B)
- `/usr/lib/systemd/user/gamescope-session.target` (`0644`, 446 B)
- `/usr/lib/systemd/user/gamescope-session.service` (`0644`, 1079 B)
- `/usr/lib/steamos/gamescope-session` (`0755`, 4074 B)
- `/usr/lib/steamos/gamescope-onready` (`0755`, 676 B)

It also checks the three directly referenced support helpers separately
(`required_helpers` plus `helpers.{mesavars_env,gamescope_cleanup,gamescope_env_list}`),
all pinned at mode `0755`:

- `/usr/share/deckard/mesavars.sh` (787 B, mandatory `EnvironmentFile=`)
- `/usr/lib/steamos/gamescope-cleanup` (385 B, sourced by the session wrapper)
- `/usr/lib/steamos/gamescope-env-list` (1104 B, sourced by cleanup and onready)

Separately from member and helper matches, it checks five system-wide conflict
markers (`conflicts.{sddm_vendor_configs,sddm_etc_configs,desktop_duplicates,systemd_unit_overrides,systemd_broad_dropins}`):
competing SDDM `.conf` entries, duplicate `gamescope-wayland.desktop` files,
systemd user-unit overrides or masks for `gamescope-session.{target,service}`,
`steamvr.service`, and `steam.service`, and broad prefix or type-wide drop-ins.

Exit `0` (`status: "exact_match_clear"`, `passed: true`) requires all seven
packaged members and all three required helpers to match their exact pins with
all five conflict checks clear (`"none"`). Exit `2` covers matched pins with
conflicts (`"matched_with_conflicts"`, preserving member and helper match
statuses separately from override findings), missing or altered pins
(`"missing_or_mismatch"`), unsafe or inconclusive observations
(`"unsafe_or_inconclusive"`), and refused roots. Every report leaves
`inputs_executed`, `effective_startup_verified`, `client_or_runtime_verified`,
and `physical_hardware_verified` false; matching packaged files never proves
effective startup, an installed client or runtime, or physical hardware
readiness.

## Synthetic bundle comparison (`frico_native compare-base`)

Use a verified native bundle and an authorized, prepared ARM64 Steam Frame root
directory. The input is an offline system tree, not a recovery image. Keep the
trees separate and unchanged during comparison.

```bash
PYTHONPATH=native/src python3 -B -m frico_native compare-base \
  --bundle /path/to/native-bundle --base-dir /path/to/offline-arm64-base \
  --check-steam-session --format json
```

The command confines the paths, verifies the production bundle pins, and checks
the base and selected overlays for conflicts before reviewing their virtual
view. It never combines them on disk. This opt-in report shows counts and fixed
status codes instead of private paths, unit contents, or command arguments.
`/home`, `/root`, and `/var/home` are excluded; the command does not read user configuration
or installed copies from those trees, and refuses symlinks that might enter them.
With [`--firmware-stage`](firmware-stage.md), both checks must pass for exit `0`.
An invalid input, blocked result, or inconclusive result exits `2`. Without
`--check-steam-session`, the comparison report is unchanged.
If the path-screening scan hits its entry limit, the opt-in exits before any
base auditor can follow links.

## Static contract

The synthetic positive contract requires direct `Wants=` or `Requires=` edges
from `gamescope-session.target` to `gamescope-session.service`, `steamvr.service`,
and `steam.service`. An edge can be a unit directive or a matching in-root
`.wants/` or `.requires/` link. Persistent system user units and unit-specific
drop-ins use systemd precedence; higher-priority masks block a launch or
suppress a same-name drop-in. A valid unit on disk without a target edge does
not satisfy the contract.

The supported direct `ExecStart=` commands use real paths in the proposed
tree, not inferred aliases. ARM64 executable evidence requires execute mode
and a nonzero, four-byte-aligned entry with all four instruction bytes
file-backed by an executable `PT_LOAD` at that virtual address:

- `/usr/bin/gamescope --backend openvr`, with the OpenVR markers used by the
  XR inspector.
- `/opt/steamvr/bin/linuxarm64/vrstartup`, alongside ARM64 `vrserver` and
  `vrcompositor` in that directory.
- `/usr/lib/steam/steamrtarm64/steam` with `-vrgamepadui`. This is a
  system-tree layout for static qualification; it does not imply the stock
  client is installed there. A recognized Zstandard header on
  `/usr/lib/steam/steam.tar.zst` establishes only `bootstrap_only`. The archive
  is not unpacked or authenticated.

`steam_session.status` is `static_launch_contract_satisfied`, `blocked`, or
`inconclusive`; `passed` is true only for the first. When inspected, `target`
reports the target status and the edge kinds for each service. `services` and
`steamvr_binaries` give fixed per-item statuses. `steam_client` is
`arm64_present`, `bootstrap_only`, `missing`, or `incompatible`. If the graph
cannot be inspected, `issue` identifies why instead.

The check does not evaluate custom launch wrappers, transitive systemd jobs,
generated units, broad drop-ins, per-user overrides, or the full ELF library
closure. In particular, the
[documented Overpressure setup](https://docs.overpressure.org/phoenix/docs/internals/session/)
can use first-run wrappers and unpack Steam into the user's home; this command
does not treat that bootstrap as a verified ARM64 installation. A pass does
not establish build authenticity, sign-in, updates, SteamVR operation, hardware
readiness, or bootability.
