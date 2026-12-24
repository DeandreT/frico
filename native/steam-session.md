# Offline Steam session launch check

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
