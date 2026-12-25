# Steam Frame OS Compatibility & Staging (`steamframe/`)

MIT-licensed offline compatibility auditing, non-active template staging, and isolated QEMU `systemd` PID 1 verification tooling targeting Valve's Steam Frame OS (`deckard`, ARM64) and Collabora/Valve's Holo Core `aarch64` preview for standard PICO 4 (`A8110` / `phoenix`, Devicetree compatible `"pico,phoenix"`, `"qcom,sm8250"`).

Steam Frame OS carries SteamOS 3 / `holo` branding in OS release metadata while shipping ARM64 packages from Valve's `archlinux-deckard` and `archlinux-deckard-hotfixes/release/0.x` channels. See [docs/valve-os-analysis.md](docs/valve-os-analysis.md) for verified channel boundaries, version-specific `systemd` kernel floors, `steamos-manager` schema details, and remaining hardware blockers.

## Scope and Limits

- Offline read-only auditing of user-supplied Pacman sync/local DBs (`.db`, `.tar.xz`, `.tar.gz`, `.tar.zst`), GPT recovery images (`.img`, streaming `.img.bz2`), Linux kernel `.config` files, ELF64/ELF32 binaries, and extracted rootfs trees.
- Non-active MIT `.template` staging into a fresh private directory (`stage-overlay`) enforcing `SigLevel = Required DatabaseRequired`. `IgnorePkg` is an upgrade guardrail only; it does not enforce licenses or block explicit `pacman -S <pkg>`.
- Isolated headless `qemu-system-aarch64` (`-machine virt`, `-nic none`, `-no-reboot`) PID 1 verification of open-source Steam Frame `systemd` + `systemd-libs` `257.7-2.2` ([manifests/steamframe_systemd_257_foss.json](manifests/steamframe_systemd_257_foss.json), all 19 userspace packages matching `overpressure/packages` commit `a78867170d00cbc4cfc6854eb6968813da10eaf3` `packages.lock`, paired with a QEMU-only Debian 13.8 ARM64 `virt` fallback kernel).
- Not a bootable PICO 4 OS: `boot_ready` is always `false`, and both `stage-overlay` and `run-systemd-vm` leave `pico4_hardware_booted=false` and `steamvr_executed=false`. `audit-rootfs` fails on a template skeleton for missing OS release, active `steamos-manager` profile, active `/etc/pacman.conf`, Vulkan ICD, OpenXR runtime, and native `aarch64` ELF evidence.
- No redistribution: public HTTP availability of Valve repositories does not confer redistribution rights. Frico bundles no Valve Steam Client/SteamVR binaries, recovery images, or PICO/Qualcomm firmware.

## Requirements

- Python 3.11+ (standard library only): `tomllib` (Python 3.11+) is required for TOML schema validation in `audit-rootfs` and `verify-steamos-manager-dtb`.
- Zstandard archives: `.db.tar.zst` Pacman sync DBs require Python 3.14+ stdlib `compression.zstd`; `.pkg.tar.zst` archives in `systemd_vm` require Python 3.14+ `compression.zstd` or a host `zstd` binary.
- Optional isolated runtime checks: `qemu-system-aarch64` for `run-systemd-vm`; `bwrap` and `qemu-aarch64` for `steamos-manager` binary/sandbox verification helpers.

## CLI Quickstart

Run from the repository root with `PYTHONPATH=steamframe/src`. Pass `--format json` to any command for machine-readable output. Audit and verification commands exit `0` on pass, `2` on compatibility gaps or failed runtime checks, and `1` on invalid, unreadable, or unsafe inputs.

Little-endian ARM64 ELF audits require the paired host `frico-rs` from the same checkout. Set `FRICO_RS_BIN` to the absolute path of the built executable if it is outside the Python environment’s `bin` directory. A rootfs audit reuses one inspector for its ELF reads. The inspector receives only bounded ranges from each already-open file; it cannot open or run the artifact. Other ELF architectures retain their existing diagnostic path.

```bash
# 1. Print verified Valve Steam Frame OS channels and license/access boundaries
PYTHONPATH=steamframe/src python3 -m frico_steamframe channels

# 2. Audit a local Pacman sync DB (.db / .tar.xz / .tar.gz / .tar.zst) or /var/lib/pacman/local dir
PYTHONPATH=steamframe/src python3 -m frico_steamframe audit-repo /path/to/repo.db

# 3. Audit a local GPT recovery image (.img or streaming .img.bz2, <= 4 MiB read)
PYTHONPATH=steamframe/src python3 -m frico_steamframe audit-image /path/to/recovery.img.bz2

# 4. Audit a Linux kernel .config for Steam Frame userspace prerequisites
PYTHONPATH=steamframe/src python3 -m frico_steamframe audit-kernel /path/to/kernel.config

# 5. Inspect an ELF64/ELF32 binary for ARMv8.2-A 4 KiB ABI, BTI/PAC notes, and numeric GLIBC versions
PYTHONPATH=steamframe/src python3 -m frico_steamframe audit-elf /path/to/binary

# 6. Audit an extracted local Steam Frame / Holo Core rootfs tree (root-confined, no host probes)
PYTHONPATH=steamframe/src python3 -m frico_steamframe audit-rootfs /path/to/extracted-rootfs

# 7. Stage non-active MIT template skeleton into a fresh non-existent directory
PYTHONPATH=steamframe/src python3 -m frico_steamframe stage-overlay --out /tmp/frico-pico4-templates

# Optional: include non-active unverified templates (pico-phoenix.toml.template without hardware tuning)
PYTHONPATH=steamframe/src python3 -m frico_steamframe stage-overlay \
  --out /tmp/frico-pico4-templates-optin \
  --include-unverified-templates

# 8. Inspect the pinned FOSS Steam Frame systemd 257.7-2.2 manifest
PYTHONPATH=steamframe/src python3 -m frico_steamframe systemd-manifest

# 9. Verify local FOSS packages and ARM64 virt kernel offline
PYTHONPATH=steamframe/src python3 -m frico_steamframe verify-systemd-inputs \
  --inputs-dir /path/to/verified-inputs

# 10. Assemble a deterministic cpio.gz initramfs for FOSS Steam Frame systemd PID 1
PYTHONPATH=steamframe/src python3 -m frico_steamframe build-systemd-initramfs \
  --inputs-dir /path/to/verified-inputs \
  --out /path/to/new-systemd.cpio.gz

# 11. Boot isolated qemu-system-aarch64 (-machine virt, -nic none) with FOSS Steam Frame systemd PID 1
PYTHONPATH=steamframe/src python3 -m frico_steamframe run-systemd-vm \
  --inputs-dir /path/to/verified-inputs

# 12. Stage opt-in minimal identity-only PICO 4 steamos-manager 26.4.1-2 profile
PYTHONPATH=steamframe/src python3 -m frico_steamframe stage-steamos-manager-profile \
  --out /tmp/frico-pico4-sm-profile

# 13. Verify exact steamos-manager 26.4.1-2 DTB compatible matching against a compiled .dtb
PYTHONPATH=steamframe/src python3 -m frico_steamframe verify-steamos-manager-dtb \
  --dtb /path/to/board.dtb
```

## `steamos-manager` `26.4.1-2` PICO 4 Profile (`steamos_manager.py`)

Overpressure's pinned PICO 4 `packages.lock` (`a78867170d00cbc4cfc6854eb6968813da10eaf3`) selects Valve's MIT-licensed `steamos-manager-26.4.1-2-aarch64.pkg.tar.zst` from `archlinux-deckard-hotfixes/release/0.3.x/`. That build implements `DeviceMatch` (`dmi`, `dt`, `device`, `variant`, `friendly_name`, `oui`) and `DeviceTreeMatch` (`compatible`, `present`, `matches`), reads `/proc/device-tree/compatible`, scans only `/usr/share/steamos-manager/devices/*.toml` in unsorted `read_dir` order (ignoring `/etc/steamos-manager/devices`), ships `steam-frame.toml` (SM8650), and includes no PICO 4 profile.

- `stage-steamos-manager-profile --out <fresh-private-dir>` writes `usr/share/steamos-manager/devices/pico-phoenix.toml` (`dt.compatible = "pico,phoenix"`, `device = "pico_4"`, `variant = "phoenix"`, `friendly_name = "PICO 4"`) into a fresh private directory (`0700`/`0600`), omitting all hardware tuning tables (power, thermal, TDP, fan, battery, CPU, GPU, InputPlumber, CEC, sysfs).
- `build_pico4_steamos_manager_cpio_entry()` exports the same profile as a `CpioEntry` for composition into initramfs or ext4 assembly.
- Exact board matching: matches only `"pico,phoenix"`, excluding generic `"qcom,sm8250"`, Steam Frame `"qcom,sm8650"`, and stock/ABL `"qcom,kona-mtp"` alone. `audit-rootfs` flags unguarded `"qcom,sm8250"` / `"qcom,kona-mtp"` / `"qcom,kona"` matchers to prevent unsorted `read_dir` shadowing, and warns on misplaced `/etc/steamos-manager/devices/*.toml` files.
- Sandboxed binary verification: `verify_profile_with_manager_binary` (`--device-config` parse check) and `verify_automatic_selection_in_sandbox` (default discovery across shipped profiles + `pico-phoenix.toml` with ephemeral in-sandbox `dbus-daemon`s and `steamosctl get-all-properties`) run inside `bwrap --unshare-all --clearenv --tmpfs /` with `qemu-aarch64` against pinned `26.4.1-2` ELF digests, without host D-Bus, `/home`, `/sys`, `/etc`, devices, or network. Because `qemu-aarch64 -L` translates `openat` on `/proc/device-tree/compatible` but not `statx` (used by `dt.present` in `steam-frame.toml`), `dt.present` matching is covered separately by the pure-Python FDT evaluator. All sandbox checks leave `physical_hardware_verified=false` and `boot_ready=false`.

## Python Composition API (`systemd_vm.py`)

Systemd archive verification uses the checkout's paired artifact adapters
and matching prebuilt Linux `frico-rs`. Use the Python environment's
`bin/frico-rs` or set `FRICO_RS_BIN` to its trusted absolute path.
`systemd-manifest` and `--help` do not require pairing.

- `verified_systemd_guest_entries(manifest, inputs_dir, *, include_smoke_units=True, include_test_machine_id=True)` verifies manifest package SHA-256 digests, extracted member digests, and AArch64 ELF headers offline, returning deterministic `CpioEntry` objects without requiring a kernel file or emitting device nodes (`/dev` is populated by `devtmpfs` at runtime, compatible with rootless `ext4` assembly).
- `build_systemd_initramfs(..., extra_entries=...)` validates the ARM64 kernel header and SHA-256, adds only `/dev/console` and `/dev/null` plus optional `extra_entries`, and writes via `O_CREAT | O_EXCL | O_NOFOLLOW`.
- `evaluate_systemd_console(manifest, parsed, *, qemu_exit_code, timed_out, check_kernel_prefix=True)` supports callers booting a separately verified kernel by setting `check_kernel_prefix=False` while keeping all userspace, PID 1, member digest, service, and clean poweroff checks enabled.
- Integrity vs. trust: SHA-256 checks verify local files against the loaded manifest. Upstream provenance and `packages.lock` alignment apply only to the shipped manifest ([manifests/steamframe_systemd_257_foss.json](manifests/steamframe_systemd_257_foss.json)), not custom manifests.
- Non-deployment test artifacts: the smoke units (`frico-steamframe-smoke.target` with `SuccessAction=poweroff`, a deliberate `exit 42` failure unit, and the locked static ARM64 Rust helper `/usr/libexec/frico/frico-steamframe-smoke` built offline from `steamframe/guest-smoke/`) and synthetic `etc/machine-id` are QEMU verification fixtures only. Pass `include_smoke_units=False` and `include_test_machine_id=False` when building custom rootfs layouts (no smoke helper or Cargo build runs when `include_smoke_units=False`).

## Offline Tests

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=steamframe/src:steamframe python3 -m unittest discover -s steamframe/tests -v
```

## Primary References

- SteamOS Installation and Repair FAQ: https://help.steampowered.com/en/faqs/view/65B4-2AA3-5F37-4227
- Steam Frame Recovery EULA Gate: https://store.steampowered.com/steamos/download/?ver=steamframe
- Steam Frame SteamOS Release Notes (App 4165890): https://store.steampowered.com/news/app/4165890
- Steamworks Steam Frame Developer Docs: https://partner.steamgames.com/doc/steamhardware/steamframe
- Collabora Holo Core `aarch64` Preview: https://www.collabora.com/news-and-blog/news-and-events/building-an-arch-linux-aarch64-port-for-holo-core.html and https://gitlab.steamos.cloud/holo/holo-core-aarch64-preview
- Holo Core & Steam Frame Package Indexes (public HTTP != redistribution): https://holo-packages.steamos.cloud/holo-core-aarch64-preview/ , https://holo-packages.steamos.cloud/archlinux-deckard/archlinux/main/ , https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/
- Valve `holo/steamos-manager` (`hardware.rs`): https://gitlab.steamos.cloud/holo/steamos-manager/-/blob/main/steamos-manager/src/hardware.rs
- Valve Public GitLab (`frame-public/lepton`, `frame-developer-tools`): https://gitlab.steamos.cloud/explore/projects
- Steam Linux Runtime 4.0 ARM64 (AppID `4185400`): https://repo.steampowered.com/steamrt4/images/
- Steam Deck Package Mirror (`x86_64`-only): https://steamdeck-packages.steamos.cloud/archlinux-mirror/
- Versioned `systemd` Kernel Baselines: [`v257/README`](https://github.com/systemd/systemd/blob/v257/README), [`v258/README`](https://github.com/systemd/systemd/blob/v258/README), [`v262.1/README`](https://github.com/systemd/systemd/blob/v262.1/README)
- Overpressure PICO 4 Port Docs & Pinned Lockfile (`a78867170d00cbc4cfc6854eb6968813da10eaf3`): https://docs.overpressure.org/phoenix/docs/internals/userspace/ , https://docs.overpressure.org/phoenix/docs/internals/session/ , https://docs.overpressure.org/phoenix/docs/internals/kernel/ , https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/headsets/phoenix/steamos/packages.txt , https://raw.githubusercontent.com/overpressure/packages/a78867170d00cbc4cfc6854eb6968813da10eaf3/headsets/phoenix/steamos/packages.lock
- Community PICO 4 DTS (`phoenix/7.2`): https://github.com/overpressure/linux/blob/phoenix/7.2/arch/arm64/boot/dts/qcom/sm8250-pico4-phoenix.dts
- FEX-Emu: https://github.com/FEX-Emu/FEX
- Mesa Freedreno / Turnip: https://docs.mesa3d.org/drivers/freedreno.html
- ByteDance GPL 4.19.81 Reference: https://github.com/bytedance/phoenix-kernel
